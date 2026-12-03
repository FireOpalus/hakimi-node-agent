"""Tests for multi-origin Bili collector, danmaku, NAS media chunks, and dynamic publish."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import struct
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from websockets.asyncio.server import serve

from node_agent.bili_collector import (
    BULKY_SLICE_TARGET_BYTES,
    CHROME_USER_AGENT,
    MEDIA_CHUNK_SIZE,
    STORYBOARD_MAX_JPEG_BYTES,
    UPLOAD_BFS_MAX_JPEG_BYTES,
    BiliCollector,
    CollectorError,
)
from node_agent.bili_danmaku import (
    DANMAKU_MAX_RESULT_BYTES,
    parse_dm_seg_reply,
    summarize_danmaku,
)
from node_agent.config import NodeAgentSettings
from node_agent.daemon import NodeDaemon, configure_logging

TEST_BVID = "BV1xx411c7mD"
STRONG_TOKEN = "cn-node-test-secret-token-0123456789abcdef"


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    n = int(val)
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _pb_bytes(field_num: int, raw: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(raw)) + raw


def _pb_fixed32(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 5) + struct.pack("<I", val)


def _pb_fixed64(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 1) + struct.pack("<Q", val)


def _encode_dm_elem(
    *,
    progress_ms: int,
    content: str,
    mode: int = 1,
    weight: int = 5,
    extra_unknown: bool = False,
) -> bytes:
    buf = bytearray()
    buf.extend(_pb_varint(1, 987654321))
    buf.extend(_pb_varint(2, progress_ms))
    buf.extend(_pb_varint(3, mode))
    buf.extend(_pb_varint(4, 25))
    buf.extend(_pb_bytes(6, b"midhash123"))
    buf.extend(_pb_bytes(7, content.encode("utf-8")))
    buf.extend(_pb_varint(8, 1700000000))
    buf.extend(_pb_varint(9, weight))
    if extra_unknown:
        buf.extend(_pb_fixed32(20, 42))
        buf.extend(_pb_fixed64(21, 999))
        buf.extend(_pb_bytes(22, b"ignored-tail"))
    return bytes(buf)


def _encode_dm_reply(elems: list[bytes]) -> bytes:
    out = bytearray()
    for elem in elems:
        out.extend(_pb_bytes(1, elem))
    return bytes(out)


def _make_sprite_jpeg(cols: int = 3, rows: int = 3, cw: int = 160, ch: int = 90) -> bytes:
    img = Image.new("RGB", (cols * cw, rows * ch), (60, 120, 180))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue()


def _make_settings(tmp_path: Path, **overrides: Any) -> NodeAgentSettings:
    defaults: dict[str, Any] = {
        "node_ws_url": "ws://127.0.0.1:18443/ws/node/0123456789abcdef01234567",
        "node_ws_token": STRONG_TOKEN,
        "node_id": "shanghai-cn-1",
        "node_region": "CN",
        "max_frame_bytes": 1_048_576,
        "bili_min_interval": 0.0,
        "temp_dir": tmp_path / "node_bili_jobs",
    }
    defaults.update(overrides)
    return NodeAgentSettings(**defaults)


# ---------------------------------------------------------------------------
# 1. Browser Fingerprint Hardening + Log Hygiene
# ---------------------------------------------------------------------------


async def test_chrome136_fingerprint_origin_headers_and_cdn_isolation(tmp_path: Path) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []
    sprite = _make_sprite_jpeg()

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()})
        )
        if request.url.host == "b23.tv":
            return httpx.Response(
                302, headers={"Location": f"https://www.bilibili.com/video/{TEST_BVID}"}
            )
        if request.url.host == "i0.hdslb.com":
            return httpx.Response(200, content=sprite)
        if request.url.host == "aisubtitle.hdslb.com":
            return httpx.Response(200, json={"body": []})
        return httpx.Response(200, json={"code": 0, "data": {}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "jobs", http_client=client)
    try:
        # API origin
        await collector.request(
            {"method": "GET", "path": "/x/web-interface/nav", "cookies": {"sessdata": "s1"}}
        )
        _, _, hdr_api = seen[-1]
        assert hdr_api["user-agent"] == CHROME_USER_AGENT
        assert "HakimiSurf" not in hdr_api["user-agent"]
        assert hdr_api["accept-language"] == "zh-CN,zh;q=0.9,en;q=0.8"
        assert "136" in hdr_api["sec-ch-ua"]
        assert hdr_api["referer"] == "https://www.bilibili.com/"
        assert hdr_api["origin"] == "https://www.bilibili.com"
        assert "SESSDATA=s1" in hdr_api["cookie"]

        # Live origin
        await collector.request(
            {
                "origin": "live",
                "method": "GET",
                "path": "/xlive/web-ucenter/user/following",
                "cookies": {"sessdata": "s1"},
            }
        )
        _, url_live, hdr_live = seen[-1]
        assert url_live.startswith("https://api.live.bilibili.com/xlive/web-ucenter/user/following")
        assert hdr_live["referer"] == "https://live.bilibili.com/"
        assert hdr_live["origin"] == "https://live.bilibili.com"

        # VC origin
        await collector.request(
            {
                "origin": "vc",
                "method": "GET",
                "path": "/svr_sync/v1/svr_sync/fetch_session_msgs",
                "params": {"talker_id": "12345", "session_type": "1"},
                "cookies": {"sessdata": "s1"},
            }
        )
        _, url_vc, hdr_vc = seen[-1]
        assert url_vc.startswith(
            "https://api.vc.bilibili.com/svr_sync/v1/svr_sync/fetch_session_msgs"
        )
        assert hdr_vc["referer"] == "https://message.bilibili.com/"
        assert hdr_vc["origin"] == "https://message.bilibili.com"

        # Subtitle CDN, cover CDN, short link: NO Origin, NO Cookie
        await collector.request(
            {
                "subtitle": True,
                "method": "GET",
                "path": "https://aisubtitle.hdslb.com/bfs/sub.json",
                "cookies": {"sessdata": "secret-should-not-leak"},
            }
        )
        _, _, hdr_sub = seen[-1]
        assert "origin" not in hdr_sub and "cookie" not in hdr_sub
        assert hdr_sub["user-agent"] == CHROME_USER_AGENT

        await collector.cover_thumb({"url": "https://i0.hdslb.com/bfs/archive/cover.jpg"})
        _, _, hdr_cov = seen[-1]
        assert "origin" not in hdr_cov and "cookie" not in hdr_cov
        assert hdr_cov["referer"] == "https://www.bilibili.com/"

        await collector.resolve_short({"url": "https://b23.tv/abc123"})
        _, _, hdr_short = seen[-1]
        assert (
            "origin" not in hdr_short and "cookie" not in hdr_short and "referer" not in hdr_short
        )
        assert hdr_short["user-agent"] == CHROME_USER_AGENT
    finally:
        await collector.close()
        await client.aclose()


def test_httpx_and_httpcore_info_logging_suppressed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    logging.getLogger("httpx").setLevel(logging.INFO)
    logging.getLogger("httpcore").setLevel(logging.INFO)
    configure_logging()
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING

    logging.getLogger("httpx").setLevel(logging.DEBUG)
    NodeDaemon(_make_settings(tmp_path))
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING

    with caplog.at_level(logging.INFO):
        logging.getLogger("httpx").info(
            "HTTP Request: GET https://passport.bilibili.com/x/passport-login/web/cookie/info?csrf=SUPER_SECRET_JCT"
        )
    assert "SUPER_SECRET_JCT" not in caplog.text


# ---------------------------------------------------------------------------
# 2. Multi-Origin Allowlists, Strict Param Enforcement & Bulky Slicing
# ---------------------------------------------------------------------------


async def test_multi_origin_allowlists_forbidden_endpoints_and_bulky_slicing(
    tmp_path: Path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/x/web-interface/ranking/v2":
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [{"bvid": f"BV{i:010d}", "title": "x" * 200} for i in range(100)]
                    },
                },
            )
        if path == "/x/polymer/web-dynamic/v1/feed/all":
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "items": [{"id_str": str(i), "blob": "y" * 20_000} for i in range(30)]
                    },
                },
            )
        if path == "/x/web-interface/popular":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"list": [{"id": i} for i in range(30)]}},
            )
        if path == "/x/web-interface/wbi/search/type":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"result": [{"id": i} for i in range(25)]}},
            )
        if path == "/x/v2/history/toview":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"list": [{"id": i} for i in range(50)]}},
            )
        if path == "/x/v3/fav/resource/list":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"medias": [{"id": i} for i in range(30)]}},
            )
        if path == "/x/web-interface/history/cursor":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"list": [{"id": i} for i in range(30)]}},
            )
        return httpx.Response(200, json={"code": 0, "data": {"ok": True}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "jobs", http_client=client)
    try:
        # All new api GET paths allowed
        for p in (
            "/x/v2/reply/reply",
            "/x/web-interface/coin/today/exp",
            "/x/relation",
            "/x/msgfeed/reply",
            "/x/msgfeed/at",
            "/x/msgfeed/like",
        ):
            res = await collector.request({"method": "GET", "path": p})
            assert res["envelope"]["code"] == 0

        # Bulky slicing caps
        r_rank = await collector.request({"method": "GET", "path": "/x/web-interface/ranking/v2"})
        assert len(r_rank["envelope"]["data"]["list"]) == 20
        assert len(json.dumps(r_rank).encode()) <= BULKY_SLICE_TARGET_BYTES

        # Huge items in feed/all trimmed below 150 KiB even if 12 items would exceed it
        r_dyn = await collector.request(
            {"method": "GET", "path": "/x/polymer/web-dynamic/v1/feed/all"}
        )
        assert len(r_dyn["envelope"]["data"]["items"]) <= 12
        assert len(json.dumps(r_dyn).encode()) <= BULKY_SLICE_TARGET_BYTES

        r_pop = await collector.request({"method": "GET", "path": "/x/web-interface/popular"})
        assert len(r_pop["envelope"]["data"]["list"]) == 15

        r_search = await collector.request(
            {"method": "GET", "path": "/x/web-interface/wbi/search/type"}
        )
        assert len(r_search["envelope"]["data"]["result"]) == 10

        r_tv = await collector.request({"method": "GET", "path": "/x/v2/history/toview"})
        assert len(r_tv["envelope"]["data"]["list"]) == 20

        r_fav = await collector.request({"method": "GET", "path": "/x/v3/fav/resource/list"})
        assert len(r_fav["envelope"]["data"]["medias"]) == 15

        r_hist = await collector.request(
            {"method": "GET", "path": "/x/web-interface/history/cursor"}
        )
        assert len(r_hist["envelope"]["data"]["list"]) == 15

        # api POST /coin/add validation
        coin_ok = await collector.request(
            {
                "method": "POST",
                "path": "/x/web-interface/coin/add",
                "post": {"aid": "100", "multiply": "1", "select_like": "0", "csrf": "jct"},
            }
        )
        assert coin_ok["envelope"]["code"] == 0
        for bad_post in (
            {"aid": "100", "multiply": "3", "select_like": "0"},
            {"aid": "100", "multiply": "1", "select_like": "2"},
            {"aid": "100"},
        ):
            with pytest.raises(CollectorError, match="invalid_params"):
                await collector.request(
                    {"method": "POST", "path": "/x/web-interface/coin/add", "post": bad_post}
                )

        # api POST /relation/modify strictly allows act in {"1", "2"}, rejects block/kick 5/6/7
        for act in ("1", "2"):
            rel_ok = await collector.request(
                {
                    "method": "POST",
                    "path": "/x/relation/modify",
                    "post": {"fid": "999", "act": act, "re_src": "11", "csrf": "jct"},
                }
            )
            assert rel_ok["envelope"]["code"] == 0
        for bad_act in ("3", "4", "5", "6", "7", ""):
            with pytest.raises(CollectorError, match="bili_endpoint_forbidden"):
                await collector.request(
                    {
                        "method": "POST",
                        "path": "/x/relation/modify",
                        "post": {"fid": "999", "act": bad_act, "csrf": "jct"},
                    }
                )

        # vc GET/POST strict owner-session params
        vc_send = await collector.request(
            {
                "origin": "vc",
                "method": "POST",
                "path": "/web_im/v1/web_im/send_msg",
                "post": {
                    "msg[receiver_id]": "88888",
                    "msg[receiver_type]": "1",
                    "msg[msg_type]": "1",
                    "msg[content]": '{"content":"hi"}',
                    "csrf": "jct",
                },
            }
        )
        assert vc_send["envelope"]["code"] == 0

        for bad_vc in (
            {
                "origin": "vc",
                "method": "GET",
                "path": "/svr_sync/v1/svr_sync/fetch_session_msgs",
                "params": {"talker_id": "88888", "session_type": "2"},
            },
            {
                "origin": "vc",
                "method": "GET",
                "path": "/svr_sync/v1/svr_sync/fetch_session_msgs",
                "params": {"session_type": "1"},
            },
            {
                "origin": "vc",
                "method": "POST",
                "path": "/web_im/v1/web_im/send_msg",
                "post": {
                    "msg[receiver_id]": "88888",
                    "msg[receiver_type]": "2",
                    "msg[msg_type]": "1",
                },
            },
            {
                "origin": "vc",
                "method": "POST",
                "path": "/web_im/v1/web_im/send_msg",
                "post": {
                    "msg[receiver_id]": "88888",
                    "msg[receiver_type]": "1",
                    "msg[msg_type]": "2",
                },
            },
        ):
            with pytest.raises(CollectorError, match="bili_endpoint_forbidden"):
                await collector.request(bad_vc)

        # HARD FORBIDDEN paths NEVER allowlisted
        for forbidden in (
            {"method": "POST", "path": "/x/v2/reply/add", "post": {"message": "spam"}},
            {"method": "POST", "path": "/x/v2/dm/post", "post": {"msg": "spam"}},
            {"origin": "vc", "method": "GET", "path": "/session_svr/v1/session_svr/get_sessions"},
            {"origin": "live", "method": "POST", "path": "/xlive/web-ucenter/user/following"},
            {"origin": "evil", "method": "GET", "path": "/x/web-interface/nav"},
        ):
            with pytest.raises(CollectorError, match="bili_endpoint_forbidden"):
                await collector.request(forbidden)
    finally:
        await collector.close()
        await client.aclose()


# ---------------------------------------------------------------------------
# 3. Pure-Python Protobuf Danmaku Parser & bili.danmaku_sample
# ---------------------------------------------------------------------------


async def test_protobuf_danmaku_parser_and_collector_sample(tmp_path: Path) -> None:
    seg1_payload = _encode_dm_reply(
        [
            _encode_dm_elem(
                progress_ms=12_000, content="高能预警！", mode=1, weight=9, extra_unknown=True
            ),
            _encode_dm_elem(progress_ms=13_500, content="高能预警", mode=5, weight=7),
            _encode_dm_elem(progress_ms=14_000, content="哈哈哈", mode=1, weight=6),
            _encode_dm_elem(progress_ms=14_500, content="哈哈哈", mode=1, weight=8),
            _encode_dm_elem(progress_ms=20_000, content='{"script":"ignored"}', mode=7, weight=10),
            _encode_dm_elem(progress_ms=25_000, content="code ignored", mode=8, weight=10),
            _encode_dm_elem(progress_ms=65_000, content="猫猫好可爱", mode=4, weight=8),
        ]
    )
    seg2_payload = _encode_dm_reply(
        [
            _encode_dm_elem(progress_ms=400_000, content="二段名场面", mode=1, weight=10),
            _encode_dm_elem(progress_ms=405_000, content="二段名场面！", mode=1, weight=9),
        ]
    )

    parsed = parse_dm_seg_reply(seg1_payload)
    # Modes 7 and 8 skipped -> 5 readable danmaku elements (NFKC normalized)
    assert len(parsed) == 5
    assert parsed[0].content == "高能预警!"
    assert parsed[0].weight == 9

    seen_segments: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/x/v2/dm/web/seg.so"
        assert request.url.params["type"] == "1"
        assert request.url.params["oid"] == "556677"
        seg_idx = request.url.params["segment_index"]
        seen_segments.append(seg_idx)
        if seg_idx == "1":
            return httpx.Response(200, content=seg1_payload)
        return httpx.Response(200, content=seg2_payload)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "jobs", http_client=client)
    try:
        # Short video (<= 360s) fetches only segment 1
        short_res = await collector.danmaku_sample({"cid": 556677, "duration": 180})
        assert seen_segments == ["1"]
        assert short_res["total_sampled"] == 5
        assert short_res["density_peaks"][0]["start_sec"] == 0
        assert short_res["density_peaks"][0]["count"] == 4
        assert (
            len(json.dumps(short_res, ensure_ascii=False).encode("utf-8"))
            < DANMAKU_MAX_RESULT_BYTES
        )

        # Longer video (> 360s) fetches segments 1 and 2
        seen_segments.clear()
        long_res = await collector.danmaku_sample({"cid": 556677, "duration": 600, "max_items": 10})
        assert seen_segments == ["1", "2"]
        assert long_res["total_sampled"] == 7
        texts = [item["text"] for item in long_res["top_danmaku"]]
        assert any("二段名场面" in t for t in texts)
        assert any("高能预警" in t for t in texts)

        # Massive input is strictly bounded < 8 KiB
        huge_elems = parse_dm_seg_reply(
            _encode_dm_reply(
                [
                    _encode_dm_elem(
                        progress_ms=i * 1000,
                        content=f"长弹幕内容_{i}_" + "猫" * 60,
                        weight=(i % 10),
                    )
                    for i in range(200)
                ]
            )
        )
        bounded = summarize_danmaku(huge_elems, duration=600, max_items=40)
        assert (
            len(json.dumps(bounded, ensure_ascii=False).encode("utf-8")) < DANMAKU_MAX_RESULT_BYTES
        )
    finally:
        await collector.close()
        await client.aclose()


# ---------------------------------------------------------------------------
# 4. NAS Video/Audio Fetch, Multi-Chunk Transfer, Single-Slot, TTL & Disconnect
# ---------------------------------------------------------------------------


async def test_video_fetch_mp4_multi_chunk_sha256_and_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cdn_headers_seen: list[dict[str, str]] = []
    # 700 KiB synthetic MP4 payload -> splits into 2 chunks (512 KiB + 188 KiB)
    synthetic_mp4 = b"\x00\x00\x00\x18ftypmp42" + (b"A1B2C3D4" * 89_600)
    expected_sha256 = hashlib.sha256(synthetic_mp4).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.bilibili.com":
            if request.url.path == "/x/web-interface/nav":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "isLogin": True,
                            "wbi_img": {
                                "img_url": "https://i0.hdslb.com/bfs/wbi/" + "a" * 32 + ".png",
                                "sub_url": "https://i0.hdslb.com/bfs/wbi/" + "b" * 32 + ".png",
                            },
                        },
                    },
                )
            if request.url.path == "/x/web-interface/view":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "bvid": TEST_BVID,
                            "cid": 12345,
                            "duration": 120,
                            "pages": [{"page": 1, "cid": 12345, "duration": 120}],
                        },
                    },
                )
            if request.url.path == "/x/player/wbi/playurl":
                assert request.url.params.get("fnval") == "16"
                assert request.url.params.get("w_rid")
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "dash": {
                                "video": [
                                    {
                                        "id": 32,
                                        "width": 852,
                                        "height": 480,
                                        "bandwidth": 200_000,
                                        "codecs": "avc1.64001e",
                                        "mimeType": "video/mp4",
                                        "baseUrl": "https://upos-sz-mirrorcosov.bilivideo.com/v.m4s",
                                    }
                                ],
                                "audio": [
                                    {
                                        "id": 30216,
                                        "bandwidth": 64_000,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": "https://upos-hz-mirrorakam.akamaized.net/a.m4s",
                                    }
                                ],
                            }
                        },
                    },
                )
        cdn_headers_seen.append({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, content=b"dash-stream-bytes")

    ffmpeg_argvs: list[list[str]] = []

    async def fake_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = cwd, env, wait_limit
        tool = Path(argv[0]).name
        if tool == "ffmpeg":
            ffmpeg_argvs.append(argv)
            await asyncio.to_thread(Path(argv[-1]).write_bytes, synthetic_mp4)
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "120.0", "format_name": "mp4"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    temp_root = tmp_path / "media_jobs"
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=temp_root, http_client=client)
    monkeypatch.setattr(collector, "_exec_bounded", fake_exec)
    try:
        meta = await collector.video_fetch(
            {"bvid": TEST_BVID, "cookies": {"sessdata": "top-secret-sess"}}
        )
        assert meta["mode"] == "video_mp4"
        assert meta["mime_type"] == "video/mp4"
        assert meta["duration"] == 120.0
        assert meta["byte_size"] == len(synthetic_mp4)
        assert meta["sha256"] == expected_sha256
        assert meta["chunk_size"] == MEDIA_CHUNK_SIZE
        assert meta["total_chunks"] == 2
        assert "storyboard_b64" not in meta

        # Verify ZERO cookies and ZERO Origin sent to CDN
        assert len(cdn_headers_seen) == 2
        for hdrs in cdn_headers_seen:
            assert "cookie" not in hdrs
            assert "origin" not in hdrs
            assert hdrs["user-agent"] == CHROME_USER_AGENT
            assert hdrs["range"] == "bytes=0-"

        # Verify ffmpeg hardening flags
        assert "-protocol_whitelist" in ffmpeg_argvs[0]
        assert "file" in ffmpeg_argvs[0]
        assert "-threads" in ffmpeg_argvs[0]
        assert "2" in ffmpeg_argvs[0]
        assert "+faststart" in ffmpeg_argvs[0]

        # Single-slot lock rejects concurrent second video_fetch while staged
        with pytest.raises(CollectorError, match="media_slot_busy"):
            await collector.video_fetch({"bvid": TEST_BVID})

        # Pull chunks and verify exact SHA-256 reassembly
        assembled = bytearray()
        for seq in range(meta["total_chunks"]):
            chunk = await collector.media_chunk({"media_id": meta["media_id"], "seq": seq})
            assert chunk["seq"] == seq
            assert chunk["eof"] is (seq == meta["total_chunks"] - 1)
            raw = base64.b64decode(chunk["data_b64"], validate=True)
            assert len(raw) == chunk["bytes"]
            assembled.extend(raw)
        assert bytes(assembled) == synthetic_mp4
        assert hashlib.sha256(assembled).hexdigest() == expected_sha256

        # Out-of-range seq rejected
        with pytest.raises(CollectorError, match="media_chunk_out_of_range"):
            await collector.media_chunk({"media_id": meta["media_id"], "seq": 2})

        # Release cleans temp dir and frees slot
        rel = await collector.media_release({"media_id": meta["media_id"]})
        assert rel == {"media_id": meta["media_id"], "released": True}
        assert list(temp_root.iterdir()) == []
        with pytest.raises(CollectorError, match="media_not_found"):
            await collector.media_chunk({"media_id": meta["media_id"], "seq": 0})
    finally:
        await collector.close()
        await client.aclose()


async def test_video_fetch_audio_keyframes_long_video_ttl_and_disconnect_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sprite = _make_sprite_jpeg(3, 3, 160, 90)
    synthetic_mp3 = b"ID3-mock-mp3-audio-bytes" * 100

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.bilibili.com":
            if request.url.path == "/x/web-interface/nav":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "isLogin": True,
                            "wbi_img": {
                                "img_url": "https://i0.hdslb.com/bfs/wbi/" + "c" * 32 + ".png",
                                "sub_url": "https://i0.hdslb.com/bfs/wbi/" + "d" * 32 + ".png",
                            },
                        },
                    },
                )
            if request.url.path == "/x/web-interface/view":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "bvid": TEST_BVID,
                            "cid": 54321,
                            "duration": 1500,
                            "pages": [{"page": 1, "cid": 54321, "duration": 1500}],
                        },
                    },
                )
            if request.url.path == "/x/player/wbi/playurl":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "dash": {
                                "video": [],
                                "audio": [
                                    {
                                        "id": 30216,
                                        "bandwidth": 64_000,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": "https://upos-sz-mirrorcosov.bilivideo.com/long_a.m4s",
                                    }
                                ],
                            }
                        },
                    },
                )
            if request.url.path == "/x/player/videoshot":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "img_x_len": 3,
                            "img_y_len": 3,
                            "img_x_size": 160,
                            "img_y_size": 90,
                            "image": ["//i0.hdslb.com/bfs/videoshot/long.jpg"],
                            "index": list(range(0, 1500, 150)),
                        },
                    },
                )
        if request.url.host == "i0.hdslb.com":
            assert "cookie" not in {k.lower() for k in request.headers}
            return httpx.Response(200, content=sprite)
        if request.url.host == "upos-sz-mirrorcosov.bilivideo.com":
            assert "cookie" not in {k.lower() for k in request.headers}
            return httpx.Response(200, content=b"raw-m4a-audio")
        raise AssertionError(f"Unexpected request: {request.url}")

    transcode_argvs: list[list[str]] = []

    async def fake_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = cwd, env, wait_limit
        tool = Path(argv[0]).name
        if tool == "ffmpeg":
            transcode_argvs.append(argv)
            await asyncio.to_thread(Path(argv[-1]).write_bytes, synthetic_mp3)
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "1500.0", "format_name": "mp3"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    temp_root = tmp_path / "audio_jobs"
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(
        min_interval=0.0,
        temp_dir=temp_root,
        http_client=client,
        media_ttl_seconds=0.12,
    )
    monkeypatch.setattr(collector, "_exec_bounded", fake_exec)
    try:
        meta = await collector.video_fetch(
            {"bvid": TEST_BVID, "mode": "auto", "max_seconds": 900, "max_audio_seconds": 1800}
        )
        assert meta["mode"] == "audio_keyframes"
        assert meta["mime_type"] == "audio/mp3"
        assert meta["duration"] == 1500.0
        assert meta["byte_size"] == len(synthetic_mp3)
        assert meta["sha256"] == hashlib.sha256(synthetic_mp3).hexdigest()
        assert 1 <= meta["storyboard_bytes"] <= STORYBOARD_MAX_JPEG_BYTES
        assert (
            len(base64.b64decode(meta["storyboard_b64"], validate=True)) == meta["storyboard_bytes"]
        )

        # Verify ffmpeg MP3 transcoding flags
        argv = transcode_argvs[0]
        assert "-map_metadata" in argv and "-1" in argv
        assert "-ac" in argv and "1" in argv
        assert "-ar" in argv and "16000" in argv
        assert "-b:a" in argv and "32k" in argv
        assert "-protocol_whitelist" in argv and "file" in argv

        # TTL auto-expires staged media and cleans tmpfs
        for _ in range(40):
            if not list(temp_root.iterdir()):
                break
            await asyncio.sleep(0.05)
        assert list(temp_root.iterdir()) == []
        with pytest.raises(CollectorError, match="media_not_found"):
            await collector.media_chunk({"media_id": meta["media_id"], "seq": 0})

        # WS disconnect via NodeDaemon.serve_session automatically wipes staged media
        collector.media_ttl_seconds = 60.0
        cleanup_done = asyncio.Event()
        orig_release_all = collector.release_all_media

        async def traced_release_all() -> int:
            removed = await orig_release_all()
            if removed > 0:
                cleanup_done.set()
            return removed

        monkeypatch.setattr(collector, "release_all_media", traced_release_all)

        daemon = NodeDaemon(_make_settings(tmp_path), collector=collector, reconnect_base=5.0)
        disconnected = asyncio.Event()
        handled_first = False

        async def ws_handler(ws: Any) -> None:
            nonlocal handled_first
            _ = json.loads(await ws.recv())  # hello
            if handled_first:
                await ws.wait_closed()
                return
            handled_first = True
            await ws.send(
                json.dumps(
                    {
                        "type": "rpc_request",
                        "id": "fetch-1",
                        "action": "bili.video_fetch",
                        "params": {"bvid": TEST_BVID, "mode": "audio_keyframes"},
                    }
                )
            )
            resp = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
            assert resp["ok"] is True
            assert len(list(temp_root.iterdir())) == 1
            await ws.close()
            disconnected.set()

        async with serve(ws_handler, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            daemon.settings = _make_settings(
                tmp_path, node_ws_url=f"ws://127.0.0.1:{port}/ws/node/0123456789abcdef01234567"
            )
            run_task = asyncio.create_task(daemon.run())
            try:
                await asyncio.wait_for(disconnected.wait(), timeout=3.0)
                await asyncio.wait_for(cleanup_done.wait(), timeout=3.0)
                assert list(temp_root.iterdir()) == []
            finally:
                await daemon.stop()
                await asyncio.wait_for(run_task, timeout=3.0)
    finally:
        await collector.close()
        await client.aclose()


# ---------------------------------------------------------------------------
# 5. Kernel-Only Dynamic Publish (upload_bfs & dynamic_create)
# ---------------------------------------------------------------------------


async def test_upload_bfs_and_dynamic_create_validation_and_csrf_hygiene(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    seen_requests: list[tuple[str, str, bytes, dict[str, str]]] = []
    secret_jct = "secret-dyn-csrf-token-9988"

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            (
                request.method,
                str(request.url),
                request.content,
                {k.lower(): v for k, v in request.headers.items()},
            )
        )
        if request.url.path == "/x/dynamic/feed/draw/upload_bfs":
            assert b'name="category"' in request.content
            assert b"daily" in request.content
            assert secret_jct.encode() in request.content
            assert b"image/jpeg" in request.content
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "image_url": "http://i0.hdslb.com/bfs/new_dyn/abc123.jpg",
                        "image_width": 200,
                        "image_height": 400,
                    },
                },
            )
        if request.url.path == "/x/dynamic/feed/create/dyn":
            assert request.url.params.get("csrf") == secret_jct
            body = json.loads(request.content.decode("utf-8"))
            assert body["dyn_req"]["meta"]["app_meta"]["mobi_app"] == "web"
            return httpx.Response(200, json={"code": 0, "data": {"dyn_id_str": "998877665544"}})
        return httpx.Response(404)

    # EXIF-rotated PNG/JPEG input
    exif_img = Image.new("RGB", (400, 200), (200, 80, 120))
    exif = exif_img.getexif()
    exif[274] = 6
    buf = io.BytesIO()
    exif_img.save(buf, format="JPEG", exif=exif.tobytes())
    raw_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "jobs", http_client=client)
    configure_logging()
    caplog.set_level(logging.INFO)
    try:
        creds = {"sessdata": "dyn-sess-val", "bili_jct": secret_jct}
        up = await collector.upload_bfs(
            {"image_b64": raw_b64, "mime_type": "image/jpeg", "cookies": creds}
        )
        assert up == {
            "image_url": "https://i0.hdslb.com/bfs/new_dyn/abc123.jpg",
            "image_width": 200,
            "image_height": 400,
        }
        assert len(seen_requests[-1][2]) <= UPLOAD_BFS_MAX_JPEG_BYTES + 4096

        # Text + pic dynamic (scene=2)
        dyn = await collector.dynamic_create(
            {
                "text": "哈基米今天在B站刷到超可爱的猫猫视频喵~",
                "pics": [
                    {
                        "img_src": up["image_url"],
                        "img_width": up["image_width"],
                        "img_height": up["image_height"],
                    }
                ],
                "cookies": creds,
            }
        )
        assert dyn == {"dyn_id_str": "998877665544"}
        dyn_body = json.loads(seen_requests[-1][2].decode("utf-8"))
        assert dyn_body["dyn_req"]["scene"] == 2
        assert len(dyn_body["dyn_req"]["pics"]) == 1

        # Text-only dynamic (scene=1)
        dyn_text = await collector.dynamic_create(
            {"text": "纯文字动态测试", "pics": [], "cookies": creds}
        )
        assert dyn_text == {"dyn_id_str": "998877665544"}
        assert json.loads(seen_requests[-1][2].decode("utf-8"))["dyn_req"]["scene"] == 1

        # Validation failures
        with pytest.raises(CollectorError, match="invalid_params"):
            await collector.dynamic_create({"text": "a" * 501, "pics": [], "cookies": creds})
        with pytest.raises(CollectorError, match="invalid_params"):
            await collector.dynamic_create(
                {
                    "text": "too many pics",
                    "pics": [
                        {
                            "img_src": f"https://i0.hdslb.com/bfs/new_dyn/{i}.jpg",
                            "img_width": 100,
                            "img_height": 100,
                        }
                        for i in range(5)
                    ],
                    "cookies": creds,
                }
            )
        with pytest.raises(CollectorError, match="bili_dynamic_pic_forbidden"):
            await collector.dynamic_create(
                {
                    "text": "evil pic",
                    "pics": [
                        {
                            "img_src": "https://evil.example/bfs/pwn.jpg",
                            "img_width": 100,
                            "img_height": 100,
                        }
                    ],
                    "cookies": creds,
                }
            )
        with pytest.raises(CollectorError, match="bili_credentials_invalid"):
            await collector.dynamic_create({"text": "no creds", "pics": [], "cookies": {}})

        # Secret csrf NEVER leaked into logs
        assert secret_jct not in caplog.text
        assert "dyn-sess-val" not in caplog.text
    finally:
        await collector.close()
        await client.aclose()


async def test_real_ffmpeg_mux_and_mp3_transcode_hardened_flags(tmp_path: Path) -> None:
    import shutil

    if not (shutil.which("ffmpeg") and shutil.which("ffprobe")):
        pytest.skip("ffmpeg/ffprobe unavailable")

    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "real_ff")
    env = collector._subprocess_env(tmp_path)
    try:
        src_v = tmp_path / "src_v.mp4"
        src_a = tmp_path / "src_a.m4a"
        rc_v, _, _ = await collector._exec_bounded(
            [
                "ffmpeg",
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:s=320x180:d=1",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                str(src_v),
            ],
            cwd=tmp_path,
            env=env,
            wait_limit=15.0,
        )
        rc_a, _, _ = await collector._exec_bounded(
            [
                "ffmpeg",
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=1",
                "-c:a",
                "aac",
                str(src_a),
            ],
            cwd=tmp_path,
            env=env,
            wait_limit=15.0,
        )
        if rc_v != 0 or rc_a != 0:
            pytest.skip("local ffmpeg lacks libx264/aac test encoders")

        muxed = tmp_path / "muxed.mp4"
        await collector._mux_video_mp4(src_v, src_a, muxed, cwd=tmp_path, env=env)
        dur_v = await collector._probe_duration(muxed, cwd=tmp_path, env=env)
        assert 0.5 <= dur_v <= 2.0

        mp3_out = tmp_path / "out.mp3"
        await collector._transcode_audio_mp3(src_a, mp3_out, cwd=tmp_path, env=env)
        dur_a = await collector._probe_duration(mp3_out, cwd=tmp_path, env=env)
        assert 0.5 <= dur_a <= 2.0
    finally:
        await collector.close()
