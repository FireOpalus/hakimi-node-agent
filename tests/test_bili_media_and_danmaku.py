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
    CDN_MAX_REDIRECTS,
    CHROME_USER_AGENT,
    MEDIA_CHUNK_SIZE,
    MEDIA_YTDLP_AUDIO_FORMAT,
    MEDIA_YTDLP_VIDEO_FORMAT,
    STORYBOARD_MAX_JPEG_BYTES,
    UPLOAD_BFS_MAX_JPEG_BYTES,
    BiliCollector,
    CollectorError,
    _extract_allowed_cdn_urls,
    _PinnedPublicTransport,
    _select_dash_pair,
    _validate_cdn_url,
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


# ---------------------------------------------------------------------------
# 6. Residential CN CDN Failover, Bounded Redirects & DNS Public-IP Pinning
# ---------------------------------------------------------------------------


def _wbi_nav_response() -> httpx.Response:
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


def test_cdn_url_validation_priority_and_ssrf_blocks() -> None:
    # Priority ordering: official :443 direct > official :443 mirrorhw > mcdn :443 > mcdn high-port;
    # third-party PCDN (mountaintoys, szbdyd, yirujs), non-HTTPS, non-443 non-MCDN, and private IPs
    # are strictly filtered out.
    stream = {
        "baseUrl": "https://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/a.m4s",
        "backupUrl": [
            "https://b-na371ad4guqmkj1aytas77rn5vcop6ir33e.edge.mountaintoys.cn:4483/a.m4s",
            "https://node1.szbdyd.com:4480/a.m4s",
            "https://zz13.yirujs.com/a.m4s",
            "https://upos-sz-mirrorhwo1.bilivideo.com/a.m4s",
            "https://xy106x108x58x40xy.mcdn.bilivideo.cn/a.m4s",
            "https://upos-sz-mirrorcoso1.bilivideo.com/a.m4s",
            "https://upos-hz-mirrorakam.akamaized.net/a.m4s",
        ],
    }
    allowed, had_raw = _extract_allowed_cdn_urls(stream)
    assert had_raw is True
    assert allowed == [
        "https://upos-sz-mirrorcoso1.bilivideo.com/a.m4s",
        "https://upos-hz-mirrorakam.akamaized.net/a.m4s",
        "https://upos-sz-mirrorhwo1.bilivideo.com/a.m4s",
        "https://xy106x108x58x40xy.mcdn.bilivideo.cn/a.m4s",
        "https://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/a.m4s",
    ]

    # Strict SSRF rejections
    for bad_url in (
        "http://upos-sz-mirrorcos.bilivideo.com/v.m4s",
        "http://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://b-na371ad4guqmkj1aytas77rn5vcop6ir33e.edge.mountaintoys.cn:4483/v.m4s",
        "https://node1.szbdyd.com:4480/v.m4s",
        "https://zz13.yirujs.com/v.m4s",
        "https://evil.example/v.m4s",
        "https://127.0.0.1/v.m4s",
        "https://upos-sz-mirrorcos.bilivideo.com:8082/v.m4s",
        "https://upos-hz-mirrorakam.akamaized.net:8443/v.m4s",
        "https://xy106x108x58x40xy.mcdn.bilivideo.cn:22/v.m4s",
        "https://xy106x108x58x40xy.mcdn.bilivideo.cn:80/v.m4s",
        "https://xy127x0x0x1xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://xy10x0x0x1xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://xy192x168x1x1xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://xy100x64x1x2xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://xy169x254x169x254xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://xy127x0x0x1xy.mcdn.bilivideo.cn/v.m4s",
        "https://xy256x1x1x1xy.mcdn.bilivideo.cn:8082/v.m4s",
        "https://user:pass@upos-sz-mirrorcos.bilivideo.com/v.m4s",
        "https://upos-sz-mirrorcos.bilivideo.com/v.m4s#frag",
    ):
        with pytest.raises(CollectorError, match="video_download_network_forbidden"):
            _validate_cdn_url(bad_url)

    # Stream with ONLY blocked PCDN hosts still fails closed with video_download_cdn_host_blocked
    blocked_dash = {
        "audio": [
            {
                "id": 30216,
                "bandwidth": 65_000,
                "baseUrl": "https://b-na.edge.mountaintoys.cn:4483/a.m4s",
                "backupUrl": ["https://node1.szbdyd.com:4480/a.m4s"],
            }
        ],
        "video": [
            {
                "id": 16,
                "width": 640,
                "height": 360,
                "bandwidth": 200_000,
                "codecs": "avc1.64001E",
                "mimeType": "video/mp4",
                "baseUrl": "https://upos-sz-mirrorcoso1.bilivideo.com/v.m4s",
            }
        ],
    }
    with pytest.raises(CollectorError, match="video_download_cdn_host_blocked"):
        _select_dash_pair(blocked_dash, 120.0, max_video_bytes=40 * 1024 * 1024)


async def test_video_fetch_bv1ax1vzxeou_residential_pcdn_mcdn_and_302_failover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reproduce live DX4600 BV1aX1vzXEou playurl: mcdn:8082 + mountaintoys:4483 + hwo1->302."""
    bvid = "BV1aX1vzXEou"
    synthetic_mp4 = b"\x00\x00\x00\x18ftypmp42" + b"M" * 4096
    cdn_calls: list[tuple[str, int | None, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.bilibili.com":
            if request.url.path == "/x/web-interface/nav":
                return _wbi_nav_response()
            if request.url.path == "/x/web-interface/view":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "bvid": bvid,
                            "cid": 44085152551,
                            "duration": 200,
                            "pages": [{"page": 1, "cid": 44085152551, "duration": 200}],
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
                                "audio": [
                                    {
                                        "id": 30216,
                                        "bandwidth": 65_745,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": (
                                            "https://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/a0.m4s"
                                        ),
                                        "backupUrl": [
                                            "https://b-na371ad4.edge.mountaintoys.cn:4483/a0.m4s",
                                            "https://upos-sz-mirrorhwo1.bilivideo.com/a0.m4s",
                                        ],
                                    },
                                    {
                                        "id": 30280,
                                        "bandwidth": 197_544,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": (
                                            "https://xy112x26x150x77xy.mcdn.bilivideo.cn:8082/a1.m4s"
                                        ),
                                        "backupUrl": [
                                            "https://b-pa071ad4.edge.mountaintoys.cn:4483/a1.m4s",
                                            "https://upos-sz-mirrorcoso1.bilivideo.com/a1.m4s",
                                        ],
                                    },
                                ],
                                "video": [
                                    {
                                        "id": 16,
                                        "width": 640,
                                        "height": 360,
                                        "bandwidth": 640_000,
                                        "codecs": "avc1.64001E",
                                        "mimeType": "video/mp4",
                                        "baseUrl": (
                                            "https://xy36x248x201x226xy.mcdn.bilivideo.cn:8082/v.m4s"
                                        ),
                                        "backupUrl": [
                                            "https://b-na371ad4.edge.mountaintoys.cn:4483/v.m4s",
                                            "https://upos-sz-mirrorcoso1.bilivideo.com/v.m4s",
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                )

        if host in {"b-na371ad4.edge.mountaintoys.cn", "b-pa071ad4.edge.mountaintoys.cn"}:
            raise AssertionError(f"Blocked PCDN host must never be contacted: {request.url}")
        if host in {"zz13.yirujs.com", "txl6.nexitech.cn"}:
            raise AssertionError(f"Blocked redirect host must never be contacted: {request.url}")

        hdrs = {k.lower(): v for k, v in request.headers.items()}
        cdn_calls.append((host, request.url.port, hdrs))
        if host == "upos-sz-mirrorhwo1.bilivideo.com":
            return httpx.Response(302, headers={"Location": "https://zz13.yirujs.com/a0.m4s"})
        if host == "xy106x108x58x40xy.mcdn.bilivideo.cn" and request.url.port == 8082:
            return httpx.Response(
                206,
                content=b"mcdn-audio-bytes",
                headers={"Content-Range": "bytes 0-15/16", "Content-Length": "16"},
            )
        if host == "upos-sz-mirrorcoso1.bilivideo.com":
            return httpx.Response(
                206,
                content=b"cos-video-bytes!",
                headers={"Content-Range": "bytes 0-15/16", "Content-Length": "16"},
            )
        raise AssertionError(f"Unexpected CDN request: {request.url}")

    async def fake_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = cwd, env, wait_limit
        tool = Path(argv[0]).name
        if tool == "ffmpeg":
            await asyncio.to_thread(Path(argv[-1]).write_bytes, synthetic_mp4)
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "200.0", "format_name": "mp4"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "bv_jobs", http_client=client)
    monkeypatch.setattr(collector, "_exec_bounded", fake_exec)
    try:
        meta = await collector.video_fetch(
            {"bvid": bvid, "cookies": {"sessdata": "secret-bv-cookie-never-to-cdn"}}
        )
        assert meta["mode"] == "video_mp4"
        assert meta["duration"] == 200.0
        assert meta["byte_size"] == len(synthetic_mp4)

        # Official :443 tried first for audio[0] (mirrorhwo1 -> 302 rejected) -> mcdn:8082 succeeds;
        # official :443 mirrorcoso1 tried first for video and succeeds immediately.
        assert [(h, p) for h, p, _ in cdn_calls] == [
            ("upos-sz-mirrorhwo1.bilivideo.com", None),
            ("xy106x108x58x40xy.mcdn.bilivideo.cn", 8082),
            ("upos-sz-mirrorcoso1.bilivideo.com", None),
        ]
        for _, _, hdrs in cdn_calls:
            assert "cookie" not in hdrs
            assert "origin" not in hdrs
            assert hdrs["referer"] == "https://www.bilibili.com/"
    finally:
        await collector.close()
        await client.aclose()


async def test_video_fetch_cross_track_failover_when_lowest_track_blocked_or_403(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When lowest-bitrate audio/video tracks fail across all mirrors, fall over to next tracks."""
    synthetic_mp4 = b"\x00\x00\x00\x18ftypmp42" + b"X" * 2048
    seen_cdn_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.bilibili.com":
            if request.url.path == "/x/web-interface/nav":
                return _wbi_nav_response()
            if request.url.path == "/x/web-interface/view":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "bvid": TEST_BVID,
                            "cid": 9999,
                            "duration": 100,
                            "pages": [{"page": 1, "cid": 9999, "duration": 100}],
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
                                "audio": [
                                    {
                                        "id": 30216,
                                        "bandwidth": 65_000,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": (
                                            "https://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/a0.m4s"
                                        ),
                                        "backupUrl": [
                                            "https://upos-sz-mirrorhwo1.bilivideo.com/a0.m4s",
                                        ],
                                    },
                                    {
                                        "id": 30280,
                                        "bandwidth": 197_000,
                                        "codecs": "mp4a.40.2",
                                        "baseUrl": "https://upos-sz-mirrorcoso1.bilivideo.com/a1.m4s",
                                    },
                                ],
                                "video": [
                                    {
                                        "id": 16,
                                        "width": 640,
                                        "height": 360,
                                        "bandwidth": 300_000,
                                        "codecs": "avc1.64001E",
                                        "mimeType": "video/mp4",
                                        "baseUrl": "https://upos-sz-mirrorali.bilivideo.com/v0.m4s",
                                    },
                                    {
                                        "id": 32,
                                        "width": 852,
                                        "height": 480,
                                        "bandwidth": 500_000,
                                        "codecs": "avc1.64001F",
                                        "mimeType": "video/mp4",
                                        "baseUrl": "https://upos-sz-estgoss.bilivideo.com/v1.m4s",
                                    },
                                ],
                            }
                        },
                    },
                )

        seen_cdn_hosts.append(host)
        if host == "upos-sz-mirrorhwo1.bilivideo.com":
            return httpx.Response(302, headers={"Location": "https://txl6.nexitech.cn/a0.m4s"})
        if host == "xy106x108x58x40xy.mcdn.bilivideo.cn":
            return httpx.Response(403)
        if host == "upos-sz-mirrorcoso1.bilivideo.com":
            return httpx.Response(200, content=b"good-audio-track-2")
        if host == "upos-sz-mirrorali.bilivideo.com":
            return httpx.Response(403)
        if host == "upos-sz-estgoss.bilivideo.com":
            return httpx.Response(200, content=b"good-video-track-2")
        raise AssertionError(f"Unexpected request: {request.url}")

    async def fake_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = cwd, env, wait_limit
        tool = Path(argv[0]).name
        if tool == "ffmpeg":
            await asyncio.to_thread(Path(argv[-1]).write_bytes, synthetic_mp4)
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "100.0", "format_name": "mp4"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "xtrack", http_client=client)
    monkeypatch.setattr(collector, "_exec_bounded", fake_exec)
    try:
        meta = await collector.video_fetch({"bvid": TEST_BVID})
        assert meta["mode"] == "video_mp4"
        assert seen_cdn_hosts == [
            "upos-sz-mirrorhwo1.bilivideo.com",
            "xy106x108x58x40xy.mcdn.bilivideo.cn",
            "upos-sz-mirrorcoso1.bilivideo.com",
            "upos-sz-mirrorali.bilivideo.com",
            "upos-sz-estgoss.bilivideo.com",
        ]
    finally:
        await collector.close()
        await client.aclose()


async def test_cdn_download_bounded_redirects_failover_and_timeout(tmp_path: Path) -> None:
    assert CDN_MAX_REDIRECTS == 2
    seen: list[tuple[str, dict[str, str]]] = []
    dest = tmp_path / "track.m4s"

    def handler(request: httpx.Request) -> httpx.Response:
        hdrs = {k.lower(): v for k, v in request.headers.items()}
        assert "cookie" not in hdrs and "origin" not in hdrs
        seen.append((str(request.url), hdrs))
        path = request.url.path

        # Valid 2-hop redirect chain -> succeeds
        if path == "/hop0":
            return httpx.Response(
                301, headers={"Location": "https://upos-sz-mirrorcos.bilivideo.com/hop1"}
            )
        if path == "/hop1":
            return httpx.Response(
                307, headers={"Location": "https://upos-hz-mirrorakam.akamaized.net/hop2"}
            )
        if path == "/hop2":
            return httpx.Response(200, content=b"two-hop-ok")

        # 3-hop redirect chain exceeds CDN_MAX_REDIRECTS=2 -> rejected
        if path == "/loop0":
            return httpx.Response(
                302, headers={"Location": "https://upos-sz-mirrorcos.bilivideo.com/loop1"}
            )
        if path == "/loop1":
            return httpx.Response(
                302, headers={"Location": "https://upos-sz-mirrorcos.bilivideo.com/loop2"}
            )
        if path == "/loop2":
            return httpx.Response(
                302, headers={"Location": "https://upos-sz-mirrorcos.bilivideo.com/loop3"}
            )

        # Evil / downgrade / non-443 non-MCDN redirects
        if path == "/to-evil":
            return httpx.Response(302, headers={"Location": "https://evil.example/secret"})
        if path == "/to-http":
            return httpx.Response(
                302, headers={"Location": "http://upos-sz-mirrorcos.bilivideo.com/clear"}
            )
        if path == "/to-private-mcdn":
            return httpx.Response(
                302,
                headers={"Location": "https://xy127x0x0x1xy.mcdn.bilivideo.cn:8082/local"},
            )
        if path == "/timeout":
            raise httpx.ReadTimeout("simulated timeout", request=request)
        if path == "/http567":
            return httpx.Response(567)
        if path == "/http403":
            return httpx.Response(403)
        if path == "/ok":
            return httpx.Response(200, content=b"backup-ok")
        if path == "/oversized":
            return httpx.Response(200, headers={"Content-Length": "99999"}, content=b"x")
        raise AssertionError(f"Unexpected request: {request.url}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "redir", http_client=client)
    try:
        # 1. Exactly 2 bounded redirect hops to allowlisted CDN hosts succeed
        written = await collector._download_cdn_stream(
            ["https://upos-sz-mirrorhwo1.bilivideo.com/hop0"], dest, max_bytes=1024
        )
        assert written == len(b"two-hop-ok")
        assert dest.read_bytes() == b"two-hop-ok"

        # 2. >2 redirect hops on candidate 0 rejected cleanly and fails over to candidate 1
        seen.clear()
        written2 = await collector._download_cdn_stream(
            [
                "https://upos-sz-mirrorcos.bilivideo.com/loop0",
                "https://upos-sz-estgoss.bilivideo.com/ok",
            ],
            dest,
            max_bytes=1024,
        )
        assert written2 == len(b"backup-ok")
        assert not any("/loop3" in url for url, _ in seen)

        # 3. 3-hop redirect with NO backup raises video_download_network_forbidden
        with pytest.raises(CollectorError, match="video_download_network_forbidden"):
            await collector._download_cdn_stream(
                ["https://upos-sz-mirrorcos.bilivideo.com/loop0"], dest, max_bytes=1024
            )

        # 4. Forbidden redirect targets (evil host, HTTP downgrade, private MCDN) NEVER fetched,
        # and fail over cleanly to a valid backup candidate
        seen.clear()
        written3 = await collector._download_cdn_stream(
            [
                "https://upos-sz-mirrorhwo1.bilivideo.com/to-evil",
                "https://upos-sz-mirrorhwo1.bilivideo.com/to-http",
                "https://upos-sz-mirrorhwo1.bilivideo.com/to-private-mcdn",
                "https://upos-sz-mirrorcos.bilivideo.com/http403",
                "https://upos-sz-mirrorcos.bilivideo.com/http567",
                "https://upos-sz-mirrorcos.bilivideo.com/timeout",
                "https://upos-sz-estgoss.bilivideo.com/ok",
            ],
            dest,
            max_bytes=1024,
        )
        assert written3 == len(b"backup-ok")
        assert not any(
            bad in url for url, _ in seen for bad in ("evil.example", "http://", "xy127x0x0x1xy")
        )

        # 5. Forbidden redirect with NO backup raises video_download_network_forbidden
        with pytest.raises(CollectorError, match="video_download_network_forbidden"):
            await collector._download_cdn_stream(
                ["https://upos-sz-mirrorhwo1.bilivideo.com/to-evil"], dest, max_bytes=1024
            )

        # 6. Oversized stream still propagates video_download_size immediately
        with pytest.raises(CollectorError, match="video_download_size"):
            await collector._download_cdn_stream(
                ["https://upos-sz-mirrorcos.bilivideo.com/oversized"], dest, max_bytes=1024
            )
    finally:
        await collector.close()
        await client.aclose()


async def test_pinned_public_transport_and_dns_ssrf_rejection(tmp_path: Path) -> None:
    """Verify public-IP DNS pinning, Host+SNI preservation, and non-public IP rejection."""
    inner_requests: list[httpx.Request] = []

    class RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            inner_requests.append(request)
            return httpx.Response(200, content=b"pinned-ok")

    dns_table: dict[str, list[str]] = {
        "upos-sz-mirrorcoso1.bilivideo.com": ["240e:ff:e020:99b::1", "116.196.147.62"],
        "xy106x108x58x40xy.mcdn.bilivideo.cn": ["106.108.58.40"],
        "evil-rebind.mcdn.bilivideo.cn": ["116.196.147.62", "192.168.1.1"],
        "loopback.mcdn.bilivideo.cn": ["127.0.0.1"],
        "cgnat.mcdn.bilivideo.cn": ["100.64.0.1"],
        "linklocal.mcdn.bilivideo.cn": ["169.254.169.254"],
        "ipv6local.mcdn.bilivideo.cn": ["fe80::1"],
        "ipv6mapped.mcdn.bilivideo.cn": ["::ffff:127.0.0.1"],
    }

    async def fake_dns(host: str, port: int) -> list[str]:
        _ = port
        return dns_table[host]

    transport = _PinnedPublicTransport(inner=RecordingTransport(), dns_resolver=fake_dns)
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
        # 1. Official :443 dual-stack prefers IPv4 first with Host + TLS SNI preserved
        resp1 = await client.get("https://upos-sz-mirrorcoso1.bilivideo.com/v.m4s")
        assert resp1.status_code == 200
        req1 = inner_requests[-1]
        assert str(req1.url) == "https://116.196.147.62/v.m4s"
        assert req1.headers["host"] == "upos-sz-mirrorcoso1.bilivideo.com"
        assert req1.headers["connection"] == "close"
        assert req1.extensions["sni_hostname"] == "upos-sz-mirrorcoso1.bilivideo.com"

        # 2. Official MCDN high-port pins IP, keeps host:port Host header and hostname SNI
        resp2 = await client.get("https://xy106x108x58x40xy.mcdn.bilivideo.cn:8082/a.m4s")
        assert resp2.status_code == 200
        req2 = inner_requests[-1]
        assert str(req2.url) == "https://106.108.58.40:8082/a.m4s"
        assert req2.headers["host"] == "xy106x108x58x40xy.mcdn.bilivideo.cn:8082"
        assert req2.extensions["sni_hostname"] == "xy106x108x58x40xy.mcdn.bilivideo.cn"

        # 3. Non-HTTPS, non-MCDN high port, and ANY non-public resolved IP are blocked pre-connect
        before_count = len(inner_requests)
        for blocked_url in (
            "http://upos-sz-mirrorcoso1.bilivideo.com/v.m4s",
            "https://upos-sz-mirrorcoso1.bilivideo.com:8082/v.m4s",
            "https://evil-rebind.mcdn.bilivideo.cn:8082/a.m4s",
            "https://loopback.mcdn.bilivideo.cn:8082/a.m4s",
            "https://cgnat.mcdn.bilivideo.cn:8082/a.m4s",
            "https://linklocal.mcdn.bilivideo.cn:8082/a.m4s",
            "https://ipv6local.mcdn.bilivideo.cn:8082/a.m4s",
            "https://ipv6mapped.mcdn.bilivideo.cn:8082/a.m4s",
        ):
            with pytest.raises(CollectorError, match="video_download_network_forbidden"):
                await client.get(blocked_url)
        assert len(inner_requests) == before_count

    # 4. In _download_cdn_stream, DNS SSRF on candidate 0 fails over cleanly to valid candidate 1
    seen_http_hosts: list[str] = []

    def cdn_handler(request: httpx.Request) -> httpx.Response:
        seen_http_hosts.append(request.url.host)
        return httpx.Response(200, content=b"clean-cdn")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(cdn_handler))
    collector = BiliCollector(
        min_interval=0.0,
        temp_dir=tmp_path / "dns_failover",
        http_client=mock_client,
        dns_resolver=fake_dns,
    )
    dest = tmp_path / "dns_track.m4s"
    try:
        written = await collector._download_cdn_stream(
            [
                "https://evil-rebind.mcdn.bilivideo.cn:8082/a.m4s",
                "https://upos-sz-mirrorcoso1.bilivideo.com/a.m4s",
            ],
            dest,
            max_bytes=1024,
        )
        assert written == len(b"clean-cdn")
        assert seen_http_hosts == ["upos-sz-mirrorcoso1.bilivideo.com"]

        # When ALL candidates resolve to non-public IPs -> video_download_network_forbidden
        with pytest.raises(CollectorError, match="video_download_network_forbidden"):
            await collector._download_cdn_stream(
                ["https://loopback.mcdn.bilivideo.cn:8082/a.m4s"],
                dest,
                max_bytes=1024,
            )
    finally:
        await collector.close()
        await mock_client.aclose()


async def test_ytdlp_fallback_prefers_official_cdn_and_skips_pcdn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When playurl fails and yt-dlp fallback runs, format selector prefers official mirrors."""
    captured_argvs: list[list[str]] = []

    def fail_playurl(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async def fake_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = env, wait_limit
        tool = Path(argv[0]).name
        if "yt-dlp" in tool or "yt_dlp" in " ".join(argv):
            captured_argvs.append(argv)
            out_template = argv[argv.index("-o") + 1]
            out_path = Path(out_template.replace("%(ext)s", "mp4"))
            await asyncio.to_thread(out_path.write_bytes, b"\x00\x00\x00\x18ftypmp42" + b"Y" * 512)
            return 0, b"", b""
        if tool == "ffmpeg":
            await asyncio.to_thread(Path(argv[-1]).write_bytes, b"staged-media-bytes")
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "60.0", "format_name": "mp4"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(fail_playurl))
    collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path / "ytdlp_fb", http_client=client)
    monkeypatch.setattr(collector, "_exec_bounded", fake_exec)
    try:
        res_v = await collector.video_fetch({"bvid": TEST_BVID, "mode": "video_mp4"})
        assert res_v["mode"] == "video_mp4"
        await collector.media_release({"media_id": res_v["media_id"]})

        res_a = await collector.video_fetch({"bvid": TEST_BVID, "mode": "audio_keyframes"})
        assert res_a["mode"] == "audio_keyframes"
        await collector.media_release({"media_id": res_a["media_id"]})

        assert len(captured_argvs) == 2
        v_argv, a_argv = captured_argvs
        assert v_argv[v_argv.index("--format") + 1] == MEDIA_YTDLP_VIDEO_FORMAT
        assert a_argv[a_argv.index("--format") + 1] == MEDIA_YTDLP_AUDIO_FORMAT
        assert v_argv[v_argv.index("--retries") + 1] == "1"
        assert a_argv[a_argv.index("--retries") + 1] == "1"
        assert "bilivideo" in MEDIA_YTDLP_VIDEO_FORMAT and "akamaized" in MEDIA_YTDLP_VIDEO_FORMAT
        assert "mcdn" in MEDIA_YTDLP_VIDEO_FORMAT
    finally:
        await collector.close()
        await client.aclose()


async def test_cdn_redirect_set_cookie_never_leaks_to_next_hop_or_pinned_transport(
    tmp_path: Path,
) -> None:
    """302 + Set-Cookie on CDN hop 0 (or pre-existing CookieJar) leaks ZERO Cookie/Origin."""
    seen_hops: list[tuple[str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hops.append((str(request.url), {k.lower(): v for k, v in request.headers.items()}))
        if request.url.path == "/hop0":
            return httpx.Response(
                302,
                headers={
                    "Location": "https://upos-sz-mirrorcoso1.bilivideo.com/hop1",
                    "Set-Cookie": "track=leak; Domain=.bilivideo.com; Path=/",
                },
            )
        if request.url.path == "/hop1":
            return httpx.Response(
                200,
                content=b"cookie-free-bytes",
                headers={"Set-Cookie": "after=leak2; Domain=.bilivideo.com; Path=/"},
            )
        raise AssertionError(f"Unexpected request: {request.url}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    # Pre-seed the mutable CookieJar to simulate prior Set-Cookie on the shared client.
    client.cookies.set("SESSDATA", "preseeded-secret", domain=".bilivideo.com", path="/")
    collector = BiliCollector(
        min_interval=0.0, temp_dir=tmp_path / "cookie_iso", http_client=client
    )
    dest = tmp_path / "clean.m4s"
    try:
        written = await collector._download_cdn_stream(
            ["https://upos-sz-mirrorhwo1.bilivideo.com/hop0"],
            dest,
            max_bytes=1024,
        )
        assert written == len(b"cookie-free-bytes")
        assert len(seen_hops) == 2
        for _, hdrs in seen_hops:
            assert "cookie" not in hdrs
            assert "origin" not in hdrs
        assert len(client.cookies) == 0
    finally:
        await collector.close()
        await client.aclose()

    # Defense-in-depth: _PinnedPublicTransport strips Cookie & Origin for CDN hosts too.
    recorded: list[httpx.Request] = []

    class RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            recorded.append(request)
            return httpx.Response(200, content=b"ok")

    async def fake_dns(host: str, port: int) -> list[str]:
        _ = host, port
        return ["116.196.147.62"]

    transport = _PinnedPublicTransport(inner=RecordingTransport(), dns_resolver=fake_dns)
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as pinned_client:
        await pinned_client.get(
            "https://upos-sz-mirrorcoso1.bilivideo.com/v.m4s",
            headers={"Cookie": "SESSDATA=must-strip", "Origin": "https://www.bilibili.com"},
        )
        # Non-CDN API host retains explicit Cookie + Origin headers as required.
        await pinned_client.get(
            "https://api.bilibili.com/x/web-interface/nav",
            headers={"Cookie": "SESSDATA=api-ok", "Origin": "https://www.bilibili.com"},
        )
    cdn_hdrs = {k.lower(): v for k, v in recorded[0].headers.items()}
    api_hdrs = {k.lower(): v for k, v in recorded[1].headers.items()}
    assert "cookie" not in cdn_hdrs and "origin" not in cdn_hdrs
    assert api_hdrs["cookie"] == "SESSDATA=api-ok"
    assert api_hdrs["origin"] == "https://www.bilibili.com"


async def test_download_dash_candidates_wall_clock_cap_and_partial_file_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify bounded wall-clock cap on _download_dash_candidates and zero lingering temp files."""
    # 1. Wall-clock cap stops multi-track stalls swiftly and removes partial dest
    import time

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        _ = request
        await asyncio.sleep(5.0)
        return httpx.Response(200, content=b"too-late")

    slow_client = httpx.AsyncClient(transport=httpx.MockTransport(slow_handler))
    slow_collector = BiliCollector(
        min_interval=0.0, temp_dir=tmp_path / "slow_jobs", http_client=slow_client
    )
    slow_dest = tmp_path / "stalled.m4s"
    try:
        t0 = time.monotonic()
        with pytest.raises(CollectorError, match="video_download_timeout"):
            await slow_collector._download_dash_candidates(
                [
                    {"urls": ["https://upos-sz-mirrorcoso1.bilivideo.com/t0.m4s"]},
                    {"urls": ["https://upos-sz-estgoss.bilivideo.com/t1.m4s"]},
                ],
                slow_dest,
                max_bytes=1024,
                max_total_seconds=0.15,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0
        assert not slow_dest.exists()
    finally:
        await slow_collector.close()
        await slow_client.aclose()

    # 2. Partial dest is unlinked on video_download_size and mid-stream CancelledError
    chunk_started = asyncio.Event()

    class OversizeStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"A" * 600
            yield b"B" * 600

        async def aclose(self) -> None:
            return None

    class CancelStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"C" * 200
            chunk_started.set()
            await asyncio.sleep(5.0)

        async def aclose(self) -> None:
            return None

    def stream_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oversize":
            return httpx.Response(200, stream=OversizeStream())
        if request.url.path == "/cancel":
            return httpx.Response(200, stream=CancelStream())
        raise AssertionError(f"Unexpected request: {request.url}")

    stream_client = httpx.AsyncClient(transport=httpx.MockTransport(stream_handler))
    stream_collector = BiliCollector(
        min_interval=0.0, temp_dir=tmp_path / "stream_jobs", http_client=stream_client
    )
    oversize_dest = tmp_path / "oversize.m4s"
    cancel_dest = tmp_path / "cancel.m4s"
    try:
        with pytest.raises(CollectorError, match="video_download_size"):
            await stream_collector._download_cdn_stream(
                ["https://upos-sz-mirrorcoso1.bilivideo.com/oversize"],
                oversize_dest,
                max_bytes=1000,
            )
        assert not oversize_dest.exists()

        task = asyncio.create_task(
            stream_collector._download_cdn_stream(
                ["https://upos-sz-mirrorcoso1.bilivideo.com/cancel"],
                cancel_dest,
                max_bytes=10_000,
            )
        )
        await asyncio.wait_for(chunk_started.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not cancel_dest.exists()
    finally:
        await stream_collector.close()
        await stream_client.aclose()

    # 3. durl video_download_size + mode="auto" fallback leaves ZERO staged.mp4 in job_dir
    durl_job_files_during_audio: list[str] = []

    def durl_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.bilibili.com":
            if request.url.path == "/x/web-interface/nav":
                return _wbi_nav_response()
            if request.url.path == "/x/web-interface/view":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "bvid": TEST_BVID,
                            "cid": 7777,
                            "duration": 120,
                            "pages": [{"page": 1, "cid": 7777, "duration": 120}],
                        },
                    },
                )
            if request.url.path == "/x/player/wbi/playurl":
                return httpx.Response(
                    200,
                    json={
                        "code": 0,
                        "data": {
                            "durl": [
                                {"url": "https://upos-sz-mirrorcoso1.bilivideo.com/big_durl.mp4"}
                            ]
                        },
                    },
                )
            if request.url.path == "/x/player/videoshot":
                return httpx.Response(200, json={"code": 0, "data": {"image": []}})
        if request.url.path == "/big_durl.mp4":
            return httpx.Response(200, stream=OversizeStream())
        raise AssertionError(f"Unexpected request: {request.url}")

    async def fake_durl_exec(
        argv: list[str], *, cwd: Path, env: dict[str, str], wait_limit: float
    ) -> tuple[int, bytes, bytes]:
        _ = env, wait_limit
        tool = Path(argv[0]).name
        if "yt-dlp" in tool or "yt_dlp" in " ".join(argv):
            names = await asyncio.to_thread(lambda: sorted(p.name for p in cwd.iterdir()))
            durl_job_files_during_audio.extend(names)
            out_template = argv[argv.index("-o") + 1]
            out_path = Path(out_template.replace("%(ext)s", "m4a"))
            await asyncio.to_thread(out_path.write_bytes, b"audio-raw")
            return 0, b"", b""
        if tool == "ffmpeg":
            await asyncio.to_thread(Path(argv[-1]).write_bytes, b"ID3-audio-bytes")
            return 0, b"", b""
        if tool == "ffprobe":
            return (
                0,
                json.dumps({"format": {"duration": "120.0", "format_name": "mp3"}}).encode(),
                b"",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    durl_client = httpx.AsyncClient(transport=httpx.MockTransport(durl_handler))
    durl_collector = BiliCollector(
        min_interval=0.0, temp_dir=tmp_path / "durl_jobs", http_client=durl_client
    )
    monkeypatch.setattr(durl_collector, "_exec_bounded", fake_durl_exec)
    try:
        res = await durl_collector.video_fetch(
            {"bvid": TEST_BVID, "mode": "auto", "max_video_bytes": 1024}
        )
        assert res["mode"] == "audio_keyframes"
        assert "staged.mp4" not in durl_job_files_during_audio
    finally:
        await durl_collector.close()
        await durl_client.aclose()
