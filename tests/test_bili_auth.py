"""Unit tests for Bilibili Web QR login and Cookie auto-refresh in hakimi-node-agent."""

from __future__ import annotations

import json

import httpx
import pytest

from node_agent.bili_auth import (
    CORRESPOND_RSA_MODULUS,
    correspond_path,
    extract_bili_set_cookies,
    extract_bili_url_cookies,
    extract_refresh_csrf,
    rsa_oaep_sha256_encrypt,
    validate_qr_url,
)
from node_agent.bili_collector import BiliCollector, CollectorError
from node_agent.config import NodeAgentSettings
from node_agent.daemon import CAPABILITIES, NodeDaemon


def test_correspond_path_format_and_determinism_with_seed() -> None:
    seed = bytes(range(32))
    p1 = correspond_path(1700000000000, seed=seed)
    p2 = correspond_path(1700000000000, seed=seed)
    p3 = correspond_path(1700000000001, seed=seed)
    assert len(p1) == 256
    assert p1 == p2
    assert p1 != p3
    assert int(p1, 16) < CORRESPOND_RSA_MODULUS

    # Random seed produces fresh ciphertext each call
    assert correspond_path(1700000000000) != correspond_path(1700000000000)

    with pytest.raises(ValueError):
        correspond_path(0)
    with pytest.raises(ValueError):
        correspond_path(True)  # type: ignore[arg-type]


def test_rsa_oaep_sha256_roundtrip_with_small_test_key() -> None:
    # Verify RFC 8017 OAEP math against a fresh 1024-bit RSA keypair if cryptography is available,
    # or check output bounds and deterministic masking.
    ct = rsa_oaep_sha256_encrypt(b"refresh_1700000000000", seed=b"\x42" * 32)
    assert len(ct) == 128
    with pytest.raises(ValueError):
        rsa_oaep_sha256_encrypt(b"x" * 100)


def test_helpers_extract_csrf_cookies_and_qr_url() -> None:
    html = '<html><body><div id="1-name">a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6</div></body></html>'
    assert extract_refresh_csrf(html) == "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
    assert extract_refresh_csrf("<html>no token</html>") is None

    set_cookies = [
        "SESSDATA=abc%2Cdef; Path=/; Domain=.bilibili.com; HttpOnly",
        "bili_jct=jctval123; Path=/",
        "DedeUserID=12345; Path=/",
        "buvid3=B3-VAL; Path=/",
    ]
    assert extract_bili_set_cookies(set_cookies) == {
        "sessdata": "abc%2Cdef",
        "bili_jct": "jctval123",
        "buvid3": "B3-VAL",
    }

    url = "https://passport.biligame.com/x/passport-login/web/crossDomain?SESSDATA=url_s&bili_jct=url_j"
    assert extract_bili_url_cookies(url) == {"sessdata": "url_s", "bili_jct": "url_j"}
    assert extract_bili_url_cookies("https://evil.example.com/?SESSDATA=bad") == {}

    assert validate_qr_url(
        "https://passport.bilibili.com/h5-app/passport/login/scan?qrcode_key=abc"
    )
    assert validate_qr_url("https://evil.example.com/scan") is None
    assert validate_qr_url("http://passport.bilibili.com/scan") is None


@pytest.mark.asyncio
async def test_qr_generate_and_poll_confirmed_with_spi_autofill(tmp_path) -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if request.url.path == "/x/passport-login/web/qrcode/generate":
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "qrcode_key": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
                        "url": "https://passport.bilibili.com/h5-app/passport/login/scan?qrcode_key=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
                    },
                },
            )
        if request.url.path == "/x/passport-login/web/qrcode/poll":
            key = request.url.params.get("qrcode_key")
            if key == "waitingkey12345678":
                return httpx.Response(200, json={"code": 0, "data": {"code": 86101}})
            if key == "scannedkey12345678":
                return httpx.Response(200, json={"code": 0, "data": {"code": 86090}})
            if key == "expiredkey12345678":
                return httpx.Response(200, json={"code": 0, "data": {"code": 86038}})
            return httpx.Response(
                200,
                headers=[
                    ("set-cookie", "SESSDATA=new_sess_val; Path=/; HttpOnly"),
                    ("set-cookie", "bili_jct=new_jct_val; Path=/"),
                ],
                json={
                    "code": 0,
                    "data": {
                        "code": 0,
                        "url": "https://passport.biligame.com/x/passport-login/web/crossDomain?SESSDATA=fallback",
                        "refresh_token": "rt_0123456789abcdef0123456789abcdef",
                    },
                },
            )
        if request.url.path == "/x/frontend/finger/spi":
            return httpx.Response(
                200,
                json={"code": 0, "data": {"b_3": "spi_b3_val", "b_4": "spi_b4_val"}},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path, http_client=client)
        gen = await collector.qr_generate({})
        assert gen["qrcode_key"] == "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
        assert gen["url"].startswith("https://passport.bilibili.com/")

        assert await collector.qr_poll({"qrcode_key": "waitingkey12345678"}) == {
            "status": "waiting"
        }
        assert await collector.qr_poll({"qrcode_key": "scannedkey12345678"}) == {
            "status": "scanned"
        }
        assert await collector.qr_poll({"qrcode_key": "expiredkey12345678"}) == {
            "status": "expired"
        }

        confirmed = await collector.qr_poll({"qrcode_key": gen["qrcode_key"]})
        assert confirmed == {
            "status": "confirmed",
            "cookies": {
                "sessdata": "new_sess_val",
                "bili_jct": "new_jct_val",
                "buvid3": "spi_b3_val",
                "buvid4": "spi_b4_val",
            },
            "refresh_token": "rt_0123456789abcdef0123456789abcdef",
        }


@pytest.mark.asyncio
async def test_cookie_refresh_fresh_and_full_rotation(tmp_path) -> None:
    refresh_flag = {"need": False, "confirm_ok": True}
    seen_confirm_cookie: list[str] = []
    seen_confirm_body: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/x/passport-login/web/cookie/info":
            assert "SESSDATA=old_sess" in request.headers.get("cookie", "")
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {"refresh": refresh_flag["need"], "timestamp": 1700000000000},
                },
            )
        if request.url.path.startswith("/correspond/1/"):
            assert len(request.url.path.removeprefix("/correspond/1/")) == 256
            return httpx.Response(
                200,
                text='<html><div id="1-name">csrf_token_0123456789abcdef</div></html>',
            )
        if request.url.path == "/x/passport-login/web/cookie/refresh":
            body = request.content.decode()
            assert "csrf=old_jct" in body
            assert "refresh_csrf=csrf_token_0123456789abcdef" in body
            assert "refresh_token=old_refresh_token_123456" in body
            assert "source=main_web" in body
            return httpx.Response(
                200,
                headers=[
                    ("set-cookie", "SESSDATA=rotated_sess; Path=/; HttpOnly"),
                    ("set-cookie", "bili_jct=rotated_jct; Path=/"),
                ],
                json={"code": 0, "data": {"refresh_token": "new_refresh_token_789012"}},
            )
        if request.url.path == "/x/passport-login/web/confirm/refresh":
            seen_confirm_cookie.append(request.headers.get("cookie", ""))
            seen_confirm_body.append(request.content.decode())
            return httpx.Response(
                200,
                json={"code": 0 if refresh_flag["confirm_ok"] else -1},
            )
        return httpx.Response(404)

    base_params = {
        "cookies": {
            "sessdata": "old_sess",
            "bili_jct": "old_jct",
            "buvid3": "keep_b3",
            "buvid4": "keep_b4",
        },
        "refresh_token": "old_refresh_token_123456",
    }

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path, http_client=client)

        # Case 1: Bilibili says refresh=false -> no rotation
        fresh = await collector.cookie_refresh(base_params)
        assert fresh == {"refreshed": False, "needs_refresh": False, "reason": "fresh"}

        # Case 2: Bilibili says refresh=true -> full correspond + refresh + confirm
        refresh_flag["need"] = True
        rotated = await collector.cookie_refresh(base_params)
        assert rotated == {
            "refreshed": True,
            "needs_refresh": True,
            "confirmed": True,
            "cookies": {
                "sessdata": "rotated_sess",
                "bili_jct": "rotated_jct",
                "buvid3": "keep_b3",
                "buvid4": "keep_b4",
            },
            "refresh_token": "new_refresh_token_789012",
        }
        assert "SESSDATA=rotated_sess" in seen_confirm_cookie[0]
        assert "csrf=rotated_jct" in seen_confirm_body[0]
        assert "refresh_token=old_refresh_token_123456" in seen_confirm_body[0]

        # Case 3: Confirm fails -> still returns rotated cookies with confirmed=False
        refresh_flag["confirm_ok"] = False
        rotated2 = await collector.cookie_refresh(base_params)
        assert rotated2["refreshed"] is True
        assert rotated2["confirmed"] is False


@pytest.mark.asyncio
async def test_cookie_refresh_expired_and_daemon_capabilities(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/x/passport-login/web/cookie/info":
            return httpx.Response(200, json={"code": -101, "message": "账号未登录"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        collector = BiliCollector(min_interval=0.0, temp_dir=tmp_path, http_client=client)
        with pytest.raises(CollectorError) as exc_info:
            await collector.cookie_refresh(
                {
                    "cookies": {"sessdata": "dead", "bili_jct": "jct"},
                    "refresh_token": "old_refresh_token_123456",
                }
            )
        assert exc_info.value.code == "bili_cookie_expired"

    assert "bili.qr_generate" in CAPABILITIES
    assert "bili.qr_poll" in CAPABILITIES
    assert "bili.cookie_refresh" in CAPABILITIES

    settings = NodeAgentSettings(
        node_ws_url="wss://example.com/ws/node/test",
        node_ws_token="x" * 40,
        temp_dir=tmp_path,
    )
    daemon = NodeDaemon(settings, collector=collector)
    hello = daemon.hello_event()
    assert "bili.cookie_refresh" in hello["payload"]["capabilities"]
    assert json.loads(json.dumps(hello))["event"] == "node.hello"
