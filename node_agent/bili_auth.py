"""Pure-stdlib Bilibili Web QR login and Cookie auto-refresh helpers.

Zero third-party crypto dependencies: implements RFC 8017 RSAES-OAEP-SHA256
encryption against Bilibili's fixed 1024-bit CorrespondPath public key.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

PASSPORT_ORIGIN = "https://passport.bilibili.com"
WEB_ORIGIN = "https://www.bilibili.com"
QR_GENERATE_PATH = "/x/passport-login/web/qrcode/generate"
QR_POLL_PATH = "/x/passport-login/web/qrcode/poll"
COOKIE_INFO_PATH = "/x/passport-login/web/cookie/info"
COOKIE_REFRESH_PATH = "/x/passport-login/web/cookie/refresh"
COOKIE_CONFIRM_PATH = "/x/passport-login/web/confirm/refresh"
CORRESPOND_PREFIX = "/correspond/1/"

QR_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
REFRESH_CSRF_RE = re.compile(r'<div\s+id="1-name">([A-Za-z0-9_-]{16,128})</div>')
_COOKIE_EXTRACT_MAP = {
    "SESSDATA": "sessdata",
    "bili_jct": "bili_jct",
    "buvid3": "buvid3",
    "buvid4": "buvid4",
}

PASSPORT_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Referer": "https://www.bilibili.com/",
    "Origin": "https://www.bilibili.com",
}

# Fixed 1024-bit RSA public key published by Bilibili Web for CorrespondPath.
CORRESPOND_RSA_MODULUS_HEX = (
    "cb81dd8e02470656da04dd38544446e2a3412051cfe9adc6a330a5ef90228509"
    "684960970b91c3360ca29c49e1690ff8fa068cb9dfc6179d1e9585cb9424e847"
    "db1ef59f33e37dd4dca8ccfb7631ee9b4a92640d00c8204300152a0ab7cd8028"
    "89d3445aec69918fe6022b534912e7b095be3424dad1ba81145e969b533181f1"
)
CORRESPOND_RSA_MODULUS = int(CORRESPOND_RSA_MODULUS_HEX, 16)
CORRESPOND_RSA_EXPONENT = 65537
_SHA256_EMPTY_DIGEST = hashlib.sha256(b"").digest()


def _mgf1_sha256(seed: bytes, mask_len: int) -> bytes:
    """RFC 8017 Appendix B.2.1 MGF1 using SHA-256."""
    h_len = 32
    chunks: list[bytes] = []
    for counter in range(math.ceil(mask_len / h_len)):
        chunks.append(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
    return b"".join(chunks)[:mask_len]


def rsa_oaep_sha256_encrypt(
    message: bytes,
    *,
    modulus: int = CORRESPOND_RSA_MODULUS,
    exponent: int = CORRESPOND_RSA_EXPONENT,
    seed: bytes | None = None,
) -> bytes:
    """Encrypt ``message`` with RFC 8017 RSAES-OAEP (SHA-256 / MGF1-SHA-256 / empty label)."""
    k = (modulus.bit_length() + 7) // 8
    h_len = 32
    if len(message) > k - 2 * h_len - 2:
        raise ValueError("message too long for RSA-OAEP modulus")
    if seed is None:
        seed_bytes = os.urandom(h_len)
    else:
        if len(seed) != h_len:
            raise ValueError("OAEP seed must be 32 bytes")
        seed_bytes = seed
    ps = b"\x00" * (k - len(message) - 2 * h_len - 2)
    db = _SHA256_EMPTY_DIGEST + ps + b"\x01" + message
    db_mask = _mgf1_sha256(seed_bytes, k - h_len - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask, strict=True))
    seed_mask = _mgf1_sha256(masked_db, h_len)
    masked_seed = bytes(a ^ b for a, b in zip(seed_bytes, seed_mask, strict=True))
    em = b"\x00" + masked_seed + masked_db
    m_int = int.from_bytes(em, "big")
    c_int = pow(m_int, exponent, modulus)
    return c_int.to_bytes(k, "big")


def correspond_path(timestamp_ms: int, *, seed: bytes | None = None) -> str:
    """Compute Bilibili's 256-hex-char CorrespondPath for ``refresh_<timestamp_ms>``."""
    if isinstance(timestamp_ms, bool) or not isinstance(timestamp_ms, int) or timestamp_ms <= 0:
        raise ValueError("invalid_timestamp_ms")
    payload = f"refresh_{timestamp_ms}".encode("ascii")
    return rsa_oaep_sha256_encrypt(payload, seed=seed).hex()


def extract_refresh_csrf(html: str) -> str | None:
    """Extract Bilibili ``refresh_csrf`` token from ``/correspond/1/<path>`` HTML."""
    if not isinstance(html, str) or not html:
        return None
    match = REFRESH_CSRF_RE.search(html)
    return match.group(1) if match else None


def is_valid_token_value(value: Any, *, max_len: int = 4096) -> bool:
    """Return True if value is a non-empty printable ASCII cookie/token without semicolons."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_len
        and not any(ord(ch) < 33 or ord(ch) > 126 or ch in ";\r\n" for ch in value)
    )


def extract_bili_set_cookies(set_cookie_headers: list[str]) -> dict[str, str]:
    """Parse Bilibili credential cookies from HTTP ``Set-Cookie`` headers."""
    found: dict[str, str] = {}
    for header in set_cookie_headers:
        if not isinstance(header, str) or "=" not in header:
            continue
        pair = header.split(";", 1)[0].strip()
        if "=" not in pair:
            continue
        name, raw_val = pair.split("=", 1)
        canonical = _COOKIE_EXTRACT_MAP.get(name.strip())
        if canonical is None:
            continue
        val = raw_val.strip()
        if is_valid_token_value(val):
            found[canonical] = val
    return found


def extract_bili_url_cookies(raw_url: Any) -> dict[str, str]:
    """Fallback extractor for Bilibili QR poll redirect URL query parameters."""
    if not isinstance(raw_url, str) or not raw_url:
        return {}
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return {}
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (
        host.endswith(".bilibili.com") or host == "bilibili.com" or host.endswith(".biligame.com")
    ):
        return {}
    qs = parse_qs(parsed.query, keep_blank_values=False)
    found: dict[str, str] = {}
    for raw_name, canonical in _COOKIE_EXTRACT_MAP.items():
        vals = qs.get(raw_name)
        if vals and is_valid_token_value(vals[0]):
            found[canonical] = vals[0]
    return found


ALLOWED_QR_HOSTS = frozenset({"passport.bilibili.com", "account.bilibili.com"})


def validate_qr_url(raw_url: Any) -> str | None:
    """Verify Bilibili QR login URL stays strictly on official Bilibili auth hosts."""
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 512:
        return None
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_url):
        return None
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() not in ALLOWED_QR_HOSTS
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return raw_url
