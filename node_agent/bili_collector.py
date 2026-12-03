"""SSRF-proof Bilibili domestic collector and local media compressor."""

from __future__ import annotations

import asyncio
import base64
import binascii
import functools
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import stat
import sys
import time
import uuid
import warnings
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urljoin, urlsplit

import httpx
from PIL import Image, ImageOps, UnidentifiedImageError

from .bili_auth import (
    COOKIE_CONFIRM_PATH,
    COOKIE_INFO_PATH,
    COOKIE_REFRESH_PATH,
    CORRESPOND_PREFIX,
    PASSPORT_ORIGIN,
    QR_GENERATE_PATH,
    QR_KEY_RE,
    QR_POLL_PATH,
    WEB_ORIGIN,
    correspond_path,
    extract_bili_set_cookies,
    extract_bili_url_cookies,
    extract_refresh_csrf,
    is_valid_token_value,
    validate_qr_url,
)
from .bili_danmaku import (
    DANMAKU_DEFAULT_MAX_ITEMS,
    DANMAKU_MAX_ITEMS_CAP,
    MAX_SEGMENT_BYTES,
    parse_dm_seg_reply,
    summarize_danmaku,
)

log = logging.getLogger("node_agent.bili")

PUBLIC_API_ORIGIN = "https://api.bilibili.com"
LIVE_API_ORIGIN = "https://api.live.bilibili.com"
VC_API_ORIGIN = "https://api.vc.bilibili.com"
PUBLIC_API_PATHS = frozenset({"/x/web-interface/view", "/x/polymer/web-dynamic/v1/feed/space"})
LIVE_API_PATHS = frozenset({"/room/v1/Room/get_info"})

CHROME_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/136.0.0.0 Safari/537.36"
)
BROWSER_BASE_HEADERS: dict[str, str] = {
    "User-Agent": CHROME_USER_AGENT,
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "Sec-Ch-Ua": '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
}
_ORIGIN_CONFIG: dict[str, tuple[str, str, str]] = {
    "api": (PUBLIC_API_ORIGIN, "https://www.bilibili.com/", "https://www.bilibili.com"),
    "live": (LIVE_API_ORIGIN, "https://live.bilibili.com/", "https://live.bilibili.com"),
    "vc": (VC_API_ORIGIN, "https://message.bilibili.com/", "https://message.bilibili.com"),
}

SHORT_URL_RE = re.compile(r"^https://b23\.tv/[A-Za-z0-9]{1,32}$")
MID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
MEDIA_ID_RE = re.compile(r"^[0-9a-f]{32}$")

REQUEST_GET_PATHS = frozenset(
    {
        "/x/frontend/finger/spi",
        "/x/web-interface/nav",
        "/x/web-interface/wbi/index/top/feed/rcmd",
        "/x/polymer/web-dynamic/v1/feed/all",
        "/x/web-interface/view",
        "/x/player/wbi/v2",
        "/x/v2/reply",
        "/x/v2/reply/reply",
        "/x/web-interface/archive/relation",
        "/x/v3/fav/folder/created/list-all",
        "/x/web-interface/wbi/search/type",
        "/x/web-interface/popular",
        "/x/web-interface/ranking/v2",
        "/x/v2/history/toview",
        "/x/v3/fav/resource/list",
        "/x/web-interface/history/cursor",
        "/x/web-interface/coin/today/exp",
        "/x/relation",
        "/x/msgfeed/reply",
        "/x/msgfeed/at",
        "/x/msgfeed/like",
    }
)
REQUEST_POST_PATHS = frozenset(
    {
        "/x/web-interface/archive/like",
        "/x/v3/fav/resource/deal",
        "/x/web-interface/coin/add",
        "/x/relation/modify",
    }
)
LIVE_REQUEST_GET_PATHS = frozenset({"/xlive/web-ucenter/user/following"})
LIVE_REQUEST_POST_PATHS: frozenset[str] = frozenset()
VC_REQUEST_GET_PATHS = frozenset({"/svr_sync/v1/svr_sync/fetch_session_msgs"})
VC_REQUEST_POST_PATHS = frozenset({"/web_im/v1/web_im/send_msg"})

_BULKY_LIST_SLICES: dict[str, tuple[str, int]] = {
    "/x/web-interface/ranking/v2": ("list", 20),
    "/x/polymer/web-dynamic/v1/feed/all": ("items", 12),
    "/x/web-interface/popular": ("list", 15),
    "/x/web-interface/wbi/search/type": ("result", 10),
    "/x/v2/history/toview": ("list", 20),
    "/x/v3/fav/resource/list": ("medias", 15),
    "/x/web-interface/history/cursor": ("list", 15),
}
BULKY_REQUEST_MAX_BYTES = 2_097_152
BULKY_SLICE_TARGET_BYTES = 150_000

SUBTITLE_HOSTS = frozenset({"aisubtitle.hdslb.com", "i0.hdslb.com", "i1.hdslb.com", "i2.hdslb.com"})
COVER_URL_RE = re.compile(
    r"^https://(?:i[0-2]\.hdslb\.com|archive\.biliimg\.com)/bfs/[A-Za-z0-9_./-]+$"
)
VIDEOSHOT_HOST_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.hdslb\.com$")
VIDEOSHOT_PATH_RE = re.compile(
    r"^/(?:bfs|videoshot[a-z0-9_-]{0,32})/[A-Za-z0-9_./@-]+\.(?:jpe?g|png|webp)$",
    re.IGNORECASE,
)
DYNAMIC_PIC_HOST_RE = re.compile(
    r"^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*\.hdslb\.com|archive\.biliimg\.com)$"
)
DYNAMIC_PIC_PATH_RE = re.compile(r"^/bfs/[A-Za-z0-9_./@-]+$")
BILIVIDEO_HOST_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.bilivideo\.(?:com|cn)$")
MCDN_HOST_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.mcdn\.bilivideo\.(?:com|cn)$")
MCDN_EMBEDDED_IPV4_RE = re.compile(
    r"^xy(\d{1,3})x(\d{1,3})x(\d{1,3})x(\d{1,3})xy\.mcdn\.bilivideo\.(?:com|cn)$"
)
AKAMAI_CDN_HOST_RE = re.compile(r"^upos-[a-z0-9-]+\.akamaized\.net$")
BVID_RE = re.compile(r"^BV[1-9A-HJ-NP-Za-km-z]{10}$")

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_DnsResolver = Callable[[str, int], Awaitable[Sequence[Any]]]
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_RELAY_6TO4_NET = ipaddress.ip_network("192.88.99.0/24")
_BLOCKED_DNS_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
    }
)
_BLOCKED_DNS_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".invalid",
    ".arpa",
    ".lan",
    ".localdomain",
    ".intranet",
    ".corp",
    ".home",
)

WBI_MIXIN = (
    46,
    47,
    18,
    2,
    53,
    8,
    23,
    32,
    15,
    50,
    10,
    31,
    58,
    3,
    45,
    35,
    27,
    43,
    5,
    49,
    33,
    9,
    42,
    19,
    29,
    28,
    14,
    39,
    12,
    38,
    41,
    13,
    37,
    48,
    7,
    16,
    24,
    55,
    40,
    61,
    26,
    17,
    0,
    1,
    60,
    51,
    30,
    4,
    22,
    25,
    54,
    21,
    56,
    59,
    6,
    63,
    57,
    62,
    11,
    36,
    20,
    34,
    44,
    52,
)

PUBLIC_GET_MAX_BYTES = 1_048_576
REQUEST_MAX_BYTES = 524_288
COVER_MAX_DOWNLOAD_BYTES = 8_388_608
COVER_MAX_PIXELS = 25_000_000
COVER_MAX_JPEG_BYTES = 98_304
UPLOAD_BFS_MAX_INPUT_BYTES = 1_500_000
UPLOAD_BFS_MAX_JPEG_BYTES = 524_288
UPLOAD_BFS_ALLOWED_MIMES = frozenset({"image/jpeg", "image/jpg", "image/png", "image/webp"})
UPLOAD_BFS_PATH = "/x/dynamic/feed/draw/upload_bfs"
DYNAMIC_CREATE_PATH = "/x/dynamic/feed/create/dyn"
DYNAMIC_MAX_TEXT_LEN = 500
DYNAMIC_MAX_PICS = 4
DANMAKU_SEG_PATH = "/x/v2/dm/web/seg.so"
PLAYURL_WBI_PATH = "/x/player/wbi/playurl"
STORYBOARD_MAX_VIDEO_BYTES = 40 * 1024 * 1024
STORYBOARD_MAX_JPEG_BYTES = 245_760
STORYBOARD_CELL_W = 320
STORYBOARD_CELL_H = 180
_YTDLP_OFFICIAL_CDN_FILTER = (
    "url~='^https://(([a-z0-9-]+[.])+bilivideo[.](com|cn)"
    "|upos-[a-z0-9-]+[.]akamaized[.]net)(:443)?/'"
)
_YTDLP_NON_MCDN_FILTER = "url!*='.mcdn.bilivideo.'"
_YTDLP_MCDN_CDN_FILTER = (
    "url~='^https://([a-z0-9-]+[.])+mcdn[.]bilivideo[.](com|cn)(:(443|[1-9][0-9]{3,4}))?/'"
)
STORYBOARD_YTDLP_FORMAT = (
    f"worstvideo[ext=mp4][height<=480][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstvideo[ext=mp4][height<=480][{_YTDLP_MCDN_CDN_FILTER}]"
    f"/worstvideo[height<=480][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstvideo[height<=480][{_YTDLP_MCDN_CDN_FILTER}]"
)
MEDIA_YTDLP_AUDIO_FORMAT = (
    f"worstaudio[ext=m4a][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstaudio[ext=m4a][{_YTDLP_MCDN_CDN_FILTER}]"
    f"/worstaudio[{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstaudio[{_YTDLP_MCDN_CDN_FILTER}]"
)
MEDIA_YTDLP_VIDEO_FORMAT = (
    f"worstvideo[ext=mp4][height<=480][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"+worstaudio[ext=m4a][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstvideo[ext=mp4][height<=480][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"+worstaudio[ext=m4a][{_YTDLP_MCDN_CDN_FILTER}]"
    f"/worstvideo[ext=mp4][height<=480][{_YTDLP_MCDN_CDN_FILTER}]"
    f"+worstaudio[ext=m4a][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worstvideo[ext=mp4][height<=480][{_YTDLP_MCDN_CDN_FILTER}]"
    f"+worstaudio[ext=m4a][{_YTDLP_MCDN_CDN_FILTER}]"
    f"/worst[ext=mp4][height<=480][{_YTDLP_OFFICIAL_CDN_FILTER}][{_YTDLP_NON_MCDN_FILTER}]"
    f"/worst[ext=mp4][height<=480][{_YTDLP_MCDN_CDN_FILTER}]"
)
STORYBOARD_YTDLP_MAX_SECONDS = 15 * 60
STORYBOARD_MAX_SECONDS_CAP = 24 * 60 * 60
VIDEOSHOT_MAX_SHEETS = 1000
MAX_PROCESS_OUTPUT_BYTES = 32_768
MEDIA_CHUNK_SIZE = 524_288
MEDIA_TTL_SECONDS = 180.0
MEDIA_DEFAULT_MAX_VIDEO_SECONDS = 900
MEDIA_DEFAULT_MAX_AUDIO_SECONDS = 1800
MEDIA_MAX_AUDIO_SECONDS_CAP = 3600
MEDIA_DEFAULT_MAX_VIDEO_BYTES = 40 * 1024 * 1024
MEDIA_HARD_MAX_VIDEO_BYTES = 40 * 1024 * 1024
MEDIA_DEFAULT_MAX_AUDIO_BYTES = 18 * 1024 * 1024
MEDIA_HARD_MAX_AUDIO_BYTES = 20 * 1024 * 1024
MEDIA_MUX_HEADROOM_BYTES = 1 * 1024 * 1024
MEDIA_RAW_AUDIO_CAP_BYTES = 96 * 1024 * 1024
CDN_MAX_REDIRECTS = 2
CDN_MAX_CHUNKS = 256
CDN_TRANSIENT_RETRIES = 2
CDN_TRANSIENT_STATUSES = frozenset({500, 502, 503, 504, 567})
CDN_FAILOVER_STATUSES = frozenset({403, 404, 410, 416})
CDN_STREAM_DEFAULT_MAX_SECONDS = 90.0
MEDIA_DASH_TOTAL_DOWNLOAD_SECONDS = 120.0
MEDIA_AUDIO_TOTAL_DOWNLOAD_SECONDS = 90.0
MCDN_MIN_HIGH_PORT = 1024
MCDN_MAX_HIGH_PORT = 65535

_COOKIE_KEY_MAP = {
    "sessdata": "SESSDATA",
    "SESSDATA": "SESSDATA",
    "bili_jct": "bili_jct",
    "buvid3": "buvid3",
    "buvid4": "buvid4",
}
_COOKIE_ORDER = ("SESSDATA", "bili_jct", "buvid3", "buvid4")
_ALLOWED_IMAGE_FORMATS = frozenset({"JPEG", "PNG", "WEBP", "GIF"})
_MINIMAL_HEADERS = {
    **BROWSER_BASE_HEADERS,
    "Referer": "https://www.bilibili.com/",
}


def _api_headers(origin: str = "api", *, cookies: dict[str, str] | None = None) -> dict[str, str]:
    _, referer, origin_hdr = _ORIGIN_CONFIG[origin]
    headers = {
        **BROWSER_BASE_HEADERS,
        "Referer": referer,
        "Origin": origin_hdr,
    }
    if cookies:
        cookie_header = _build_cookie_header(cookies)
        if cookie_header:
            headers["Cookie"] = cookie_header
    return headers


def _cdn_headers(*, referer: bool = True) -> dict[str, str]:
    """Headers for CDN/subtitle/cover/videoshot/short-link GETs (NEVER Origin or Cookie)."""
    headers = dict(BROWSER_BASE_HEADERS)
    if referer:
        headers["Referer"] = "https://www.bilibili.com/"
    return headers


@dataclass
class _StagedMedia:
    media_id: str
    job_dir: Path
    file_path: Path
    mode: str
    mime_type: str
    duration: float
    byte_size: int
    sha256: str
    total_chunks: int
    chunk_size: int
    created_at: float
    expires_at: float
    expiry_task: asyncio.Task[None] | None = None


class CollectorError(Exception):
    """Constant error code with optional upstream HTTP/API metadata (never secrets)."""

    def __init__(
        self,
        code: str,
        *,
        upstream_status: int | None = None,
        upstream_code: int | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.upstream_status = upstream_status
        self.upstream_code = upstream_code


def _validate_scalar_dict(raw: Any, *, err_code: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > 32:
        raise CollectorError(err_code)
    cleaned: dict[str, str] = {}
    for key, val in raw.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > 64
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in key)
        ):
            raise CollectorError(err_code)
        if isinstance(val, bool):
            cleaned[key] = "true" if val else "false"
        elif isinstance(val, int):
            cleaned[key] = str(val)
        elif isinstance(val, float):
            if not math.isfinite(val):
                raise CollectorError(err_code)
            cleaned[key] = str(val)
        elif isinstance(val, str):
            if len(val) > 4096 or any(ord(ch) < 32 and ch not in "\t" for ch in val):
                raise CollectorError(err_code)
            cleaned[key] = val
        else:
            raise CollectorError(err_code)
    return cleaned


def _normalize_cookies(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise CollectorError("bili_credentials_invalid")
    normalized: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or key not in _COOKIE_KEY_MAP:
            raise CollectorError("bili_credentials_invalid")
        if (
            not isinstance(val, str)
            or len(val) > 4096
            or any(ord(ch) < 33 or ord(ch) > 126 or ch == ";" for ch in val)
        ):
            raise CollectorError("bili_credentials_invalid")
        canonical = _COOKIE_KEY_MAP[key]
        if (
            canonical in normalized
            and normalized[canonical]
            and val
            and normalized[canonical] != val
        ):
            raise CollectorError("bili_credentials_invalid")
        if val:
            normalized[canonical] = val
    return {name: normalized[name] for name in _COOKIE_ORDER if name in normalized}


def _build_cookie_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{name}={cookies[name]}" for name in _COOKIE_ORDER if cookies.get(name))


def _netscape_cookie_text(cookies: dict[str, str]) -> str:
    rows = ["# Netscape HTTP Cookie File"]
    for name in _COOKIE_ORDER:
        value = cookies.get(name, "")
        if value:
            rows.append(f".bilibili.com\tTRUE\t/\tTRUE\t0\t{name}\t{value}")
    return "\n".join(rows) + "\n"


def _encode_jpeg_bounded(
    img: Image.Image,
    *,
    max_bytes: int,
    initial_quality: int = 78,
) -> tuple[bytes, int, int]:
    work = img.copy()
    work.info.clear()
    attempts = (
        (initial_quality, 0),
        (70, 0),
        (62, 2),
        (52, 2),
        (42, 2),
        (32, 2),
        (22, 2),
    )
    for _scale_step in range(5):
        for quality, subsampling in attempts:
            buf = io.BytesIO()
            work.save(buf, format="JPEG", quality=quality, subsampling=subsampling, optimize=True)
            raw = buf.getvalue()
            if len(raw) <= max_bytes:
                return raw, work.width, work.height
        new_w = max(64, int(work.width * 0.8))
        new_h = max(64, int(work.height * 0.8))
        if new_w == work.width and new_h == work.height:
            break
        work = work.resize((new_w, new_h), Image.Resampling.LANCZOS)
        work.info.clear()
    raise CollectorError("image_encode_too_large")


def _process_cover_image(raw: bytes) -> tuple[bytes, int, int]:
    if not raw:
        raise CollectorError("image_decode_failed")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as source:
                if (
                    source.format not in _ALLOWED_IMAGE_FORMATS
                    or source.width < 1
                    or source.height < 1
                    or source.width * source.height > COVER_MAX_PIXELS
                ):
                    raise CollectorError("image_format_or_size")
                source.seek(0)
                source.load()
                rgb = ImageOps.exif_transpose(source).convert("RGB")
    except CollectorError:
        raise
    except (
        Image.DecompressionBombWarning,
        Image.DecompressionBombError,
        UnidentifiedImageError,
        OSError,
        ValueError,
    ):
        raise CollectorError("image_decode_failed") from None

    rgb.thumbnail((640, 640), Image.Resampling.LANCZOS)
    return _encode_jpeg_bounded(rgb, max_bytes=COVER_MAX_JPEG_BYTES, initial_quality=78)


def _compose_storyboard_sync(frame_paths: list[Path]) -> bytes:
    if len(frame_paths) != 9:
        raise CollectorError("video_download_invalid_media")
    tiles: list[Image.Image] = []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            for path in frame_paths:
                with Image.open(path) as src:
                    if src.width < 1 or src.height < 1 or src.width * src.height > COVER_MAX_PIXELS:
                        raise CollectorError("video_download_invalid_media")
                    src.load()
                    tile = ImageOps.exif_transpose(src).convert("RGB")
                    tile.thumbnail((STORYBOARD_CELL_W, STORYBOARD_CELL_H), Image.Resampling.LANCZOS)
                    tiles.append(tile)
    except CollectorError:
        raise
    except (
        Image.DecompressionBombWarning,
        Image.DecompressionBombError,
        UnidentifiedImageError,
        OSError,
        ValueError,
    ):
        raise CollectorError("video_download_invalid_media") from None

    cell_w = max(tile.width for tile in tiles)
    cell_h = max(tile.height for tile in tiles)
    cell_w = min(cell_w, STORYBOARD_CELL_W)
    cell_h = min(cell_h, STORYBOARD_CELL_H)

    canvas = Image.new("RGB", (cell_w * 3, cell_h * 3), (16, 16, 16))
    for idx, tile in enumerate(tiles):
        row, col = divmod(idx, 3)
        offset_x = col * cell_w + (cell_w - tile.width) // 2
        offset_y = row * cell_h + (cell_h - tile.height) // 2
        canvas.paste(tile, (offset_x, offset_y))

    jpeg_bytes, _, _ = _encode_jpeg_bounded(
        canvas, max_bytes=STORYBOARD_MAX_JPEG_BYTES, initial_quality=78
    )
    return jpeg_bytes


def _validate_videoshot_url(raw_url: str) -> str:
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 2048
        or "\\" in raw_url
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw_url)
    ):
        raise CollectorError("videoshot_host_forbidden")
    url = f"https:{raw_url}" if raw_url.startswith("//") else raw_url
    if not url.startswith("https://"):
        raise CollectorError("videoshot_host_forbidden")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise CollectorError("videoshot_host_forbidden") from None
    host = (parsed.hostname or "").lower()
    lowered_path = parsed.path.lower()
    segments = parsed.path.split("/")[1:] if parsed.path.startswith("/") else []
    if (
        parsed.scheme != "https"
        or not VIDEOSHOT_HOST_RE.fullmatch(host)
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or not VIDEOSHOT_PATH_RE.fullmatch(parsed.path)
        or not segments
        or any(seg in {"", ".", ".."} for seg in segments)
        or segments[-1].startswith(".")
        or "%2e" in lowered_path
        or "%2f" in lowered_path
        or "%5c" in lowered_path
        or "%00" in lowered_path
    ):
        raise CollectorError("videoshot_host_forbidden")
    return url


def _compose_videoshot_sync(
    sheet_blobs: dict[int, bytes],
    sample_slots: list[tuple[int, int]],
    *,
    img_x_len: int,
    img_y_len: int,
    img_x_size: int,
    img_y_size: int,
) -> bytes:
    if len(sample_slots) != 9:
        raise CollectorError("videoshot_invalid_media")
    decoded_sheets: dict[int, Image.Image] = {}
    tiles: list[Image.Image] = []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            for sheet_idx, raw in sheet_blobs.items():
                if not raw:
                    raise CollectorError("videoshot_invalid_media")
                with Image.open(io.BytesIO(raw)) as src:
                    if (
                        src.format not in _ALLOWED_IMAGE_FORMATS
                        or src.width < 1
                        or src.height < 1
                        or src.width * src.height > COVER_MAX_PIXELS
                    ):
                        raise CollectorError("videoshot_invalid_media")
                    src.seek(0)
                    src.load()
                    decoded_sheets[sheet_idx] = src.convert("RGB")
            for sheet_idx, local_idx in sample_slots:
                sheet = decoded_sheets.get(sheet_idx)
                if sheet is None:
                    raise CollectorError("videoshot_invalid_media")
                avail_cols = min(img_x_len, sheet.width // img_x_size)
                avail_rows = min(img_y_len, sheet.height // img_y_size)
                if avail_cols < 1 or avail_rows < 1:
                    raise CollectorError("videoshot_invalid_media")
                row, col = divmod(local_idx, img_x_len)
                if row >= avail_rows:
                    row = avail_rows - 1
                if col >= avail_cols:
                    col = avail_cols - 1
                left = col * img_x_size
                top = row * img_y_size
                tile = sheet.crop((left, top, left + img_x_size, top + img_y_size))
                tile.thumbnail((STORYBOARD_CELL_W, STORYBOARD_CELL_H), Image.Resampling.LANCZOS)
                tiles.append(tile)
    except CollectorError:
        raise
    except (
        Image.DecompressionBombWarning,
        Image.DecompressionBombError,
        UnidentifiedImageError,
        OSError,
        ValueError,
    ):
        raise CollectorError("videoshot_invalid_media") from None
    finally:
        for img in decoded_sheets.values():
            img.close()

    cell_w = min(max(tile.width for tile in tiles), STORYBOARD_CELL_W)
    cell_h = min(max(tile.height for tile in tiles), STORYBOARD_CELL_H)
    canvas = Image.new("RGB", (cell_w * 3, cell_h * 3), (16, 16, 16))
    for idx, tile in enumerate(tiles):
        row, col = divmod(idx, 3)
        offset_x = col * cell_w + (cell_w - tile.width) // 2
        offset_y = row * cell_h + (cell_h - tile.height) // 2
        canvas.paste(tile, (offset_x, offset_y))

    jpeg_bytes, _, _ = _encode_jpeg_bounded(
        canvas, max_bytes=STORYBOARD_MAX_JPEG_BYTES, initial_quality=78
    )
    return jpeg_bytes


def _format_videoshot_reason(exc: CollectorError) -> str:
    if exc.code == "bili_http_status" and exc.upstream_status is not None:
        return f"videoshot_http_{exc.upstream_status}"
    if exc.code == "videoshot_unavailable" and exc.upstream_code is not None:
        return f"videoshot_api_{exc.upstream_code}"
    return exc.code


def _classify_ytdlp_error(text: str) -> str:
    lowered = text.lower()
    if re.search(r"(?<![a-z0-9])-?101(?![a-z0-9])", lowered) or "login required" in lowered:
        return "video_download_cookie_expired"
    if (
        re.search(r"(?<![a-z0-9])-?(?:352|412)(?![a-z0-9])", lowered)
        or re.search(
            r"(?:http(?:\s+error)?|status(?:\s+code)?)\s*:?\s*(?:412|429)(?![0-9])", lowered
        )
        or re.search(r"(?<![a-z0-9.])429(?![a-z0-9])", lowered)
        or any(tok in lowered for tok in ("captcha", "v_voucher", "rate limit", "验证码", "风控"))
    ):
        return "video_download_risk"
    if re.search(r"(?:http(?:\s+error)?|status(?:\s+code)?)\s*:?\s*567(?![0-9])", lowered):
        return "video_download_cdn_http_567"
    if (
        re.search(r"(?:http(?:\s+error)?|status(?:\s+code)?)\s*:?\s*403(?![0-9])", lowered)
        or "403 forbidden" in lowered
    ):
        return "video_download_cdn_http_403"
    if "timed out" in lowered or "timeout" in lowered:
        return "video_download_timeout"
    if any(
        tok in lowered
        for tok in (
            "requested format is not available",
            "format is not available",
            "format not available",
            "no video formats found",
        )
    ):
        return "video_download_format"
    if any(tok in lowered for tok in ("supporter-only", "premium-only", "drm", "preview", "试看")):
        return "video_download_restricted"
    if "file is larger than max-filesize" in lowered or "max-filesize" in lowered:
        return "video_download_size"
    return "video_download_unavailable"


def _process_upload_image(raw: bytes) -> tuple[bytes, int, int]:
    """Decode and re-encode an untrusted image to a metadata-free JPEG <= 512 KiB."""
    if not raw:
        raise CollectorError("image_decode_failed")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as source:
                if (
                    source.format not in _ALLOWED_IMAGE_FORMATS
                    or source.width < 1
                    or source.height < 1
                    or source.width * source.height > COVER_MAX_PIXELS
                ):
                    raise CollectorError("image_format_or_size")
                source.seek(0)
                source.load()
                rgb = ImageOps.exif_transpose(source).convert("RGB")
    except CollectorError:
        raise
    except (
        Image.DecompressionBombWarning,
        Image.DecompressionBombError,
        UnidentifiedImageError,
        OSError,
        ValueError,
    ):
        raise CollectorError("image_decode_failed") from None

    rgb.thumbnail((2048, 2048), Image.Resampling.LANCZOS)
    return _encode_jpeg_bounded(rgb, max_bytes=UPLOAD_BFS_MAX_JPEG_BYTES, initial_quality=85)


def _validate_dynamic_pic_url(raw_url: Any, *, allow_http: bool = False) -> str:
    """Validate that a dynamic image URL points strictly to *.hdslb.com or archive.biliimg.com."""
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 2048
        or "\\" in raw_url
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw_url)
    ):
        raise CollectorError("bili_dynamic_pic_forbidden")
    url = raw_url
    if allow_http and url.startswith("http://"):
        url = "https://" + url.removeprefix("http://")
    elif url.startswith("//"):
        url = "https:" + url
    if not url.startswith("https://"):
        raise CollectorError("bili_dynamic_pic_forbidden")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise CollectorError("bili_dynamic_pic_forbidden") from None
    host = (parsed.hostname or "").lower()
    lowered_path = parsed.path.lower()
    segments = parsed.path.split("/")[1:] if parsed.path.startswith("/") else []
    if (
        parsed.scheme != "https"
        or not DYNAMIC_PIC_HOST_RE.fullmatch(host)
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or not DYNAMIC_PIC_PATH_RE.fullmatch(parsed.path)
        or not segments
        or any(seg in {"", ".", ".."} for seg in segments)
        or "%2e" in lowered_path
        or "%2f" in lowered_path
        or "%5c" in lowered_path
        or "%00" in lowered_path
    ):
        raise CollectorError("bili_dynamic_pic_forbidden")
    return url


def _is_public_ip(ip: _IPAddress) -> bool:
    """Return True only for globally routable unicast public IPv4/IPv6 addresses."""
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip not in _CGNAT_NET and ip not in _BENCHMARK_NET and ip not in _RELAY_6TO4_NET
    return not (
        ip.is_site_local
        or ip.ipv4_mapped is not None
        or ip.sixtofour is not None
        or ip.teredo is not None
    )


def _extract_ip_from_entry(entry: Any) -> _IPAddress:
    if isinstance(entry, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return entry
    if isinstance(entry, str):
        raw = entry.strip()
        if not raw or "%" in raw:
            raise CollectorError("video_download_network_forbidden")
        return ipaddress.ip_address(raw)
    if isinstance(entry, tuple) and len(entry) >= 5 and isinstance(entry[4], tuple) and entry[4]:
        raw = str(entry[4][0]).strip()
        if not raw or "%" in raw:
            raise CollectorError("video_download_network_forbidden")
        return ipaddress.ip_address(raw)
    raise CollectorError("video_download_network_forbidden")


async def _resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: _DnsResolver | None = None,
) -> tuple[_IPAddress, ...]:
    """Resolve `host` and require EVERY returned IP to be globally public (SSRF-safe).

    Raises CollectorError("video_download_network_forbidden") for blocked hostnames or
    any non-public IP; raises OSError if DNS lookup fails transiently.
    """
    clean_host = str(host or "").strip().lower().rstrip(".")
    if (
        not clean_host
        or "%" in clean_host
        or clean_host in _BLOCKED_DNS_HOSTS
        or clean_host.endswith(_BLOCKED_DNS_SUFFIXES)
    ):
        raise CollectorError("video_download_network_forbidden")

    try:
        literal = ipaddress.ip_address(clean_host)
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public_ip(literal):
            raise CollectorError("video_download_network_forbidden")
        return (literal,)

    if resolver is not None:
        entries = await resolver(clean_host, port)
    else:
        entries = await asyncio.get_running_loop().getaddrinfo(
            clean_host, port, type=socket.SOCK_STREAM
        )

    v4_ips: dict[_IPAddress, None] = {}
    v6_ips: dict[_IPAddress, None] = {}
    for entry in entries or ():
        try:
            ip = _extract_ip_from_entry(entry)
        except (ValueError, CollectorError):
            raise CollectorError("video_download_network_forbidden") from None
        if not _is_public_ip(ip):
            raise CollectorError("video_download_network_forbidden")
        if isinstance(ip, ipaddress.IPv4Address):
            v4_ips[ip] = None
        else:
            v6_ips[ip] = None

    ordered = (*v4_ips, *v6_ips)
    if not ordered:
        raise OSError("dns_empty_result")
    return ordered


@functools.lru_cache(maxsize=1)
def _get_default_ssl_context() -> ssl.SSLContext:
    """Cache the default TLS CA context so bundles aren't reloaded per connection."""
    return ssl.create_default_context()


def _build_pinned_request(
    request: httpx.Request,
    pinned_ip: _IPAddress,
    *,
    original_host: str,
    port: int,
) -> httpx.Request:
    """Clone a request targeting a verified public IP with original Host header and TLS SNI."""
    host_display = (
        f"[{original_host}]"
        if ":" in original_host and not original_host.startswith("[")
        else original_host
    )
    host_header = host_display if port == 443 else f"{host_display}:{port}"
    pinned_url = request.url.copy_with(
        host=str(pinned_ip),
        port=None if port == 443 else port,
    )
    headers = httpx.Headers(request.headers)
    if _is_allowed_cdn_host(original_host):
        headers.pop("cookie", None)
        headers.pop("origin", None)
    headers["Host"] = host_header
    headers["Connection"] = "close"

    extensions = dict(request.extensions)
    extensions["sni_hostname"] = original_host

    return httpx.Request(
        method=request.method,
        url=pinned_url,
        headers=headers,
        stream=request.stream,
        extensions=extensions,
    )


class _PinnedPublicTransport(httpx.AsyncBaseTransport):
    """HTTPS-only transport pinning every socket to verified public IPs with TLS SNI."""

    def __init__(
        self,
        *,
        inner: httpx.AsyncBaseTransport | None = None,
        dns_resolver: _DnsResolver | None = None,
        max_connections: int = 16,
    ) -> None:
        self._owns_inner = inner is None
        self._inner = (
            inner
            if inner is not None
            else httpx.AsyncHTTPTransport(
                verify=_get_default_ssl_context(),
                trust_env=False,
                http1=True,
                http2=False,
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=0,
                    keepalive_expiry=0.0,
                ),
                retries=0,
            )
        )
        self._dns_resolver = dns_resolver

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        scheme = request.url.scheme.lower()
        if scheme != "https":
            raise CollectorError("video_download_network_forbidden")
        original_host = (request.url.host or "").strip().lower().rstrip(".")
        if not original_host:
            raise CollectorError("video_download_network_forbidden")
        port = request.url.port if request.url.port is not None else 443
        if not (
            port == 443
            or (
                _is_allowed_mcdn_host(original_host)
                and MCDN_MIN_HIGH_PORT <= port <= MCDN_MAX_HIGH_PORT
            )
        ):
            raise CollectorError("video_download_network_forbidden")

        connect_timeout: float | None = None
        timeout_ext = request.extensions.get("timeout")
        if isinstance(timeout_ext, dict):
            raw_ct = timeout_ext.get("connect")
            if isinstance(raw_ct, (int, float)) and not isinstance(raw_ct, bool) and raw_ct > 0:
                connect_timeout = float(raw_ct)

        try:
            if connect_timeout is not None:
                async with asyncio.timeout(connect_timeout):
                    ips = await _resolve_public_ips(
                        original_host, port, resolver=self._dns_resolver
                    )
            else:
                ips = await _resolve_public_ips(original_host, port, resolver=self._dns_resolver)
        except TimeoutError:
            raise httpx.ConnectTimeout("DNS resolution timed out", request=request) from None
        except OSError:
            raise httpx.ConnectError("DNS resolution failed", request=request) from None

        replayable = isinstance(request.stream, httpx.ByteStream)
        candidates = ips[:4] if replayable else ips[:1]
        last_exc: Exception | None = None
        for ip in candidates:
            pinned = _build_pinned_request(
                request,
                ip,
                original_host=original_host,
                port=port,
            )
            try:
                return await self._inner.handle_async_request(pinned)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise httpx.ConnectError("No reachable public IP", request=request)

    async def aclose(self) -> None:
        if self._owns_inner:
            await self._inner.aclose()


def _is_allowed_mcdn_host(host: str) -> bool:
    """Return True for official *.mcdn.bilivideo.(com|cn) hosts with public embedded IPv4."""
    normalized = str(host or "").lower()
    if not normalized or not MCDN_HOST_RE.fullmatch(normalized):
        return False
    embedded = MCDN_EMBEDDED_IPV4_RE.fullmatch(normalized)
    if embedded is not None:
        octets = tuple(int(part) for part in embedded.groups())
        if any(val > 255 for val in octets):
            return False
        ip = ipaddress.IPv4Address(f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}")
        if not _is_public_ip(ip):
            return False
    return True


def _is_allowed_cdn_host(host: str) -> bool:
    normalized = str(host or "").lower()
    if not normalized:
        return False
    if MCDN_HOST_RE.fullmatch(normalized):
        return _is_allowed_mcdn_host(normalized)
    return bool(BILIVIDEO_HOST_RE.fullmatch(normalized) or AKAMAI_CDN_HOST_RE.fullmatch(normalized))


def _is_allowed_cdn_port(host: str, port: int | None) -> bool:
    if port in {None, 443}:
        return True
    return (
        _is_allowed_mcdn_host(host)
        and isinstance(port, int)
        and MCDN_MIN_HIGH_PORT <= port <= MCDN_MAX_HIGH_PORT
    )


def _validate_cdn_url(raw_url: Any) -> str:
    """Validate strict HTTPS Bilibili video/audio CDN URLs (SSRF-safe)."""
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 4096
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url)
    ):
        raise CollectorError("video_download_network_forbidden")
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        raise CollectorError("video_download_network_forbidden") from None
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or not _is_allowed_cdn_host(host)
        or not _is_allowed_cdn_port(host, port)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise CollectorError("video_download_network_forbidden")
    return raw_url


def _cdn_url_priority(url: str) -> tuple[int, int]:
    """Prefer official :443 direct mirrors first, then :443 mirrorhw, then official MCDN."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if MCDN_HOST_RE.fullmatch(host):
        return (1, 0 if port in {None, 443} else 1)
    is_hw_mirror = "mirrorhw" in host
    return (0, 1 if is_hw_mirror else 0)


def _checked_positive_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value) if value > 0 else None


def _valid_video_dimensions(width: Any, height: Any) -> bool:
    w, h = _checked_positive_number(width), _checked_positive_number(height)
    if not w or not h:
        return False
    return 180 <= min(w, h) <= 540 and max(w, h) <= 1280


def _codec_rank(codec: Any) -> int:
    name = str(codec or "").lower()
    if name.startswith(("avc1", "h264")):
        return 0
    if name.startswith(("hvc1", "hev1", "hevc")):
        return 1
    if name.startswith(("av01", "av1")):
        return 2
    return 3


def _estimate_stream_bytes(stream: dict[str, Any], duration: float) -> float:
    bw = _checked_positive_number(stream.get("bandwidth"))
    return (duration * bw / 8.0) if bw else float("inf")


def _extract_allowed_cdn_urls(stream: dict[str, Any]) -> tuple[list[str], bool]:
    raw_candidates: list[str] = []
    for key in ("baseUrl", "base_url", "url"):
        val = stream.get(key)
        if isinstance(val, str) and val.strip():
            raw_candidates.append(val.strip())
    for key in ("backupUrl", "backup_url"):
        backups = stream.get(key)
        if isinstance(backups, list):
            for item in backups:
                if isinstance(item, str) and item.strip():
                    raw_candidates.append(item.strip())
    deduped = list(dict.fromkeys(raw_candidates))
    if not deduped:
        return [], False
    allowed: list[str] = []
    for candidate in deduped:
        try:
            allowed.append(_validate_cdn_url(candidate))
        except CollectorError:
            continue
    allowed.sort(key=_cdn_url_priority)
    return allowed, True


def _check_bili_risk_payload(value: Any, *, allow_anonymous_nav: bool = False) -> None:
    if (
        allow_anonymous_nav
        and isinstance(value, dict)
        and value.get("code") == -101
        and isinstance(value.get("data"), dict)
        and value["data"].get("isLogin") is False
        and isinstance(value["data"].get("wbi_img"), dict)
    ):
        value = {**value, "code": 0}
    pending = [value]
    while pending:
        obj = pending.pop()
        if isinstance(obj, dict):
            code = obj.get("code")
            if code == -101:
                raise CollectorError("video_download_cookie_expired", upstream_code=-101)
            if code in (-352, -412) or obj.get("v_voucher"):
                uc = code if isinstance(code, int) and not isinstance(code, bool) else None
                raise CollectorError("video_download_risk", upstream_code=uc)
            pending.extend(v for v in obj.values() if isinstance(v, (dict, list)))
        elif isinstance(obj, list):
            pending.extend(v for v in obj if isinstance(v, (dict, list)))


def _extract_wbi_keys(data: dict[str, Any]) -> tuple[str, str]:
    wbi_img = data.get("wbi_img") if isinstance(data, dict) else None
    if not isinstance(wbi_img, dict):
        raise CollectorError("video_download_unavailable")
    keys: list[str] = []
    for name in ("img_url", "sub_url"):
        raw_url = str(wbi_img.get(name) or "")
        part = urlsplit(raw_url)
        key = part.path.rsplit("/", 1)[-1].split(".")[0]
        if part.scheme != "https" or not re.fullmatch(r"[a-fA-F0-9]{32}", key):
            raise CollectorError("video_download_unavailable")
        keys.append(key)
    return (keys[0], keys[1])


def _wbi_sign(params: dict[str, Any], keys: tuple[str, str], now: float) -> dict[str, str]:
    raw = "".join(keys)
    if not re.fullmatch(r"[a-fA-F0-9]{64}", raw):
        raise CollectorError("video_download_unavailable")
    mixin = "".join(raw[idx] for idx in WBI_MIXIN)[:32]
    values = {**params, "wts": str(int(now))}
    cleaned = {k: re.sub(r"[!'()*]", "", str(v)) for k, v in sorted(values.items())}
    cleaned["w_rid"] = hashlib.md5(
        (urlencode(cleaned, quote_via=quote) + mixin).encode("utf-8")
    ).hexdigest()
    return cleaned


def _parse_content_range(header_value: str | None) -> tuple[int | None, int | None, int | None]:
    if not header_value:
        return None, None, None
    cleaned = header_value.strip()
    unsat = re.match(r"^bytes\s+\*/(\d+)$", cleaned, re.IGNORECASE)
    if unsat:
        total = int(unsat.group(1))
        return None, None, total if total >= 0 else None
    match = re.match(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", cleaned, re.IGNORECASE)
    if not match:
        return None, None, None
    start = int(match.group(1))
    end = int(match.group(2))
    if end < start:
        return None, None, None
    total = None if match.group(3) == "*" else int(match.group(3))
    if total is not None and total <= 0:
        total = None
    return start, end, total


def _rank_dash_audios(dash: dict[str, Any], duration: float) -> list[dict[str, Any]]:
    raw_audios = dash.get("audio") if isinstance(dash, dict) else None
    audios: list[tuple[float, float, dict[str, Any]]] = []
    had_raw_audio = False
    if isinstance(raw_audios, list):
        for stream in raw_audios:
            if not isinstance(stream, dict):
                continue
            allowed_urls, had_raw = _extract_allowed_cdn_urls(stream)
            if had_raw:
                had_raw_audio = True
            if not allowed_urls:
                continue
            est_bytes = _estimate_stream_bytes(stream, duration)
            bw = _checked_positive_number(stream.get("bandwidth")) or 0.0
            audios.append(
                (
                    est_bytes,
                    bw,
                    {
                        "id": stream.get("id"),
                        "codecs": str(stream.get("codecs") or ""),
                        "bandwidth": bw,
                        "est_bytes": est_bytes,
                        "urls": allowed_urls,
                    },
                )
            )
    if not audios:
        if had_raw_audio:
            raise CollectorError("video_download_cdn_host_blocked")
        raise CollectorError("video_download_no_audio_track")
    audios.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in audios]


def _select_dash_audio(dash: dict[str, Any], duration: float) -> dict[str, Any]:
    return _rank_dash_audios(dash, duration)[0]


def _rank_dash_videos(
    dash: dict[str, Any],
    duration: float,
    *,
    audio_cost: float,
    max_video_bytes: int,
) -> list[dict[str, Any]]:
    raw_videos = dash.get("video") if isinstance(dash, dict) else None
    video_options: list[tuple[int, int, float, float, float, dict[str, Any]]] = []
    had_valid_dim_with_urls = False
    had_allowed_dim = False
    had_oversized = False
    if isinstance(raw_videos, list):
        for stream in raw_videos:
            if not isinstance(stream, dict):
                continue
            mime = str(stream.get("mimeType") or stream.get("mime_type") or "").lower()
            if mime and "mp4" not in mime:
                continue
            width, height = stream.get("width"), stream.get("height")
            if not _valid_video_dimensions(width, height):
                continue
            allowed_urls, had_raw = _extract_allowed_cdn_urls(stream)
            if had_raw:
                had_valid_dim_with_urls = True
            if not allowed_urls:
                continue
            had_allowed_dim = True
            v_cost = _estimate_stream_bytes(stream, duration)
            total_cost = (
                v_cost + audio_cost
                if not (math.isinf(v_cost) or math.isinf(audio_cost))
                else float("inf")
            )
            if not math.isinf(total_cost) and total_cost > max_video_bytes:
                had_oversized = True
                continue
            short_side = min(float(width), float(height))
            long_side = max(float(width), float(height))
            res_tier = 0 if 360 <= short_side <= 480 else 1
            codecs = str(stream.get("codecs") or "")
            video_options.append(
                (
                    _codec_rank(codecs),
                    res_tier,
                    total_cost,
                    short_side,
                    long_side,
                    {
                        "id": stream.get("id"),
                        "width": int(width),
                        "height": int(height),
                        "codecs": codecs,
                        "bandwidth": _checked_positive_number(stream.get("bandwidth")) or 0.0,
                        "est_bytes": v_cost,
                        "urls": allowed_urls,
                    },
                )
            )
    if not video_options:
        if had_oversized:
            raise CollectorError("video_download_size")
        if had_valid_dim_with_urls and not had_allowed_dim:
            raise CollectorError("video_download_cdn_host_blocked")
        raise CollectorError("video_download_format")

    video_options.sort(key=lambda item: item[:5])
    return [item[5] for item in video_options]


def _select_dash_pair(
    dash: dict[str, Any], duration: float, *, max_video_bytes: int
) -> dict[str, Any]:
    audios = _rank_dash_audios(dash, duration)
    best_audio = audios[0]
    videos = _rank_dash_videos(
        dash,
        duration,
        audio_cost=best_audio["est_bytes"],
        max_video_bytes=max_video_bytes,
    )
    return {
        "video": videos[0],
        "audio": best_audio,
        "videos": videos,
        "audios": audios,
    }


def _slice_bulky_envelope(path: str, obj: dict[str, Any]) -> dict[str, Any]:
    """Slice bulky list endpoints so JSON responses stay well below 150 KiB."""
    spec = _BULKY_LIST_SLICES.get(path)
    if spec is None:
        return obj
    list_key, limit = spec
    data = obj.get("data")
    if not isinstance(data, dict):
        return obj
    items = data.get(list_key)
    if not isinstance(items, list):
        return obj
    trimmed = list(items[:limit])
    data_copy = {**data, list_key: trimmed}
    sliced = {**obj, "data": data_copy}
    while (
        trimmed
        and len(json.dumps({"envelope": sliced}, ensure_ascii=False).encode("utf-8"))
        > BULKY_SLICE_TARGET_BYTES
    ):
        trimmed.pop()
    return sliced


def _hash_and_size_sync(path: Path) -> tuple[int, str]:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise CollectorError("video_download_invalid_media")
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65_536):
            hasher.update(chunk)
            total += len(chunk)
    return total, hasher.hexdigest()


def _read_chunk_sync(path: Path, offset: int, size: int) -> bytes:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise CollectorError("media_not_found")
    with path.open("rb") as handle:
        handle.seek(offset)
        return handle.read(size)


class BiliCollector:
    """SSRF-proof domestic Bilibili collector + local media compressor."""

    def __init__(
        self,
        *,
        min_interval: float = 1.2,
        temp_dir: Path = Path("/tmp/node_bili_jobs"),
        http_client: httpx.AsyncClient | None = None,
        dns_resolver: _DnsResolver | None = None,
        yt_dlp_bin: str | None = None,
        ffprobe_bin: str = "ffprobe",
        ffmpeg_bin: str = "ffmpeg",
        media_ttl_seconds: float = MEDIA_TTL_SECONDS,
    ) -> None:
        self.min_interval = max(0.0, float(min_interval))
        self.temp_dir = Path(temp_dir)
        self._owns_client = http_client is None
        self._dns_resolver = dns_resolver
        self._http = http_client or httpx.AsyncClient(
            transport=_PinnedPublicTransport(dns_resolver=dns_resolver),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(15.0, connect=5.0),
            event_hooks={"response": [self._clear_http_cookies]},
        )
        self._yt_dlp_bin = yt_dlp_bin
        self._ffprobe_bin = ffprobe_bin
        self._ffmpeg_bin = ffmpeg_bin
        self.media_ttl_seconds = max(0.05, float(media_ttl_seconds))
        self._pace_lock = asyncio.Lock()
        self._last_request = 0.0
        self._storyboard_lock = asyncio.Lock()
        self._media_lock = asyncio.Lock()
        self._active_jobs: set[Path] = set()
        self._staged_media: dict[str, _StagedMedia] = {}

    async def close(self) -> None:
        await self.release_all_media()
        if self._owns_client:
            await self._http.aclose()

    def _ensure_temp_root_sync(self) -> None:
        self.temp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.temp_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise CollectorError("node_temp_dir_invalid")
        self.temp_dir.chmod(0o700)

    def _cleanup_stale_sync(self) -> int:
        self._ensure_temp_root_sync()
        removed = 0
        for entry in self.temp_dir.iterdir():
            if re.fullmatch(r"job-[0-9a-f]{32}", entry.name) and entry not in self._active_jobs:
                if entry.is_symlink() or entry.is_file():
                    entry.unlink(missing_ok=True)
                elif entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                removed += 1
        return removed

    async def cleanup_stale(self) -> int:
        return await asyncio.to_thread(self._cleanup_stale_sync)

    def _create_job_dir_sync(self) -> Path:
        self._ensure_temp_root_sync()
        job = self.temp_dir / f"job-{uuid.uuid4().hex}"
        job.mkdir(mode=0o700)
        return job

    @staticmethod
    def _write_private_file_sync(path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)

    @staticmethod
    def _unlink_sync(path: Path) -> None:
        path.unlink(missing_ok=True)

    async def _shielded_unlink(self, path: Path) -> None:
        wipe = asyncio.create_task(asyncio.to_thread(self._unlink_sync, path))
        try:
            await asyncio.shield(wipe)
        except asyncio.CancelledError:
            await wipe
            raise

    async def _clear_http_cookies(self, _response: httpx.Response) -> None:
        self._http.cookies.clear()

    @staticmethod
    def _rmtree_sync(path: Path) -> None:
        shutil.rmtree(path, ignore_errors=True)

    @staticmethod
    def _is_nonempty_file_sync(path: Path) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return stat.S_ISREG(info.st_mode) and info.st_size > 0

    @staticmethod
    def _find_downloaded_video_sync(job_dir: Path) -> Path:
        candidate = job_dir / "video.mp4"
        if candidate.exists():
            info = candidate.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= STORYBOARD_MAX_VIDEO_BYTES:
                raise CollectorError("video_download_size")
            return candidate
        for item in job_dir.iterdir():
            if item.name.startswith("video.") and item.name != "cookies.txt":
                info = item.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise CollectorError("video_download_invalid_media")
                if not 0 < info.st_size <= STORYBOARD_MAX_VIDEO_BYTES:
                    raise CollectorError("video_download_size")
                return item
        raise CollectorError("video_download_unavailable")

    async def _pace(self) -> None:
        if self.min_interval <= 0:
            return
        async with self._pace_lock:
            now = time.monotonic()
            delay = self.min_interval - (now - self._last_request)
            if delay > 0:
                await asyncio.sleep(delay)
            self._last_request = time.monotonic()

    async def _bounded_json(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        max_bytes: int,
    ) -> dict[str, Any]:
        body = await self._bounded_bytes(
            method,
            url,
            params=params,
            data=data,
            headers=headers,
            max_bytes=max_bytes,
        )
        try:
            obj = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise CollectorError("upstream_invalid_shape") from None
        if not isinstance(obj, dict):
            raise CollectorError("upstream_invalid_shape")
        return obj

    async def _bounded_bytes(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        max_bytes: int,
    ) -> bytes:
        try:
            async with self._http.stream(
                method,
                url,
                params=params,
                data=data,
                headers=headers,
                follow_redirects=False,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise CollectorError(
                        "bili_redirect_forbidden", upstream_status=response.status_code
                    )
                if response.status_code >= 400:
                    raise CollectorError("bili_http_status", upstream_status=response.status_code)
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise CollectorError("upstream_body_too_large")
                return bytes(buf)
        except CollectorError:
            raise
        except httpx.HTTPError:
            raise CollectorError("bili_upstream_unavailable") from None

    async def public_get(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        live = params.get("live", False)
        path = params.get("path", "")
        if not isinstance(live, bool) or not isinstance(path, str):
            raise CollectorError("bili_endpoint_forbidden")
        allowed_paths = LIVE_API_PATHS if live else PUBLIC_API_PATHS
        if path not in allowed_paths:
            raise CollectorError("bili_endpoint_forbidden")
        query = _validate_scalar_dict(params.get("params"), err_code="invalid_params")
        origin_key = "live" if live else "api"
        origin = LIVE_API_ORIGIN if live else PUBLIC_API_ORIGIN
        await self._pace()
        obj = await self._bounded_json(
            "GET",
            origin + path,
            params=query,
            headers=_api_headers(origin_key),
            max_bytes=PUBLIC_GET_MAX_BYTES,
        )
        return {"code": obj.get("code"), "data": obj.get("data")}

    async def resolve_short(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        url = params.get("url", "")
        if not isinstance(url, str) or not SHORT_URL_RE.fullmatch(url):
            raise CollectorError("invalid_bilibili_short_link")
        await self._pace()
        try:
            async with self._http.stream(
                "GET",
                url,
                headers=_cdn_headers(referer=False),
                follow_redirects=False,
            ) as response:
                if response.status_code >= 400:
                    raise CollectorError("bili_http_status", upstream_status=response.status_code)
                if response.status_code not in {301, 302, 303, 307, 308}:
                    raise CollectorError(
                        "bili_short_link_unavailable", upstream_status=response.status_code
                    )
                location = response.headers.get("location", "").strip()
        except CollectorError:
            raise
        except httpx.HTTPError:
            raise CollectorError("bili_upstream_unavailable") from None
        if not location or any(ord(ch) < 32 or ord(ch) == 127 for ch in location):
            raise CollectorError("bili_short_link_unavailable")
        return {"location": location[:2048]}

    async def request(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        subtitle = params.get("subtitle", False)
        method = params.get("method", "GET")
        path = params.get("path", "")
        raw_post = params.get("post")
        raw_origin = params.get("origin")
        origin = "api" if raw_origin is None else raw_origin
        if (
            not isinstance(subtitle, bool)
            or not isinstance(method, str)
            or not isinstance(path, str)
            or not isinstance(origin, str)
        ):
            raise CollectorError("invalid_params")
        method = method.upper()
        if method not in {"GET", "POST"}:
            raise CollectorError("bili_endpoint_forbidden")

        if subtitle:
            if origin != "api" or method != "GET" or raw_post is not None or len(path) > 2048:
                raise CollectorError("bili_subtitle_host_forbidden")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
                raise CollectorError("bili_subtitle_host_forbidden")
            try:
                parsed = urlsplit(path)
                port = parsed.port
            except ValueError:
                raise CollectorError("bili_subtitle_host_forbidden") from None
            host = (parsed.hostname or "").lower()
            if (
                parsed.scheme != "https"
                or host not in SUBTITLE_HOSTS
                or port not in {None, 443}
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
                or not parsed.path.startswith("/bfs/")
                or ".." in parsed.path.split("/")
            ):
                raise CollectorError("bili_subtitle_host_forbidden")
            target_url = path
            cookies: dict[str, str] = {}
        else:
            if origin not in _ORIGIN_CONFIG:
                raise CollectorError("bili_endpoint_forbidden")
            if origin == "api":
                allowed = REQUEST_POST_PATHS if method == "POST" else REQUEST_GET_PATHS
            elif origin == "live":
                allowed = LIVE_REQUEST_POST_PATHS if method == "POST" else LIVE_REQUEST_GET_PATHS
            else:
                allowed = VC_REQUEST_POST_PATHS if method == "POST" else VC_REQUEST_GET_PATHS
            if path not in allowed:
                raise CollectorError("bili_endpoint_forbidden")
            if method == "GET" and raw_post is not None:
                raise CollectorError("bili_endpoint_forbidden")
            target_url = _ORIGIN_CONFIG[origin][0] + path
            cookies = _normalize_cookies(params.get("cookies"))

        query = _validate_scalar_dict(params.get("params"), err_code="invalid_params")
        post_data = (
            _validate_scalar_dict(raw_post, err_code="invalid_params")
            if raw_post is not None
            else None
        )

        # Endpoint-specific strict parameter enforcement (fail closed).
        if not subtitle:
            if origin == "api" and method == "POST" and path == "/x/web-interface/coin/add":
                if (
                    post_data is None
                    or post_data.get("multiply") not in {"1", "2"}
                    or post_data.get("select_like") not in {"0", "1"}
                ):
                    raise CollectorError("invalid_params")
            elif origin == "api" and method == "POST" and path == "/x/relation/modify":
                if post_data is None or post_data.get("act") not in {"1", "2"}:
                    raise CollectorError("bili_endpoint_forbidden")
            elif (
                origin == "vc"
                and method == "GET"
                and path == "/svr_sync/v1/svr_sync/fetch_session_msgs"
            ):
                if query.get("session_type") != "1" or not MID_RE.fullmatch(
                    query.get("talker_id", "")
                ):
                    raise CollectorError("bili_endpoint_forbidden")
            elif origin == "vc" and method == "POST" and path == "/web_im/v1/web_im/send_msg":
                if (
                    post_data is None
                    or post_data.get("msg[receiver_type]") != "1"
                    or post_data.get("msg[msg_type]") != "1"
                    or not MID_RE.fullmatch(post_data.get("msg[receiver_id]", ""))
                ):
                    raise CollectorError("bili_endpoint_forbidden")

        if subtitle:
            headers = _cdn_headers(referer=True)
        else:
            headers = _api_headers(origin, cookies=cookies)

        max_bytes = (
            BULKY_REQUEST_MAX_BYTES
            if (not subtitle and origin == "api" and method == "GET" and path in _BULKY_LIST_SLICES)
            else REQUEST_MAX_BYTES
        )

        await self._pace()
        obj = await self._bounded_json(
            method,
            target_url,
            params=query or None,
            data=post_data,
            headers=headers,
            max_bytes=max_bytes,
        )
        if not subtitle and origin == "api" and method == "GET" and path in _BULKY_LIST_SLICES:
            obj = _slice_bulky_envelope(path, obj)
        return {"envelope": obj}

    async def cover_thumb(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        url = params.get("url", "")
        if not isinstance(url, str) or len(url) > 2048 or not COVER_URL_RE.fullmatch(url):
            raise CollectorError("bili_cover_host_forbidden")
        parsed = urlsplit(url)
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or ".." in parsed.path.split("/")
        ):
            raise CollectorError("bili_cover_host_forbidden")

        await self._pace()
        raw = await self._bounded_bytes(
            "GET",
            url,
            headers=_cdn_headers(referer=True),
            max_bytes=COVER_MAX_DOWNLOAD_BYTES,
        )
        jpeg_bytes, width, height = await asyncio.to_thread(_process_cover_image, raw)
        return {
            "mime_type": "image/jpeg",
            "data_b64": base64.b64encode(jpeg_bytes).decode("ascii"),
            "width": width,
            "height": height,
            "bytes": len(jpeg_bytes),
        }

    def _resolve_yt_dlp_cmd(self) -> list[str]:
        if self._yt_dlp_bin:
            return [self._yt_dlp_bin]
        sibling = Path(sys.executable).with_name("yt-dlp")
        if sibling.exists():
            return [str(sibling)]
        found = shutil.which("yt-dlp")
        if found:
            return [found]
        return [sys.executable, "-m", "yt_dlp"]

    @staticmethod
    def _subprocess_env(job_dir: Path) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "HOME": str(job_dir),
            "TMPDIR": str(job_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
        }

    async def _exec_bounded(
        self,
        argv: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        wait_limit: float,
    ) -> tuple[int, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(wait_limit):
                stdout, stderr = await proc.communicate()
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise CollectorError("video_download_timeout") from None
        except asyncio.CancelledError:
            proc.kill()
            await proc.wait()
            raise
        return (
            proc.returncode or 0,
            (stdout or b"")[:MAX_PROCESS_OUTPUT_BYTES],
            (stderr or b"")[:MAX_PROCESS_OUTPUT_BYTES],
        )

    async def _probe_duration(self, video_path: Path, *, cwd: Path, env: dict[str, str]) -> float:
        rc, stdout, _ = await self._exec_bounded(
            [
                self._ffprobe_bin,
                "-v",
                "error",
                "-threads",
                "1",
                "-max_streams",
                "4",
                "-protocol_whitelist",
                "file,pipe",
                "-show_entries",
                "format=duration,format_name",
                "-of",
                "json",
                str(video_path),
            ],
            cwd=cwd,
            env=env,
            wait_limit=15.0,
        )
        if rc != 0:
            raise CollectorError("video_download_invalid_media")
        try:
            probe = json.loads(stdout)
            duration = float((probe.get("format") or {})["duration"])
        except (ValueError, KeyError, TypeError):
            raise CollectorError("video_download_invalid_media") from None
        if not math.isfinite(duration) or duration <= 0:
            raise CollectorError("video_download_invalid_media")
        return duration

    async def _extract_frames(
        self,
        video_path: Path,
        duration: float,
        *,
        cwd: Path,
        env: dict[str, str],
    ) -> list[Path]:
        frames: list[Path] = []
        last_good: Path | None = None
        for idx in range(9):
            ts = max(0.0, min(max(0.0, duration - 0.05), duration * (idx + 0.5) / 9.0))
            out_path = cwd / f"frame_{idx}.jpg"
            rc, _, _ = await self._exec_bounded(
                [
                    self._ffmpeg_bin,
                    "-v",
                    "error",
                    "-y",
                    "-ss",
                    f"{ts:.3f}",
                    "-i",
                    str(video_path),
                    "-frames:v",
                    "1",
                    "-vf",
                    f"scale={STORYBOARD_CELL_W}:{STORYBOARD_CELL_H}:force_original_aspect_ratio=decrease",
                    "-q:v",
                    "3",
                    str(out_path),
                ],
                cwd=cwd,
                env=env,
                wait_limit=15.0,
            )
            has_frame = rc == 0 and await asyncio.to_thread(self._is_nonempty_file_sync, out_path)
            if not has_frame and ts > 0.0:
                rc, _, _ = await self._exec_bounded(
                    [
                        self._ffmpeg_bin,
                        "-v",
                        "error",
                        "-y",
                        "-ss",
                        "0",
                        "-i",
                        str(video_path),
                        "-frames:v",
                        "1",
                        "-vf",
                        f"scale={STORYBOARD_CELL_W}:{STORYBOARD_CELL_H}:force_original_aspect_ratio=decrease",
                        "-q:v",
                        "3",
                        str(out_path),
                    ],
                    cwd=cwd,
                    env=env,
                    wait_limit=15.0,
                )
            if rc == 0 and await asyncio.to_thread(self._is_nonempty_file_sync, out_path):
                last_good = out_path
                frames.append(out_path)
            elif last_good is not None:
                frames.append(last_good)
            else:
                raise CollectorError("video_download_invalid_media")
        return frames

    async def _resolve_page_cid_and_duration(
        self, bvid: str, page: int, api_headers: dict[str, str]
    ) -> tuple[int, float | None]:
        await self._pace()
        view_obj = await self._bounded_json(
            "GET",
            f"{PUBLIC_API_ORIGIN}/x/web-interface/view",
            params={"bvid": bvid},
            headers=api_headers,
            max_bytes=PUBLIC_GET_MAX_BYTES,
        )
        code = view_obj.get("code")
        data = view_obj.get("data")
        if code != 0 or not isinstance(data, dict):
            upstream_code = code if isinstance(code, int) and not isinstance(code, bool) else None
            raise CollectorError("videoshot_unavailable", upstream_code=upstream_code)
        pages = data.get("pages")
        if not isinstance(pages, list) or page - 1 >= len(pages):
            raise CollectorError("videoshot_unavailable")
        entry = pages[page - 1]
        if not isinstance(entry, dict):
            raise CollectorError("videoshot_unavailable")
        raw_cid = entry.get("cid")
        if isinstance(raw_cid, bool) or not isinstance(raw_cid, int) or raw_cid <= 0:
            raise CollectorError("videoshot_unavailable")
        raw_dur = entry.get("duration")
        page_duration = (
            float(raw_dur)
            if isinstance(raw_dur, (int, float))
            and not isinstance(raw_dur, bool)
            and math.isfinite(raw_dur)
            and raw_dur > 0
            else None
        )
        return raw_cid, page_duration

    async def _video_storyboard_via_videoshot(
        self,
        *,
        bvid: str,
        page: int,
        cid: int | None,
        hint_duration: float | None,
        cookies: dict[str, str],
        resolved_view_duration: list[float | None],
    ) -> dict[str, Any]:
        api_headers = _api_headers("api", cookies=cookies)

        resolved_cid = cid
        view_page_duration: float | None = None
        if resolved_cid is None and page > 1:
            resolved_cid, view_page_duration = await self._resolve_page_cid_and_duration(
                bvid, page, api_headers
            )
            resolved_view_duration[0] = view_page_duration

        vs_params: dict[str, str] = {"bvid": bvid, "index": "1"}
        if resolved_cid is not None:
            vs_params["cid"] = str(resolved_cid)

        await self._pace()
        vs_obj = await self._bounded_json(
            "GET",
            f"{PUBLIC_API_ORIGIN}/x/player/videoshot",
            params=vs_params,
            headers=api_headers,
            max_bytes=PUBLIC_GET_MAX_BYTES,
        )
        code = vs_obj.get("code")
        data = vs_obj.get("data")
        if code != 0 or not isinstance(data, dict):
            upstream_code = code if isinstance(code, int) and not isinstance(code, bool) else None
            raise CollectorError("videoshot_unavailable", upstream_code=upstream_code)

        raw_images = data.get("image")
        if (
            not isinstance(raw_images, list)
            or not raw_images
            or len(raw_images) > VIDEOSHOT_MAX_SHEETS
        ):
            raise CollectorError("videoshot_unavailable")

        sheet_urls = [_validate_videoshot_url(item) for item in raw_images]

        img_x_len = data.get("img_x_len")
        img_y_len = data.get("img_y_len")
        img_x_size = data.get("img_x_size")
        img_y_size = data.get("img_y_size")
        if (
            any(
                isinstance(v, bool) or not isinstance(v, int)
                for v in (img_x_len, img_y_len, img_x_size, img_y_size)
            )
            or not 1 <= img_x_len <= 50
            or not 1 <= img_y_len <= 50
            or not 1 <= img_x_size <= 1920
            or not 1 <= img_y_size <= 1080
        ):
            raise CollectorError("videoshot_invalid_media")

        per_sheet = img_x_len * img_y_len
        total_capacity = len(sheet_urls) * per_sheet

        raw_index = data.get("index")
        valid_index_count = 0
        max_index_ts: float | None = None
        if isinstance(raw_index, list):
            for val in raw_index:
                if (
                    isinstance(val, (int, float))
                    and not isinstance(val, bool)
                    and math.isfinite(val)
                    and val >= 0
                ):
                    valid_index_count += 1
                    if val > 0 and (max_index_ts is None or float(val) > max_index_ts):
                        max_index_ts = float(val)

        total_frames = (
            min(valid_index_count, total_capacity) if valid_index_count > 0 else total_capacity
        )
        sample_indices = [
            min(total_frames - 1, (total_frames * (2 * i + 1)) // 18) for i in range(9)
        ]
        sample_slots = [divmod(frame_idx, per_sheet) for frame_idx in sample_indices]
        needed_sheets = sorted({sheet_idx for sheet_idx, _ in sample_slots})

        sheet_blobs: dict[int, bytes] = {}
        for sheet_idx in needed_sheets:
            sheet_blobs[sheet_idx] = await self._bounded_bytes(
                "GET",
                sheet_urls[sheet_idx],
                headers=_cdn_headers(referer=True),
                max_bytes=COVER_MAX_DOWNLOAD_BYTES,
            )

        jpeg_bytes = await asyncio.to_thread(
            _compose_videoshot_sync,
            sheet_blobs,
            sample_slots,
            img_x_len=img_x_len,
            img_y_len=img_y_len,
            img_x_size=img_x_size,
            img_y_size=img_y_size,
        )

        dur = (
            hint_duration
            if hint_duration is not None
            else (view_page_duration if view_page_duration is not None else max_index_ts)
        )
        return {
            "bvid": bvid,
            "duration": round(dur, 3) if dur else None,
            "mime_type": "image/jpeg",
            "data_b64": base64.b64encode(jpeg_bytes).decode("ascii"),
            "bytes": len(jpeg_bytes),
            "grid": "3x3",
            "source": "videoshot",
        }

    async def video_storyboard(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        bvid = params.get("bvid", "")
        if not isinstance(bvid, str) or not BVID_RE.fullmatch(bvid):
            raise CollectorError("invalid_bvid")
        raw_max = params.get("max_seconds", STORYBOARD_YTDLP_MAX_SECONDS)
        max_seconds = STORYBOARD_YTDLP_MAX_SECONDS if raw_max is None else raw_max
        if (
            isinstance(max_seconds, bool)
            or not isinstance(max_seconds, int)
            or not 30 <= max_seconds <= STORYBOARD_MAX_SECONDS_CAP
        ):
            raise CollectorError("video_download_duration")

        raw_page = params.get("page", 1)
        page = 1 if raw_page is None else raw_page
        if isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= 999:
            raise CollectorError("invalid_params")

        raw_cid = params.get("cid")
        if raw_cid is None:
            cid: int | None = None
        elif isinstance(raw_cid, bool) or not isinstance(raw_cid, int) or raw_cid <= 0:
            raise CollectorError("invalid_params")
        else:
            cid = raw_cid

        raw_duration = params.get("duration")
        if raw_duration is None:
            hint_duration: float | None = None
        elif (
            isinstance(raw_duration, bool)
            or not isinstance(raw_duration, (int, float))
            or not math.isfinite(raw_duration)
            or raw_duration <= 0
        ):
            raise CollectorError("invalid_params")
        else:
            hint_duration = float(raw_duration)

        videoshot_only = params.get("videoshot_only", False)
        if not isinstance(videoshot_only, bool):
            raise CollectorError("invalid_params")

        cookies = _normalize_cookies(params.get("cookies"))

        resolved_view_duration: list[float | None] = [None]
        try:
            return await self._video_storyboard_via_videoshot(
                bvid=bvid,
                page=page,
                cid=cid,
                hint_duration=hint_duration,
                cookies=cookies,
                resolved_view_duration=resolved_view_duration,
            )
        except CollectorError as exc:
            videoshot_reason = _format_videoshot_reason(exc)
            if videoshot_only:
                log.warning(
                    "event=bili_storyboard_failed bvid=%s videoshot_reason=%s fallback_reason=%s",
                    bvid,
                    videoshot_reason,
                    "videoshot_only",
                )
                raise
            log.info(
                "event=bili_videoshot_fallback bvid=%s reason=%s",
                bvid,
                videoshot_reason,
            )

        ytdlp_max_seconds = min(max_seconds, STORYBOARD_YTDLP_MAX_SECONDS)
        known_duration = hint_duration if hint_duration is not None else resolved_view_duration[0]
        if known_duration is not None and known_duration > ytdlp_max_seconds:
            log.warning(
                "event=bili_storyboard_failed bvid=%s videoshot_reason=%s fallback_reason=%s",
                bvid,
                videoshot_reason,
                "video_download_duration",
            )
            raise CollectorError("video_download_duration")

        async with self._storyboard_lock:
            await self.cleanup_stale()
            job_dir = await asyncio.to_thread(self._create_job_dir_sync)
            self._active_jobs.add(job_dir)
            env = self._subprocess_env(job_dir)
            cookie_path = job_dir / "cookies.txt"
            try:
                try:
                    cmd = [
                        *self._resolve_yt_dlp_cmd(),
                        "--no-playlist",
                        "--max-filesize",
                        "40M",
                        "--format",
                        STORYBOARD_YTDLP_FORMAT,
                        "--merge-output-format",
                        "mp4",
                        "--no-part",
                        "--no-mtime",
                        "--no-write-info-json",
                        "--no-write-thumbnail",
                        "--no-write-subs",
                        "--no-write-auto-subs",
                        "--no-cache-dir",
                        "--retries",
                        "0",
                        "--fragment-retries",
                        "0",
                        "--extractor-retries",
                        "0",
                        "--socket-timeout",
                        "15",
                        "--user-agent",
                        CHROME_USER_AGENT,
                        "--referer",
                        "https://www.bilibili.com/",
                        "--quiet",
                        "--no-warnings",
                        "-o",
                        str(job_dir / "video.%(ext)s"),
                    ]
                    if cookies:
                        cookie_text = _netscape_cookie_text(cookies)
                        await asyncio.to_thread(
                            self._write_private_file_sync, cookie_path, cookie_text
                        )
                        cmd.extend(["--cookies", str(cookie_path)])
                    video_url = (
                        f"https://www.bilibili.com/video/{bvid}?p={page}"
                        if page > 1
                        else f"https://www.bilibili.com/video/{bvid}"
                    )
                    cmd.append(video_url)

                    await self._pace()
                    rc, stdout, stderr = await self._exec_bounded(
                        cmd, cwd=job_dir, env=env, wait_limit=90.0
                    )
                    if rc != 0:
                        combined = (stderr + b"\n" + stdout).decode("utf-8", errors="ignore")
                        raise CollectorError(_classify_ytdlp_error(combined))
                finally:
                    wipe_cookie = asyncio.create_task(
                        asyncio.to_thread(self._unlink_sync, cookie_path)
                    )
                    try:
                        await asyncio.shield(wipe_cookie)
                    except asyncio.CancelledError:
                        await wipe_cookie
                        raise

                video_path = await asyncio.to_thread(self._find_downloaded_video_sync, job_dir)
                duration = await self._probe_duration(video_path, cwd=job_dir, env=env)
                if duration > ytdlp_max_seconds:
                    raise CollectorError("video_download_duration")
                frames = await self._extract_frames(video_path, duration, cwd=job_dir, env=env)
                jpeg_bytes = await asyncio.to_thread(_compose_storyboard_sync, frames)
                return {
                    "bvid": bvid,
                    "duration": round(duration, 3),
                    "mime_type": "image/jpeg",
                    "data_b64": base64.b64encode(jpeg_bytes).decode("ascii"),
                    "bytes": len(jpeg_bytes),
                    "grid": "3x3",
                    "source": "ytdlp_fallback",
                }
            except CollectorError as exc:
                log.warning(
                    "event=bili_storyboard_failed bvid=%s videoshot_reason=%s fallback_reason=%s",
                    bvid,
                    videoshot_reason,
                    exc.code,
                )
                raise
            finally:
                self._active_jobs.discard(job_dir)
                wipe_job = asyncio.create_task(asyncio.to_thread(self._rmtree_sync, job_dir))
                try:
                    await asyncio.shield(wipe_job)
                except asyncio.CancelledError:
                    await wipe_job
                    raise

    async def _bounded_http_raw(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        headers: dict[str, str],
        max_bytes: int,
    ) -> tuple[int, bytes, list[str]]:
        try:
            async with self._http.stream(
                method,
                url,
                params=params,
                data=data,
                headers=headers,
                follow_redirects=False,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise CollectorError(
                        "bili_redirect_forbidden", upstream_status=response.status_code
                    )
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise CollectorError("upstream_body_too_large")
                set_cookies = response.headers.get_list("set-cookie")
                return response.status_code, bytes(buf), set_cookies
        except CollectorError:
            raise
        except httpx.HTTPError:
            raise CollectorError("bili_upstream_unavailable") from None

    async def _fetch_spi_buvid(self) -> dict[str, str]:
        try:
            await self._pace()
            obj = await self._bounded_json(
                "GET",
                PUBLIC_API_ORIGIN + "/x/frontend/finger/spi",
                headers=_api_headers("api"),
                max_bytes=65_536,
            )
        except CollectorError:
            return {}
        if obj.get("code") != 0 or not isinstance(obj.get("data"), dict):
            return {}
        out: dict[str, str] = {}
        b3 = obj["data"].get("b_3")
        b4 = obj["data"].get("b_4")
        if is_valid_token_value(b3):
            out["buvid3"] = b3
        if is_valid_token_value(b4):
            out["buvid4"] = b4
        return out

    async def qr_generate(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        await self._pace()
        status_code, body, _ = await self._bounded_http_raw(
            "GET",
            PASSPORT_ORIGIN + QR_GENERATE_PATH,
            headers=_api_headers("api"),
            max_bytes=65_536,
        )
        if status_code >= 400:
            raise CollectorError("bili_http_status", upstream_status=status_code)
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("bili_invalid_json") from None
        if (
            not isinstance(obj, dict)
            or obj.get("code") != 0
            or not isinstance(obj.get("data"), dict)
        ):
            code = (
                obj.get("code")
                if isinstance(obj, dict) and isinstance(obj.get("code"), int)
                else None
            )
            raise CollectorError("bili_qr_generate_failed", upstream_code=code)
        qr_key = obj["data"].get("qrcode_key")
        qr_url = validate_qr_url(obj["data"].get("url"))
        if not isinstance(qr_key, str) or not QR_KEY_RE.fullmatch(qr_key) or qr_url is None:
            raise CollectorError("bili_qr_generate_failed")
        return {"qrcode_key": qr_key, "url": qr_url}

    async def qr_poll(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        qr_key = params.get("qrcode_key")
        if not isinstance(qr_key, str) or not QR_KEY_RE.fullmatch(qr_key):
            raise CollectorError("invalid_params")
        await self._pace()
        status_code, body, set_cookies = await self._bounded_http_raw(
            "GET",
            PASSPORT_ORIGIN + QR_POLL_PATH,
            params={"qrcode_key": qr_key},
            headers=_api_headers("api"),
            max_bytes=65_536,
        )
        if status_code >= 400:
            raise CollectorError("bili_http_status", upstream_status=status_code)
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("bili_invalid_json") from None
        if (
            not isinstance(obj, dict)
            or obj.get("code") != 0
            or not isinstance(obj.get("data"), dict)
        ):
            code = (
                obj.get("code")
                if isinstance(obj, dict) and isinstance(obj.get("code"), int)
                else None
            )
            raise CollectorError("bili_qr_poll_failed", upstream_code=code)

        data = obj["data"]
        poll_code = data.get("code")
        if poll_code == 86101:
            return {"status": "waiting"}
        if poll_code == 86090:
            return {"status": "scanned"}
        if poll_code == 86038:
            return {"status": "expired"}
        if poll_code != 0:
            raise CollectorError(
                "bili_qr_poll_failed",
                upstream_code=poll_code if isinstance(poll_code, int) else None,
            )

        merged_cookies = extract_bili_url_cookies(data.get("url"))
        merged_cookies.update(extract_bili_set_cookies(set_cookies))
        if not merged_cookies.get("sessdata") or not merged_cookies.get("bili_jct"):
            raise CollectorError("bili_qr_cookies_missing")

        if not merged_cookies.get("buvid3") or not merged_cookies.get("buvid4"):
            spi = await self._fetch_spi_buvid()
            for key in ("buvid3", "buvid4"):
                if not merged_cookies.get(key) and spi.get(key):
                    merged_cookies[key] = spi[key]

        raw_rt = str(data.get("refresh_token") or "").strip()
        refresh_token = raw_rt if is_valid_token_value(raw_rt, max_len=256) else ""
        return {
            "status": "confirmed",
            "cookies": {
                "sessdata": merged_cookies.get("sessdata", ""),
                "bili_jct": merged_cookies.get("bili_jct", ""),
                "buvid3": merged_cookies.get("buvid3", ""),
                "buvid4": merged_cookies.get("buvid4", ""),
            },
            "refresh_token": refresh_token,
        }

    async def cookie_refresh(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        cookies = _normalize_cookies(params.get("cookies"))
        old_jct = cookies.get("bili_jct", "")
        if not cookies.get("SESSDATA") or not old_jct:
            raise CollectorError("bili_credentials_invalid")
        old_refresh_token = str(params.get("refresh_token") or "").strip()
        if not is_valid_token_value(old_refresh_token, max_len=256):
            raise CollectorError("bili_refresh_token_missing")

        old_headers = _api_headers("api", cookies=cookies)

        # Step 1: Check whether Bilibili requests a cookie refresh
        await self._pace()
        status_code, body, _ = await self._bounded_http_raw(
            "GET",
            PASSPORT_ORIGIN + COOKIE_INFO_PATH,
            params={"csrf": old_jct},
            headers=old_headers,
            max_bytes=65_536,
        )
        if status_code == 401:
            raise CollectorError("bili_cookie_expired", upstream_status=401)
        if status_code in {412, 429}:
            raise CollectorError("bili_account_risk", upstream_status=status_code)
        if status_code >= 400:
            raise CollectorError("bili_http_status", upstream_status=status_code)
        try:
            info_obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("bili_invalid_json") from None
        if not isinstance(info_obj, dict):
            raise CollectorError("bili_invalid_json")
        info_code = info_obj.get("code")
        if info_code == -101:
            raise CollectorError("bili_cookie_expired", upstream_code=-101)
        if info_code in {-352, -412}:
            raise CollectorError("bili_account_risk", upstream_code=info_code)
        if info_code != 0 or not isinstance(info_obj.get("data"), dict):
            raise CollectorError(
                "bili_refresh_unavailable",
                upstream_code=info_code if isinstance(info_code, int) else None,
            )

        info_data = info_obj["data"]
        if not info_data.get("refresh"):
            return {"refreshed": False, "needs_refresh": False, "reason": "fresh"}

        raw_ts = info_data.get("timestamp")
        ts_ms = (
            int(raw_ts)
            if isinstance(raw_ts, int) and not isinstance(raw_ts, bool) and raw_ts > 0
            else int(time.time() * 1000)
        )
        cpath = correspond_path(ts_ms)

        # Step 2: Fetch correspond HTML page to obtain refresh_csrf
        await self._pace()
        c_status, c_body, _ = await self._bounded_http_raw(
            "GET",
            WEB_ORIGIN + CORRESPOND_PREFIX + cpath,
            headers=old_headers,
            max_bytes=262_144,
        )
        if c_status == 401:
            raise CollectorError("bili_cookie_expired", upstream_status=401)
        if c_status in {412, 429}:
            raise CollectorError("bili_account_risk", upstream_status=c_status)
        if c_status >= 400:
            raise CollectorError("bili_http_status", upstream_status=c_status)
        refresh_csrf = extract_refresh_csrf(c_body.decode("utf-8", errors="ignore"))
        if not refresh_csrf:
            raise CollectorError("bili_refresh_csrf_missing")

        # Step 3: Exchange refresh_csrf + old refresh_token for new cookies + new refresh_token
        await self._pace()
        r_status, r_body, r_set_cookies = await self._bounded_http_raw(
            "POST",
            PASSPORT_ORIGIN + COOKIE_REFRESH_PATH,
            data={
                "csrf": old_jct,
                "refresh_csrf": refresh_csrf,
                "source": "main_web",
                "refresh_token": old_refresh_token,
            },
            headers=old_headers,
            max_bytes=65_536,
        )
        if r_status == 401:
            raise CollectorError("bili_cookie_expired", upstream_status=401)
        if r_status in {412, 429}:
            raise CollectorError("bili_account_risk", upstream_status=r_status)
        if r_status >= 400:
            raise CollectorError("bili_http_status", upstream_status=r_status)
        try:
            r_obj = json.loads(r_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("bili_invalid_json") from None
        if not isinstance(r_obj, dict):
            raise CollectorError("bili_invalid_json")
        r_code = r_obj.get("code")
        if r_code == -101:
            raise CollectorError("bili_cookie_expired", upstream_code=-101)
        if r_code in {-352, -412}:
            raise CollectorError("bili_account_risk", upstream_code=r_code)
        if r_code != 0 or not isinstance(r_obj.get("data"), dict):
            raise CollectorError(
                "bili_refresh_failed",
                upstream_code=r_code if isinstance(r_code, int) else None,
            )

        extracted = extract_bili_set_cookies(r_set_cookies)
        new_sessdata = extracted.get("sessdata", "")
        new_jct = extracted.get("bili_jct", "")
        new_refresh_token = str(r_obj["data"].get("refresh_token") or "").strip()
        if (
            not new_sessdata
            or not new_jct
            or not is_valid_token_value(new_refresh_token, max_len=256)
        ):
            raise CollectorError("bili_refresh_incomplete")

        new_cookies_canonical = {
            "SESSDATA": new_sessdata,
            "bili_jct": new_jct,
            "buvid3": extracted.get("buvid3") or cookies.get("buvid3", ""),
            "buvid4": extracted.get("buvid4") or cookies.get("buvid4", ""),
        }
        new_headers = _api_headers("api", cookies=new_cookies_canonical)

        # Step 4: Best-effort confirm refresh (invalidates old refresh_token on Bilibili side)
        confirmed = False
        try:
            await self._pace()
            cf_status, cf_body, _ = await self._bounded_http_raw(
                "POST",
                PASSPORT_ORIGIN + COOKIE_CONFIRM_PATH,
                data={
                    "csrf": new_jct,
                    "refresh_token": old_refresh_token,
                },
                headers=new_headers,
                max_bytes=65_536,
            )
            if cf_status < 400:
                cf_obj = json.loads(cf_body.decode("utf-8"))
                confirmed = isinstance(cf_obj, dict) and cf_obj.get("code") == 0
        except (CollectorError, UnicodeDecodeError, json.JSONDecodeError):
            confirmed = False

        return {
            "refreshed": True,
            "needs_refresh": True,
            "confirmed": confirmed,
            "cookies": {
                "sessdata": new_sessdata,
                "bili_jct": new_jct,
                "buvid3": new_cookies_canonical["buvid3"],
                "buvid4": new_cookies_canonical["buvid4"],
            },
            "refresh_token": new_refresh_token,
        }

    # ------------------------------------------------------------------
    # Pure-Python Protobuf Danmaku Sampler
    # ------------------------------------------------------------------

    async def _fetch_danmaku_segment(
        self, cid: int, segment_index: int, headers: dict[str, str]
    ) -> bytes:
        await self._pace()
        status_code, body, _ = await self._bounded_http_raw(
            "GET",
            PUBLIC_API_ORIGIN + DANMAKU_SEG_PATH,
            params={"type": "1", "oid": str(cid), "segment_index": str(segment_index)},
            headers=headers,
            max_bytes=MAX_SEGMENT_BYTES,
        )
        if status_code == 401:
            raise CollectorError("bili_cookie_expired", upstream_status=401)
        if status_code in {412, 429}:
            raise CollectorError("bili_account_risk", upstream_status=status_code)
        if status_code == 304:
            return b""
        if status_code >= 400:
            raise CollectorError("bili_http_status", upstream_status=status_code)
        return body

    async def danmaku_sample(self, params: dict[str, Any]) -> dict[str, Any]:
        """Fetch up to 2 danmaku protobuf segments and return < 8 KiB compact summary."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        cid = params.get("cid")
        if isinstance(cid, bool) or not isinstance(cid, int) or not 1 <= cid <= 10**15:
            raise CollectorError("invalid_params")
        raw_duration = params.get("duration")
        if raw_duration is None:
            duration: float | None = None
        elif (
            isinstance(raw_duration, bool)
            or not isinstance(raw_duration, (int, float))
            or not math.isfinite(raw_duration)
            or raw_duration <= 0
        ):
            raise CollectorError("invalid_params")
        else:
            duration = float(raw_duration)

        raw_max_items = params.get("max_items", DANMAKU_DEFAULT_MAX_ITEMS)
        max_items = DANMAKU_DEFAULT_MAX_ITEMS if raw_max_items is None else raw_max_items
        if (
            isinstance(max_items, bool)
            or not isinstance(max_items, int)
            or not 1 <= max_items <= DANMAKU_MAX_ITEMS_CAP
        ):
            raise CollectorError("invalid_params")

        cookies = _normalize_cookies(params.get("cookies"))
        headers = _api_headers("api", cookies=cookies)

        raw_seg1 = await self._fetch_danmaku_segment(cid, 1, headers)
        try:
            all_elems = parse_dm_seg_reply(raw_seg1)
        except ValueError:
            raise CollectorError("danmaku_decode_failed") from None

        want_seg2 = (duration is not None and duration > 360.0) or (
            duration is None
            and bool(all_elems)
            and max(e.progress_ms for e in all_elems) >= 300_000
        )
        if want_seg2:
            try:
                raw_seg2 = await self._fetch_danmaku_segment(cid, 2, headers)
                if raw_seg2:
                    all_elems.extend(parse_dm_seg_reply(raw_seg2))
            except CollectorError as exc:
                if exc.code in {"bili_cookie_expired", "bili_account_risk"}:
                    raise
            except ValueError:
                pass

        return summarize_danmaku(all_elems, duration=duration, max_items=max_items)

    # ------------------------------------------------------------------
    # NAS Media Staging, Chunked Transfer & Cleanup
    # ------------------------------------------------------------------

    async def _delete_staged_entry(self, media_id: str) -> bool:
        entry = self._staged_media.pop(media_id, None)
        if entry is None:
            return False
        current = asyncio.current_task()
        if entry.expiry_task is not None and entry.expiry_task is not current:
            entry.expiry_task.cancel()
        self._active_jobs.discard(entry.job_dir)
        wipe = asyncio.create_task(asyncio.to_thread(self._rmtree_sync, entry.job_dir))
        try:
            await asyncio.shield(wipe)
        except asyncio.CancelledError:
            await wipe
            raise
        return True

    async def _expire_media_after(self, media_id: str, delay: float) -> None:
        try:
            await asyncio.sleep(delay)
            await self._delete_staged_entry(media_id)
        except asyncio.CancelledError:
            return
        except Exception:
            log.info("event=bili_media_expire_error media_id=%s", media_id[:8])

    async def purge_expired_media(self) -> int:
        now = time.monotonic()
        expired = [mid for mid, item in list(self._staged_media.items()) if now >= item.expires_at]
        removed = 0
        for mid in expired:
            if await self._delete_staged_entry(mid):
                removed += 1
        return removed

    async def release_all_media(self) -> int:
        ids = list(self._staged_media.keys())
        removed = 0
        for mid in ids:
            if await self._delete_staged_entry(mid):
                removed += 1
        return removed

    async def _download_cdn_single(
        self,
        url: str,
        dest: Path,
        *,
        max_bytes: int,
    ) -> tuple[bool, int, int | None, str | None]:
        """Stream one CDN URL with Range continuation, strict allowlist, ZERO cookies/Origin."""
        try:
            current_url = _validate_cdn_url(url)
        except CollectorError:
            return False, 0, None, "video_download_network_forbidden"
        written = 0
        total_expected: int | None = None
        completed = False
        await self._shielded_unlink(dest)

        try:
            with dest.open("wb") as out:
                for _chunk_idx in range(CDN_MAX_CHUNKS):
                    redirects = 0
                    while True:
                        if self._dns_resolver is not None and not self._owns_client:
                            parsed_cur = urlsplit(current_url)
                            cur_host = (parsed_cur.hostname or "").lower()
                            cur_port = parsed_cur.port or 443
                            try:
                                await _resolve_public_ips(
                                    cur_host, cur_port, resolver=self._dns_resolver
                                )
                            except CollectorError:
                                return False, written, None, "video_download_network_forbidden"
                            except OSError:
                                return False, written, None, "video_download_unavailable"
                        headers = {
                            **_cdn_headers(referer=True),
                            "Range": f"bytes={written}-",
                        }
                        # Build a bare Request directly so httpx's mutable CookieJar NEVER
                        # merges Set-Cookie values onto CDN GETs or redirected hops.
                        req = httpx.Request("GET", current_url, headers=headers)
                        try:
                            resp = await self._http.send(
                                req,
                                stream=True,
                                follow_redirects=False,
                            )
                        except CollectorError as exc:
                            if exc.code == "video_download_network_forbidden":
                                return False, written, None, "video_download_network_forbidden"
                            raise
                        except httpx.TimeoutException:
                            return False, written, None, "video_download_timeout"
                        except httpx.HTTPError:
                            return False, written, None, "video_download_unavailable"

                        try:
                            status = resp.status_code
                            if status in {301, 302, 303, 307, 308}:
                                if redirects >= CDN_MAX_REDIRECTS:
                                    return (
                                        False,
                                        written,
                                        status,
                                        "video_download_network_forbidden",
                                    )
                                loc = (resp.headers.get("location") or "").strip()
                                if not loc:
                                    return (
                                        False,
                                        written,
                                        status,
                                        "video_download_network_forbidden",
                                    )
                                next_url = urljoin(current_url, loc)
                                try:
                                    current_url = _validate_cdn_url(next_url)
                                except CollectorError:
                                    return (
                                        False,
                                        written,
                                        status,
                                        "video_download_network_forbidden",
                                    )
                                redirects += 1
                                continue
                            if status == 416 and written > 0 and total_expected is None:
                                _, _, unsat_total = _parse_content_range(
                                    resp.headers.get("content-range")
                                )
                                if unsat_total is None or unsat_total == written:
                                    completed = True
                                    return True, written, status, None
                                return False, written, status, "video_download_unavailable"
                            if status not in {200, 206}:
                                return False, written, status, None

                            if status == 200 and written > 0:
                                out.seek(0)
                                out.truncate(0)
                                written = 0

                            raw_cl = resp.headers.get("content-length")
                            declared_cl: int | None = None
                            if raw_cl and raw_cl.isdigit():
                                declared_cl = int(raw_cl)
                                if written + declared_cl > max_bytes:
                                    raise CollectorError("video_download_size")

                            cr_start: int | None = None
                            cr_end: int | None = None
                            if status == 206:
                                cr_start, cr_end, parsed_total = _parse_content_range(
                                    resp.headers.get("content-range")
                                )
                                if cr_start is not None and cr_start != written:
                                    return False, written, status, "video_download_unavailable"
                                if parsed_total is not None:
                                    if parsed_total > max_bytes:
                                        raise CollectorError("video_download_size")
                                    total_expected = parsed_total

                            chunk_bytes = 0
                            async for piece in resp.aiter_bytes(chunk_size=65_536):
                                if not piece:
                                    continue
                                written += len(piece)
                                chunk_bytes += len(piece)
                                if written > max_bytes:
                                    raise CollectorError("video_download_size")
                                out.write(piece)
                            out.flush()

                            if declared_cl is not None and chunk_bytes < declared_cl:
                                return False, written, status, "video_download_unavailable"
                            if (
                                status == 206
                                and cr_start is not None
                                and cr_end is not None
                                and chunk_bytes < (cr_end - cr_start + 1)
                            ):
                                return False, written, status, "video_download_unavailable"

                            if status == 200:
                                completed = written > 0
                                return completed, written, status, None
                            if total_expected is not None and written >= total_expected:
                                completed = written > 0
                                return completed, written, status, None
                            if chunk_bytes == 0:
                                if total_expected is None and written > 0:
                                    completed = True
                                    return True, written, status, None
                                return False, written, status, "video_download_unavailable"
                            break
                        except CollectorError as exc:
                            if exc.code == "video_download_network_forbidden":
                                return False, written, None, "video_download_network_forbidden"
                            raise
                        except httpx.TimeoutException:
                            return False, written, None, "video_download_timeout"
                        except httpx.HTTPError:
                            return False, written, None, "video_download_unavailable"
                        finally:
                            await resp.aclose()
                            self._http.cookies.clear()
            return False, written, None, "video_download_unavailable"
        finally:
            if not completed:
                await self._shielded_unlink(dest)

    async def _download_cdn_stream(
        self,
        urls: list[str],
        dest: Path,
        *,
        max_bytes: int,
        max_total_seconds: float | None = CDN_STREAM_DEFAULT_MAX_SECONDS,
    ) -> int:
        if not urls:
            raise CollectorError("video_download_cdn_host_blocked")
        observed_statuses: list[int] = []
        observed_errors: list[str] = []
        limit_secs = max(0.01, float(max_total_seconds)) if max_total_seconds is not None else None

        try:
            async with asyncio.timeout(limit_secs):
                for idx, candidate in enumerate(urls):
                    try:
                        _validate_cdn_url(candidate)
                    except CollectorError:
                        observed_errors.append("video_download_network_forbidden")
                        continue
                    has_more_candidates = idx < len(urls) - 1
                    for attempt in range(1 + CDN_TRANSIENT_RETRIES):
                        try:
                            ok, written, status, err_code = await self._download_cdn_single(
                                candidate, dest, max_bytes=max_bytes
                            )
                        except BaseException:
                            await self._shielded_unlink(dest)
                            raise
                        if ok:
                            return written
                        await self._shielded_unlink(dest)
                        if status is not None:
                            observed_statuses.append(status)
                        if err_code:
                            observed_errors.append(err_code)
                            if err_code == "video_download_network_forbidden":
                                # Do not retry blocked redirect/host/DNS; fail over cleanly.
                                break
                        if status in CDN_FAILOVER_STATUSES:
                            break
                        if err_code == "video_download_timeout":
                            # Fail over immediately if another mirror exists; retry once on last.
                            if not has_more_candidates and attempt < 1:
                                await asyncio.sleep(0.25)
                                continue
                            break
                        if status in CDN_TRANSIENT_STATUSES or (
                            err_code == "video_download_unavailable"
                        ):
                            if attempt < CDN_TRANSIENT_RETRIES:
                                await asyncio.sleep(0.25 * (attempt + 1))
                                continue
                        break
        except TimeoutError:
            await self._shielded_unlink(dest)
            raise CollectorError("video_download_timeout") from None

        if 567 in observed_statuses:
            raise CollectorError("video_download_cdn_http_567", upstream_status=567)
        if 403 in observed_statuses:
            raise CollectorError("video_download_cdn_http_403", upstream_status=403)
        if any(500 <= st < 600 for st in observed_statuses):
            raise CollectorError("video_download_cdn_http_5xx")
        if "video_download_timeout" in observed_errors:
            raise CollectorError("video_download_timeout")
        if "video_download_network_forbidden" in observed_errors:
            raise CollectorError("video_download_network_forbidden")
        raise CollectorError("video_download_unavailable")

    async def _download_dash_candidates(
        self,
        candidates: list[dict[str, Any]],
        dest: Path,
        *,
        max_bytes: int,
        max_total_seconds: float = CDN_STREAM_DEFAULT_MAX_SECONDS,
    ) -> int:
        """Try ranked DASH tracks in priority order within a bounded wall-clock deadline."""
        first_non_size_err: CollectorError | None = None
        saw_size_err = False
        budget_secs = max(0.01, float(max_total_seconds))
        deadline = time.monotonic() + budget_secs
        try:
            async with asyncio.timeout(budget_secs):
                for track in candidates:
                    remaining_secs = deadline - time.monotonic()
                    if remaining_secs <= 0:
                        raise TimeoutError
                    try:
                        return await self._download_cdn_stream(
                            track["urls"],
                            dest,
                            max_bytes=max_bytes,
                            max_total_seconds=remaining_secs,
                        )
                    except CollectorError as exc:
                        await self._shielded_unlink(dest)
                        if exc.code == "video_download_timeout" and time.monotonic() >= deadline:
                            raise
                        if exc.code == "video_download_size":
                            saw_size_err = True
                            continue
                        if first_non_size_err is None:
                            first_non_size_err = exc
                        continue
        except TimeoutError:
            await self._shielded_unlink(dest)
            raise CollectorError("video_download_timeout") from None
        except BaseException:
            await self._shielded_unlink(dest)
            raise

        if first_non_size_err is not None:
            raise first_non_size_err
        if saw_size_err:
            raise CollectorError("video_download_size")
        raise CollectorError("video_download_unavailable")

    async def _mux_video_mp4(
        self,
        video_path: Path,
        audio_path: Path,
        out_path: Path,
        *,
        cwd: Path,
        env: dict[str, str],
    ) -> None:
        rc, _, _ = await self._exec_bounded(
            [
                self._ffmpeg_bin,
                "-v",
                "error",
                "-nostdin",
                "-y",
                "-protocol_whitelist",
                "file",
                "-threads",
                "2",
                "-max_streams",
                "4",
                "-i",
                str(video_path),
                "-i",
                str(audio_path),
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-c",
                "copy",
                "-movflags",
                "+faststart",
                "-threads",
                "2",
                str(out_path),
            ],
            cwd=cwd,
            env=env,
            wait_limit=90.0,
        )
        if rc != 0 or not await asyncio.to_thread(self._is_nonempty_file_sync, out_path):
            raise CollectorError("video_download_invalid_media")

    async def _transcode_audio_mp3(
        self,
        in_path: Path,
        out_path: Path,
        *,
        cwd: Path,
        env: dict[str, str],
    ) -> None:
        rc, _, _ = await self._exec_bounded(
            [
                self._ffmpeg_bin,
                "-v",
                "error",
                "-nostdin",
                "-y",
                "-protocol_whitelist",
                "file",
                "-threads",
                "2",
                "-i",
                str(in_path),
                "-vn",
                "-sn",
                "-dn",
                "-map",
                "0:a:0",
                "-map_metadata",
                "-1",
                "-fflags",
                "+bitexact",
                "-ac",
                "1",
                "-ar",
                "16000",
                "-b:a",
                "32k",
                "-c:a",
                "libmp3lame",
                "-f",
                "mp3",
                str(out_path),
            ],
            cwd=cwd,
            env=env,
            wait_limit=120.0,
        )
        if rc != 0 or not await asyncio.to_thread(self._is_nonempty_file_sync, out_path):
            raise CollectorError("video_download_invalid_media")

    async def _wbi_api_json(
        self,
        path: str,
        *,
        params: dict[str, str] | None = None,
        cookies: dict[str, str],
        allow_anonymous_nav: bool = False,
    ) -> dict[str, Any]:
        headers = _api_headers("api", cookies=cookies)
        await self._pace()
        status_code, body, _ = await self._bounded_http_raw(
            "GET",
            PUBLIC_API_ORIGIN + path,
            params=params,
            headers=headers,
            max_bytes=PUBLIC_GET_MAX_BYTES,
        )
        if status_code == 401:
            raise CollectorError("video_download_cookie_expired", upstream_status=401)
        if status_code in {412, 429}:
            raise CollectorError("video_download_risk", upstream_status=status_code)
        if status_code >= 400:
            raise CollectorError("video_download_unavailable", upstream_status=status_code)
        try:
            obj = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise CollectorError("video_download_unavailable") from None
        if not isinstance(obj, dict):
            raise CollectorError("video_download_unavailable")
        _check_bili_risk_payload(
            obj,
            allow_anonymous_nav=allow_anonymous_nav and not bool(cookies.get("SESSDATA")),
        )
        return obj

    async def _fetch_playurl_metadata(
        self,
        *,
        bvid: str,
        page: int,
        cid: int | None,
        cookies: dict[str, str],
    ) -> tuple[int, float, dict[str, Any]]:
        nav_obj = await self._wbi_api_json(
            "/x/web-interface/nav",
            cookies=cookies,
            allow_anonymous_nav=True,
        )
        if nav_obj.get("code") not in {0, -101}:
            raise CollectorError("video_download_unavailable")
        keys = _extract_wbi_keys(nav_obj.get("data") or {})

        view_obj = await self._wbi_api_json(
            "/x/web-interface/view",
            params={"bvid": bvid},
            cookies=cookies,
        )
        view_code = view_obj.get("code")
        view_data = view_obj.get("data")
        if view_code != 0 or not isinstance(view_data, dict):
            if view_code in {-404, -403, 62002, 62004, 62012}:
                raise CollectorError("video_download_restricted", upstream_code=view_code)
            raise CollectorError("video_download_unavailable")
        if view_data.get("bvid") and view_data.get("bvid") != bvid:
            raise CollectorError("video_download_restricted")
        rights = view_data.get("rights") if isinstance(view_data.get("rights"), dict) else {}
        if (
            view_data.get("is_upower_exclusive")
            or view_data.get("is_live")
            or rights.get("pay")
            or rights.get("ugc_pay")
        ):
            raise CollectorError("video_download_restricted")

        pages = view_data.get("pages")
        resolved_cid: int | None = cid
        duration: float | None = None
        if isinstance(pages, list) and pages:
            if page > len(pages):
                raise CollectorError("video_download_part_not_found")
            selected = pages[page - 1]
            if not isinstance(selected, dict):
                raise CollectorError("video_download_restricted")
            if resolved_cid is None:
                raw_cid = selected.get("cid")
                if isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0:
                    resolved_cid = raw_cid
            duration = _checked_positive_number(
                selected.get("duration")
            ) or _checked_positive_number(view_data.get("duration"))
        else:
            if page != 1:
                raise CollectorError("video_download_part_not_found")
            if resolved_cid is None:
                raw_cid = view_data.get("cid")
                if isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0:
                    resolved_cid = raw_cid
            duration = _checked_positive_number(view_data.get("duration"))

        if resolved_cid is None or duration is None:
            raise CollectorError("video_download_restricted")

        last_err: CollectorError | None = None
        for qn in (32, 16):
            signed = _wbi_sign(
                {
                    "bvid": bvid,
                    "cid": resolved_cid,
                    "qn": qn,
                    "fnval": 16,
                    "fnver": 0,
                    "fourk": 0,
                },
                keys,
                time.time(),
            )
            play_obj = await self._wbi_api_json(
                PLAYURL_WBI_PATH,
                params=signed,
                cookies=cookies,
            )
            play_code = play_obj.get("code")
            if play_code != 0:
                if play_code in {-10403, -403, -404, 87007, 87008}:
                    raise CollectorError("video_download_restricted", upstream_code=play_code)
                last_err = CollectorError("video_download_unavailable")
                continue
            play_data = play_obj.get("data")
            if not isinstance(play_data, dict):
                last_err = CollectorError("video_download_unavailable")
                continue
            if play_data.get("is_preview") == 1:
                raise CollectorError("video_download_restricted")
            if isinstance(play_data.get("dash"), dict) or isinstance(play_data.get("durl"), list):
                return resolved_cid, duration, play_data
            last_err = CollectorError("video_download_format")

        raise last_err or CollectorError("video_download_unavailable")

    async def _ytdlp_fetch_media(
        self,
        *,
        bvid: str,
        page: int,
        audio_only: bool,
        max_bytes: int,
        cookies: dict[str, str],
        job_dir: Path,
        env: dict[str, str],
    ) -> Path:
        cookie_path = job_dir / "cookies.txt"
        out_prefix = "audio_dl" if audio_only else "video_dl"
        fmt = MEDIA_YTDLP_AUDIO_FORMAT if audio_only else MEDIA_YTDLP_VIDEO_FORMAT
        cmd = [
            *self._resolve_yt_dlp_cmd(),
            "--no-playlist",
            "--max-filesize",
            str(max_bytes),
            "--format",
            fmt,
            "--no-part",
            "--no-mtime",
            "--no-write-info-json",
            "--no-write-thumbnail",
            "--no-write-subs",
            "--no-write-auto-subs",
            "--no-cache-dir",
            "--retries",
            "1",
            "--fragment-retries",
            "1",
            "--extractor-retries",
            "1",
            "--socket-timeout",
            "15",
            "--user-agent",
            CHROME_USER_AGENT,
            "--referer",
            "https://www.bilibili.com/",
            "--quiet",
            "--no-warnings",
            "-o",
            str(job_dir / f"{out_prefix}.%(ext)s"),
        ]
        if not audio_only:
            cmd.extend(["--merge-output-format", "mp4"])
        try:
            if cookies:
                cookie_text = _netscape_cookie_text(cookies)
                await asyncio.to_thread(self._write_private_file_sync, cookie_path, cookie_text)
                cmd.extend(["--cookies", str(cookie_path)])
            video_url = (
                f"https://www.bilibili.com/video/{bvid}?p={page}"
                if page > 1
                else f"https://www.bilibili.com/video/{bvid}"
            )
            cmd.append(video_url)
            await self._pace()
            rc, stdout, stderr = await self._exec_bounded(
                cmd, cwd=job_dir, env=env, wait_limit=120.0
            )
            if rc != 0:
                combined = (stderr + b"\n" + stdout).decode("utf-8", errors="ignore")
                raise CollectorError(_classify_ytdlp_error(combined))
        finally:
            wipe_cookie = asyncio.create_task(asyncio.to_thread(self._unlink_sync, cookie_path))
            try:
                await asyncio.shield(wipe_cookie)
            except asyncio.CancelledError:
                await wipe_cookie
                raise

        def _find_output() -> Path:
            for item in job_dir.iterdir():
                if item.name.startswith(f"{out_prefix}.") and item.name != "cookies.txt":
                    info = item.lstat()
                    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                        raise CollectorError("video_download_invalid_media")
                    if not 0 < info.st_size <= max_bytes:
                        raise CollectorError("video_download_size")
                    return item
            raise CollectorError("video_download_unavailable")

        return await asyncio.to_thread(_find_output)

    async def _prepare_video_mp4(
        self,
        *,
        bvid: str,
        page: int,
        duration: float,
        play_data: dict[str, Any] | None,
        max_seconds: int,
        max_video_bytes: int,
        cookies: dict[str, str],
        job_dir: Path,
        env: dict[str, str],
    ) -> tuple[Path, float]:
        video_part = job_dir / "video.m4s"
        audio_part = job_dir / "audio.m4s"
        out_mp4 = job_dir / "staged.mp4"
        succeeded = False
        try:
            used_playurl = False
            if isinstance(play_data, dict):
                dash = play_data.get("dash")
                durl = play_data.get("durl")
                if isinstance(dash, dict):
                    selected = _select_dash_pair(dash, duration, max_video_bytes=max_video_bytes)
                    headroom = (
                        MEDIA_MUX_HEADROOM_BYTES
                        if max_video_bytes > MEDIA_MUX_HEADROOM_BYTES * 2
                        else 0
                    )
                    budget = max_video_bytes - headroom
                    download_deadline = time.monotonic() + MEDIA_DASH_TOTAL_DOWNLOAD_SECONDS
                    audio_bytes = await self._download_dash_candidates(
                        selected["audios"],
                        audio_part,
                        max_bytes=budget,
                        max_total_seconds=max(0.01, download_deadline - time.monotonic()),
                    )
                    remaining = budget - audio_bytes
                    if remaining <= 0:
                        raise CollectorError("video_download_size")
                    video_time_budget = download_deadline - time.monotonic()
                    if video_time_budget <= 0:
                        raise CollectorError("video_download_timeout")
                    await self._download_dash_candidates(
                        selected["videos"],
                        video_part,
                        max_bytes=remaining,
                        max_total_seconds=video_time_budget,
                    )
                    await self._mux_video_mp4(video_part, audio_part, out_mp4, cwd=job_dir, env=env)
                    used_playurl = True
                elif isinstance(durl, list) and len(durl) == 1 and isinstance(durl[0], dict):
                    durl_urls, had_raw = _extract_allowed_cdn_urls(durl[0])
                    if not durl_urls:
                        raise CollectorError(
                            "video_download_cdn_host_blocked"
                            if had_raw
                            else "video_download_format"
                        )
                    durl_size = _checked_positive_number(durl[0].get("size"))
                    if durl_size and durl_size > max_video_bytes:
                        raise CollectorError("video_download_size")
                    await self._download_cdn_stream(
                        durl_urls,
                        out_mp4,
                        max_bytes=max_video_bytes,
                        max_total_seconds=MEDIA_DASH_TOTAL_DOWNLOAD_SECONDS,
                    )
                    used_playurl = True

            if not used_playurl:
                dl_path = await self._ytdlp_fetch_media(
                    bvid=bvid,
                    page=page,
                    audio_only=False,
                    max_bytes=max_video_bytes,
                    cookies=cookies,
                    job_dir=job_dir,
                    env=env,
                )
                rc, _, _ = await self._exec_bounded(
                    [
                        self._ffmpeg_bin,
                        "-v",
                        "error",
                        "-nostdin",
                        "-y",
                        "-protocol_whitelist",
                        "file",
                        "-threads",
                        "2",
                        "-i",
                        str(dl_path),
                        "-c",
                        "copy",
                        "-movflags",
                        "+faststart",
                        str(out_mp4),
                    ],
                    cwd=job_dir,
                    env=env,
                    wait_limit=90.0,
                )
                await self._shielded_unlink(dl_path)
                if rc != 0 or not await asyncio.to_thread(self._is_nonempty_file_sync, out_mp4):
                    raise CollectorError("video_download_invalid_media")

            info = await asyncio.to_thread(out_mp4.lstat)
            if not 0 < info.st_size <= max_video_bytes:
                raise CollectorError("video_download_size")
            probed = await self._probe_duration(out_mp4, cwd=job_dir, env=env)
            if probed > max_seconds:
                raise CollectorError("video_download_duration")
            succeeded = True
            return out_mp4, probed
        finally:
            await self._shielded_unlink(video_part)
            await self._shielded_unlink(audio_part)
            if not succeeded:
                await self._shielded_unlink(out_mp4)

    async def _prepare_audio_keyframes(
        self,
        *,
        bvid: str,
        page: int,
        cid: int | None,
        duration: float,
        play_data: dict[str, Any] | None,
        max_audio_seconds: int,
        max_audio_bytes: int,
        cookies: dict[str, str],
        job_dir: Path,
        env: dict[str, str],
    ) -> tuple[Path, float, str | None, int | None]:
        audio_part = job_dir / "audio_src.m4s"
        out_mp3 = job_dir / "staged.mp3"
        raw_cap = min(max(max_audio_bytes * 4, 24 * 1024 * 1024), MEDIA_RAW_AUDIO_CAP_BYTES)
        dl_src: Path | None = None
        succeeded = False
        try:
            dash = play_data.get("dash") if isinstance(play_data, dict) else None
            if isinstance(dash, dict):
                audio_candidates = _rank_dash_audios(dash, duration)
                await self._download_dash_candidates(
                    audio_candidates,
                    audio_part,
                    max_bytes=raw_cap,
                    max_total_seconds=MEDIA_AUDIO_TOTAL_DOWNLOAD_SECONDS,
                )
                dl_src = audio_part
            else:
                dl_src = await self._ytdlp_fetch_media(
                    bvid=bvid,
                    page=page,
                    audio_only=True,
                    max_bytes=raw_cap,
                    cookies=cookies,
                    job_dir=job_dir,
                    env=env,
                )
            await self._transcode_audio_mp3(dl_src, out_mp3, cwd=job_dir, env=env)
            info = await asyncio.to_thread(out_mp3.lstat)
            if not 0 < info.st_size <= max_audio_bytes:
                raise CollectorError("video_download_size")
            probed = await self._probe_duration(out_mp3, cwd=job_dir, env=env)
            if probed > max_audio_seconds:
                raise CollectorError("video_download_duration")
            succeeded = True
        finally:
            await self._shielded_unlink(audio_part)
            if dl_src is not None and dl_src != audio_part:
                await self._shielded_unlink(dl_src)
            if not succeeded:
                await self._shielded_unlink(out_mp3)

        storyboard_b64: str | None = None
        storyboard_bytes: int | None = None
        try:
            sb = await self._video_storyboard_via_videoshot(
                bvid=bvid,
                page=page,
                cid=cid,
                hint_duration=probed,
                cookies=cookies,
                resolved_view_duration=[probed],
            )
            storyboard_b64 = sb["data_b64"]
            storyboard_bytes = sb["bytes"]
        except CollectorError as exc:
            if exc.code in {"bili_cookie_expired", "bili_account_risk"}:
                raise
            log.info(
                "event=bili_audio_keyframes_videoshot_skipped bvid=%s reason=%s",
                bvid,
                _format_videoshot_reason(exc),
            )
        return out_mp3, probed, storyboard_b64, storyboard_bytes

    async def video_fetch(self, params: dict[str, Any]) -> dict[str, Any]:
        """Fetch bounded video MP4 or audio+keyframes on NAS and stage for chunked transfer."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        bvid = params.get("bvid", "")
        if not isinstance(bvid, str) or not BVID_RE.fullmatch(bvid):
            raise CollectorError("invalid_bvid")

        raw_page = params.get("page", 1)
        page = 1 if raw_page is None else raw_page
        if isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= 999:
            raise CollectorError("invalid_params")

        raw_cid = params.get("cid")
        if raw_cid is None:
            cid: int | None = None
        elif isinstance(raw_cid, bool) or not isinstance(raw_cid, int) or raw_cid <= 0:
            raise CollectorError("invalid_params")
        else:
            cid = raw_cid

        mode = params.get("mode", "auto")
        if not isinstance(mode, str) or mode not in {"auto", "video_mp4", "audio_keyframes"}:
            raise CollectorError("invalid_params")

        raw_max_sec = params.get("max_seconds", MEDIA_DEFAULT_MAX_VIDEO_SECONDS)
        max_seconds = MEDIA_DEFAULT_MAX_VIDEO_SECONDS if raw_max_sec is None else raw_max_sec
        if (
            isinstance(max_seconds, bool)
            or not isinstance(max_seconds, int)
            or not 30 <= max_seconds <= MEDIA_DEFAULT_MAX_VIDEO_SECONDS
        ):
            raise CollectorError("invalid_params")

        raw_max_audio_sec = params.get("max_audio_seconds", MEDIA_DEFAULT_MAX_AUDIO_SECONDS)
        max_audio_seconds = (
            MEDIA_DEFAULT_MAX_AUDIO_SECONDS if raw_max_audio_sec is None else raw_max_audio_sec
        )
        if (
            isinstance(max_audio_seconds, bool)
            or not isinstance(max_audio_seconds, int)
            or not 60 <= max_audio_seconds <= MEDIA_MAX_AUDIO_SECONDS_CAP
        ):
            raise CollectorError("invalid_params")

        raw_max_vbytes = params.get("max_video_bytes", MEDIA_DEFAULT_MAX_VIDEO_BYTES)
        max_video_bytes = (
            MEDIA_DEFAULT_MAX_VIDEO_BYTES if raw_max_vbytes is None else raw_max_vbytes
        )
        if (
            isinstance(max_video_bytes, bool)
            or not isinstance(max_video_bytes, int)
            or not 1024 <= max_video_bytes <= MEDIA_HARD_MAX_VIDEO_BYTES
        ):
            raise CollectorError("invalid_params")

        raw_max_abytes = params.get("max_audio_bytes", MEDIA_DEFAULT_MAX_AUDIO_BYTES)
        max_audio_bytes = (
            MEDIA_DEFAULT_MAX_AUDIO_BYTES if raw_max_abytes is None else raw_max_abytes
        )
        if (
            isinstance(max_audio_bytes, bool)
            or not isinstance(max_audio_bytes, int)
            or not 1024 <= max_audio_bytes <= MEDIA_HARD_MAX_AUDIO_BYTES
        ):
            raise CollectorError("invalid_params")

        cookies = _normalize_cookies(params.get("cookies"))

        async with self._media_lock:
            await self.purge_expired_media()
            if self._staged_media:
                raise CollectorError("media_slot_busy")
            await self.cleanup_stale()
            job_dir = await asyncio.to_thread(self._create_job_dir_sync)
            self._active_jobs.add(job_dir)
            env = self._subprocess_env(job_dir)
            staged = False
            try:
                resolved_cid = cid
                play_data: dict[str, Any] | None = None
                try:
                    resolved_cid, duration, play_data = await self._fetch_playurl_metadata(
                        bvid=bvid, page=page, cid=cid, cookies=cookies
                    )
                except CollectorError as exc:
                    if exc.code in {
                        "video_download_cookie_expired",
                        "video_download_risk",
                        "video_download_restricted",
                        "video_download_part_not_found",
                    }:
                        raise
                    # Fall back to yt-dlp when playurl API itself cannot supply streams.
                    duration = float(max_seconds if mode == "video_mp4" else max_audio_seconds)

                if mode == "video_mp4":
                    if duration > max_seconds:
                        raise CollectorError("video_download_duration")
                    target_lane = "video_mp4"
                elif mode == "audio_keyframes":
                    if duration > max_audio_seconds:
                        raise CollectorError("video_download_duration")
                    target_lane = "audio_keyframes"
                else:
                    if duration <= max_seconds:
                        target_lane = "video_mp4"
                    elif duration <= max_audio_seconds:
                        target_lane = "audio_keyframes"
                    else:
                        raise CollectorError("video_download_duration")

                storyboard_b64: str | None = None
                storyboard_bytes: int | None = None
                if target_lane == "video_mp4":
                    try:
                        media_path, final_duration = await self._prepare_video_mp4(
                            bvid=bvid,
                            page=page,
                            duration=duration,
                            play_data=play_data,
                            max_seconds=max_seconds,
                            max_video_bytes=max_video_bytes,
                            cookies=cookies,
                            job_dir=job_dir,
                            env=env,
                        )
                        result_mode = "video_mp4"
                        mime_type = "video/mp4"
                    except CollectorError as exc:
                        if (
                            mode == "auto"
                            and exc.code == "video_download_size"
                            and duration <= max_audio_seconds
                        ):
                            (
                                media_path,
                                final_duration,
                                storyboard_b64,
                                storyboard_bytes,
                            ) = await self._prepare_audio_keyframes(
                                bvid=bvid,
                                page=page,
                                cid=resolved_cid,
                                duration=duration,
                                play_data=play_data,
                                max_audio_seconds=max_audio_seconds,
                                max_audio_bytes=max_audio_bytes,
                                cookies=cookies,
                                job_dir=job_dir,
                                env=env,
                            )
                            result_mode = "audio_keyframes"
                            mime_type = "audio/mp3"
                        else:
                            raise
                else:
                    (
                        media_path,
                        final_duration,
                        storyboard_b64,
                        storyboard_bytes,
                    ) = await self._prepare_audio_keyframes(
                        bvid=bvid,
                        page=page,
                        cid=resolved_cid,
                        duration=duration,
                        play_data=play_data,
                        max_audio_seconds=max_audio_seconds,
                        max_audio_bytes=max_audio_bytes,
                        cookies=cookies,
                        job_dir=job_dir,
                        env=env,
                    )
                    result_mode = "audio_keyframes"
                    mime_type = "audio/mp3"

                byte_size, sha256 = await asyncio.to_thread(_hash_and_size_sync, media_path)
                total_chunks = max(1, math.ceil(byte_size / MEDIA_CHUNK_SIZE))
                media_id = uuid.uuid4().hex
                now = time.monotonic()
                entry = _StagedMedia(
                    media_id=media_id,
                    job_dir=job_dir,
                    file_path=media_path,
                    mode=result_mode,
                    mime_type=mime_type,
                    duration=round(final_duration, 3),
                    byte_size=byte_size,
                    sha256=sha256,
                    total_chunks=total_chunks,
                    chunk_size=MEDIA_CHUNK_SIZE,
                    created_at=now,
                    expires_at=now + self.media_ttl_seconds,
                )
                entry.expiry_task = asyncio.create_task(
                    self._expire_media_after(media_id, self.media_ttl_seconds)
                )
                self._staged_media[media_id] = entry
                staged = True

                result: dict[str, Any] = {
                    "media_id": media_id,
                    "mode": result_mode,
                    "duration": entry.duration,
                    "byte_size": byte_size,
                    "sha256": sha256,
                    "mime_type": mime_type,
                    "total_chunks": total_chunks,
                    "chunk_size": MEDIA_CHUNK_SIZE,
                }
                if storyboard_b64 is not None and storyboard_bytes is not None:
                    result["storyboard_b64"] = storyboard_b64
                    result["storyboard_bytes"] = storyboard_bytes
                return result
            finally:
                if not staged:
                    self._active_jobs.discard(job_dir)
                    wipe = asyncio.create_task(asyncio.to_thread(self._rmtree_sync, job_dir))
                    try:
                        await asyncio.shield(wipe)
                    except asyncio.CancelledError:
                        await wipe
                        raise

    async def media_chunk(self, params: dict[str, Any]) -> dict[str, Any]:
        """Read one 512 KiB base64 chunk from staged NAS media."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        media_id = params.get("media_id")
        seq = params.get("seq")
        if (
            not isinstance(media_id, str)
            or not MEDIA_ID_RE.fullmatch(media_id)
            or isinstance(seq, bool)
            or not isinstance(seq, int)
            or seq < 0
        ):
            raise CollectorError("invalid_params")

        await self.purge_expired_media()
        entry = self._staged_media.get(media_id)
        if entry is None:
            raise CollectorError("media_not_found")
        if seq >= entry.total_chunks:
            raise CollectorError("media_chunk_out_of_range")

        raw = await asyncio.to_thread(
            _read_chunk_sync, entry.file_path, seq * entry.chunk_size, entry.chunk_size
        )
        return {
            "media_id": media_id,
            "seq": seq,
            "data_b64": base64.b64encode(raw).decode("ascii"),
            "bytes": len(raw),
            "eof": seq == entry.total_chunks - 1,
        }

    async def media_release(self, params: dict[str, Any]) -> dict[str, Any]:
        """Delete staged NAS media temp files and release the single media slot."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        media_id = params.get("media_id")
        if not isinstance(media_id, str) or not MEDIA_ID_RE.fullmatch(media_id):
            raise CollectorError("invalid_params")
        released = await self._delete_staged_entry(media_id)
        return {"media_id": media_id, "released": released}

    # ------------------------------------------------------------------
    # Kernel-Only Dynamic Publish Actions (upload_bfs & dynamic_create)
    # ------------------------------------------------------------------

    async def upload_bfs(self, params: dict[str, Any]) -> dict[str, Any]:
        """Sanitize an image via Pillow to JPEG <= 512 KiB and upload to Bilibili BFS."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        image_b64 = params.get("image_b64")
        mime_type = params.get("mime_type", "image/jpeg")
        if (
            not isinstance(image_b64, str)
            or not image_b64
            or len(image_b64) > 4 * ((UPLOAD_BFS_MAX_INPUT_BYTES + 2) // 3)
            or not isinstance(mime_type, str)
            or mime_type.lower() not in UPLOAD_BFS_ALLOWED_MIMES
        ):
            raise CollectorError("invalid_params")
        cookies = _normalize_cookies(params.get("cookies"))
        csrf = cookies.get("bili_jct", "")
        if not cookies.get("SESSDATA") or not csrf:
            raise CollectorError("bili_credentials_invalid")

        try:
            raw_bytes = base64.b64decode(image_b64, validate=True)
        except (ValueError, binascii.Error):
            raise CollectorError("image_decode_failed") from None
        if not 1 <= len(raw_bytes) <= UPLOAD_BFS_MAX_INPUT_BYTES:
            raise CollectorError("image_format_or_size")

        jpeg_bytes, width, height = await asyncio.to_thread(_process_upload_image, raw_bytes)
        headers = _api_headers("api", cookies=cookies)

        await self._pace()
        try:
            async with self._http.stream(
                "POST",
                PUBLIC_API_ORIGIN + UPLOAD_BFS_PATH,
                data={"category": "daily", "csrf": csrf},
                files={"file_up": ("image.jpg", jpeg_bytes, "image/jpeg")},
                headers=headers,
                follow_redirects=False,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise CollectorError(
                        "bili_redirect_forbidden", upstream_status=response.status_code
                    )
                if response.status_code == 401:
                    raise CollectorError("bili_cookie_expired", upstream_status=401)
                if response.status_code in {412, 429}:
                    raise CollectorError("bili_account_risk", upstream_status=response.status_code)
                if response.status_code >= 400:
                    raise CollectorError("bili_http_status", upstream_status=response.status_code)
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > 65_536:
                        raise CollectorError("upstream_body_too_large")
                body = bytes(buf)
        except CollectorError:
            raise
        except httpx.HTTPError:
            raise CollectorError("bili_upstream_unavailable") from None

        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("upstream_invalid_shape") from None
        if not isinstance(obj, dict):
            raise CollectorError("upstream_invalid_shape")
        code = obj.get("code")
        if code == -101:
            raise CollectorError("bili_cookie_expired", upstream_code=-101)
        if code in {-352, -412} or obj.get("v_voucher"):
            raise CollectorError(
                "bili_account_risk", upstream_code=code if isinstance(code, int) else None
            )
        data = obj.get("data")
        if code != 0 or not isinstance(data, dict):
            raise CollectorError(
                "bili_upload_bfs_failed",
                upstream_code=code
                if isinstance(code, int) and not isinstance(code, bool)
                else None,
            )

        image_url = _validate_dynamic_pic_url(data.get("image_url"), allow_http=True)
        raw_w = data.get("image_width")
        raw_h = data.get("image_height")
        out_w = (
            raw_w if isinstance(raw_w, int) and not isinstance(raw_w, bool) and raw_w > 0 else width
        )
        out_h = (
            raw_h
            if isinstance(raw_h, int) and not isinstance(raw_h, bool) and raw_h > 0
            else height
        )
        return {
            "image_url": image_url,
            "image_width": out_w,
            "image_height": out_h,
        }

    async def dynamic_create(self, params: dict[str, Any]) -> dict[str, Any]:
        """Publish an Owner-approved Bilibili dynamic (text + up to 4 BFS pics)."""
        if not isinstance(params, dict):
            raise CollectorError("invalid_params")
        raw_text = params.get("text")
        if not isinstance(raw_text, str):
            raise CollectorError("invalid_params")
        text = raw_text.strip()
        if (
            not text
            or len(text) > DYNAMIC_MAX_TEXT_LEN
            or any(ord(ch) < 32 and ch not in "\n\t" for ch in text)
        ):
            raise CollectorError("invalid_params")

        raw_pics = params.get("pics")
        if raw_pics is None:
            raw_pics = []
        if not isinstance(raw_pics, list) or len(raw_pics) > DYNAMIC_MAX_PICS:
            raise CollectorError("invalid_params")

        normalized_pics: list[dict[str, Any]] = []
        for item in raw_pics:
            if not isinstance(item, dict):
                raise CollectorError("invalid_params")
            raw_src = item.get("img_src") if "img_src" in item else item.get("image_url")
            pic_url = _validate_dynamic_pic_url(raw_src, allow_http=False)
            raw_w = item.get("img_width") if "img_width" in item else item.get("image_width")
            raw_h = item.get("img_height") if "img_height" in item else item.get("image_height")
            if (
                isinstance(raw_w, bool)
                or not isinstance(raw_w, int)
                or not 1 <= raw_w <= 10_000
                or isinstance(raw_h, bool)
                or not isinstance(raw_h, int)
                or not 1 <= raw_h <= 10_000
            ):
                raise CollectorError("invalid_params")
            raw_size = item.get("img_size", 0)
            if (
                isinstance(raw_size, bool)
                or not isinstance(raw_size, (int, float))
                or not math.isfinite(raw_size)
                or raw_size < 0
            ):
                raise CollectorError("invalid_params")
            normalized_pics.append(
                {
                    "img_src": pic_url,
                    "img_width": raw_w,
                    "img_height": raw_h,
                    "img_size": raw_size,
                }
            )

        cookies = _normalize_cookies(params.get("cookies"))
        csrf = cookies.get("bili_jct", "")
        if not cookies.get("SESSDATA") or not csrf:
            raise CollectorError("bili_credentials_invalid")

        payload = {
            "dyn_req": {
                "content": {"contents": [{"raw_text": text, "type": 1, "biz_id": ""}]},
                "pics": normalized_pics,
                "scene": 2 if normalized_pics else 1,
                "topic": {"from_source": "dyn.web.list"},
                "meta": {"app_meta": {"from": "create.dynamic.web", "mobi_app": "web"}},
            }
        }
        headers = _api_headers("api", cookies=cookies)

        await self._pace()
        try:
            async with self._http.stream(
                "POST",
                PUBLIC_API_ORIGIN + DYNAMIC_CREATE_PATH,
                params={"csrf": csrf},
                json=payload,
                headers=headers,
                follow_redirects=False,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise CollectorError(
                        "bili_redirect_forbidden", upstream_status=response.status_code
                    )
                if response.status_code == 401:
                    raise CollectorError("bili_cookie_expired", upstream_status=401)
                if response.status_code in {412, 429}:
                    raise CollectorError("bili_account_risk", upstream_status=response.status_code)
                if response.status_code >= 400:
                    raise CollectorError("bili_http_status", upstream_status=response.status_code)
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > 65_536:
                        raise CollectorError("upstream_body_too_large")
                body = bytes(buf)
        except CollectorError:
            raise
        except httpx.HTTPError:
            raise CollectorError("bili_upstream_unavailable") from None

        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CollectorError("upstream_invalid_shape") from None
        if not isinstance(obj, dict):
            raise CollectorError("upstream_invalid_shape")
        code = obj.get("code")
        if code == -101:
            raise CollectorError("bili_cookie_expired", upstream_code=-101)
        if code in {-352, -412} or obj.get("v_voucher"):
            raise CollectorError(
                "bili_account_risk", upstream_code=code if isinstance(code, int) else None
            )
        data = obj.get("data")
        if code != 0 or not isinstance(data, dict):
            raise CollectorError(
                "bili_dynamic_create_failed",
                upstream_code=code
                if isinstance(code, int) and not isinstance(code, bool)
                else None,
            )
        dyn_id_str = str(data.get("dyn_id_str") or data.get("dyn_id") or "").strip()
        if not dyn_id_str:
            raise CollectorError("bili_dynamic_create_failed")
        return {"dyn_id_str": dyn_id_str}
