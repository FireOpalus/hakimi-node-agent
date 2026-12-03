"""Pure-Python stdlib Protobuf parser and compact sampler for Bilibili danmaku segments.

Decodes ``bilibili.community.service.dm.v1.DmSegMobileReply`` wire payloads returned by
``https://api.bilibili.com/x/v2/dm/web/seg.so`` without external protobuf dependencies.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

MAX_SEGMENT_BYTES = 2 * 1024 * 1024
MAX_ELEMENTS_PER_SEGMENT = 5_000
MAX_TOTAL_ELEMENTS = 10_000
MAX_ITEM_TEXT_LEN = 80
DANMAKU_MAX_RESULT_BYTES = 8_192
DANMAKU_SAFE_JSON_BYTES = 7_800
DANMAKU_DEFAULT_MAX_ITEMS = 20
DANMAKU_MAX_ITEMS_CAP = 40
DANMAKU_MAX_PEAKS = 5

# Normal readable danmaku modes: 0 (unset/default), 1..3 (scroll), 4 (bottom), 5 (top), 6 (reverse).
# Modes 7 (special/positioned JSON), 8 (code), and 9 (BAS) are non-text animations and skipped.
_READABLE_MODES = frozenset({0, 1, 2, 3, 4, 5, 6})
_WHITESPACE_RE = re.compile(r"\s+")
_PUNCT_TRIM_RE = re.compile(r"[\s!！?？.。,，~～·…]+")


@dataclass(frozen=True)
class DanmakuElem:
    """Minimal decoded subset of Bilibili ``DanmakuElem``."""

    progress_ms: int
    mode: int
    content: str
    weight: int


def _clean_text(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw)
    filtered = "".join(
        ch for ch in normalized if ch == " " or not unicodedata.category(ch).startswith("C")
    )
    collapsed = _WHITESPACE_RE.sub(" ", filtered).strip()
    return collapsed[:MAX_ITEM_TEXT_LEN]


def _dedupe_key(text: str) -> str:
    key = _PUNCT_TRIM_RE.sub("", text).casefold()
    return key or text.casefold()


def _format_mmss(seconds: int) -> str:
    sec = max(0, int(seconds))
    mins, rem = divmod(sec, 60)
    if mins >= 60:
        hours, mins = divmod(mins, 60)
        return f"{hours}:{mins:02d}:{rem:02d}"
    return f"{mins:02d}:{rem:02d}"


def _read_varint(buf: memoryview, pos: int, end: int) -> tuple[int, int]:
    """Decode an unsigned base-128 protobuf varint (up to 10 bytes)."""
    result = 0
    shift = 0
    limit = min(end, pos + 10)
    idx = pos
    while idx < limit:
        byte = buf[idx]
        idx += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, idx
        shift += 7
    raise ValueError("truncated_or_overlong_varint")


def _skip_field(buf: memoryview, pos: int, end: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(buf, pos, end)
        return pos
    if wire_type == 1:
        if pos + 8 > end:
            raise ValueError("truncated_fixed64")
        return pos + 8
    if wire_type == 2:
        length, pos = _read_varint(buf, pos, end)
        if length < 0 or pos + length > end:
            raise ValueError("truncated_length_delimited")
        return pos + length
    if wire_type == 5:
        if pos + 4 > end:
            raise ValueError("truncated_fixed32")
        return pos + 4
    raise ValueError("unsupported_wire_type")


def _parse_danmaku_elem(buf: memoryview, start: int, end: int) -> DanmakuElem | None:
    """Parse one ``DanmakuElem`` protobuf message slice."""
    progress_ms = 0
    mode = 0
    content_bytes: bytes | None = None
    weight = 0
    pos = start

    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("invalid_field_number")

        if field_num == 2 and wire_type == 0:
            val, pos = _read_varint(buf, pos, end)
            # int32 progress in ms (negative values wrap in 64-bit two's complement)
            progress_ms = 0 if val >= (1 << 63) else min(val, 24 * 3600 * 1000)
        elif field_num == 3 and wire_type == 0:
            val, pos = _read_varint(buf, pos, end)
            mode = val & 0xFF
        elif field_num == 7 and wire_type == 2:
            length, pos = _read_varint(buf, pos, end)
            if length < 0 or pos + length > end:
                raise ValueError("truncated_content")
            content_bytes = bytes(buf[pos : pos + length])
            pos += length
        elif field_num == 9 and wire_type == 0:
            val, pos = _read_varint(buf, pos, end)
            weight = 0 if val >= (1 << 63) else min(val, 100)
        else:
            pos = _skip_field(buf, pos, end, wire_type)

    if mode not in _READABLE_MODES or not content_bytes:
        return None
    text = _clean_text(content_bytes.decode("utf-8", errors="ignore"))
    if not text:
        return None
    return DanmakuElem(progress_ms=progress_ms, mode=mode, content=text, weight=weight)


def parse_dm_seg_reply(
    raw: bytes, *, max_elements: int = MAX_ELEMENTS_PER_SEGMENT
) -> list[DanmakuElem]:
    """Parse a raw ``DmSegMobileReply`` protobuf payload into bounded ``DanmakuElem`` items."""
    if not raw:
        return []
    if len(raw) > MAX_SEGMENT_BYTES:
        raise ValueError("segment_too_large")

    view = memoryview(raw)
    end = len(view)
    pos = 0
    out: list[DanmakuElem] = []

    while pos < end:
        tag, pos = _read_varint(view, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("invalid_field_number")

        if field_num == 1 and wire_type == 2:
            length, pos = _read_varint(view, pos, end)
            if length < 0 or pos + length > end:
                raise ValueError("truncated_elem")
            elem_end = pos + length
            if len(out) < max_elements:
                elem = _parse_danmaku_elem(view, pos, elem_end)
                if elem is not None:
                    out.append(elem)
            pos = elem_end
        else:
            pos = _skip_field(view, pos, end, wire_type)

    return out


def summarize_danmaku(
    elements: list[DanmakuElem],
    *,
    duration: float | None = None,
    max_items: int = DANMAKU_DEFAULT_MAX_ITEMS,
) -> dict[str, Any]:
    """Compute bounded (< 8 KiB) density peaks and deduplicated top danmaku summary."""
    capped_items = max(1, min(int(max_items), DANMAKU_MAX_ITEMS_CAP))
    items = elements[:MAX_TOTAL_ELEMENTS]
    total_sampled = len(items)
    if not items:
        return {
            "total_sampled": 0,
            "density_peaks": [],
            "top_danmaku": [],
        }

    max_sec_seen = max(e.progress_ms for e in items) / 1000.0
    span_sec = (
        float(duration)
        if duration is not None and math.isfinite(duration) and duration > 0
        else max_sec_seen
    )
    if span_sec <= 360.0:
        bucket_sec = 15
    elif span_sec <= 900.0:
        bucket_sec = 30
    else:
        bucket_sec = 60

    buckets: dict[int, list[DanmakuElem]] = defaultdict(list)
    grouped: dict[str, dict[str, Any]] = {}

    for elem in items:
        sec = max(0, elem.progress_ms // 1000)
        bucket_idx = sec // bucket_sec
        buckets[bucket_idx].append(elem)

        key = _dedupe_key(elem.content)
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "text": elem.content,
                "weight": elem.weight,
                "count": 1,
                "progress_ms": elem.progress_ms,
            }
        else:
            entry["count"] += 1
            if elem.weight > entry["weight"]:
                entry["weight"] = elem.weight
                entry["text"] = elem.content
            if elem.progress_ms < entry["progress_ms"]:
                entry["progress_ms"] = elem.progress_ms

    ranked_buckets = sorted(
        buckets.items(),
        key=lambda kv: (-len(kv[1]), kv[0]),
    )[:DANMAKU_MAX_PEAKS]

    density_peaks: list[dict[str, Any]] = []
    for bucket_idx, bucket_elems in ranked_buckets:
        sample_counts: dict[str, tuple[int, int, str]] = {}
        for elem in bucket_elems:
            key = _dedupe_key(elem.content)
            prev = sample_counts.get(key)
            if prev is None:
                sample_counts[key] = (1, elem.weight, elem.content)
            else:
                sample_counts[key] = (prev[0] + 1, max(prev[1], elem.weight), prev[2])
        top_samples = [
            rec[2] for rec in sorted(sample_counts.values(), key=lambda r: (-r[0], -r[1], r[2]))[:2]
        ]
        start_sec = bucket_idx * bucket_sec
        density_peaks.append(
            {
                "time": _format_mmss(start_sec),
                "start_sec": start_sec,
                "end_sec": start_sec + bucket_sec,
                "count": len(bucket_elems),
                "samples": top_samples,
            }
        )

    ranked_danmaku = sorted(
        grouped.values(),
        key=lambda rec: (
            -(rec["weight"] + min(rec["count"], 15) * 1.5),
            -rec["count"],
            -rec["weight"],
            rec["progress_ms"],
        ),
    )[:capped_items]

    top_danmaku: list[dict[str, Any]] = [
        {
            "time": _format_mmss(rec["progress_ms"] // 1000),
            "time_sec": round(rec["progress_ms"] / 1000.0, 1),
            "text": rec["text"],
            "weight": rec["weight"],
            "count": rec["count"],
        }
        for rec in ranked_danmaku
    ]

    result: dict[str, Any] = {
        "total_sampled": total_sampled,
        "density_peaks": density_peaks,
        "top_danmaku": top_danmaku,
    }

    # Strictly keep serialized JSON well below 8 KiB.
    while len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > DANMAKU_SAFE_JSON_BYTES:
        if top_danmaku:
            top_danmaku.pop()
        elif density_peaks:
            density_peaks.pop()
        else:
            break

    return result
