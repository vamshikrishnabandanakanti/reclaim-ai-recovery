import base64
import binascii
from datetime import datetime, timezone
import hashlib
import html
import json
import logging
import re
import sqlite3
import struct
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
import zlib

from core.config import ALLOWED_MIME_TYPES, MAX_IMAGE_BYTES
from db import ops_repo as _ops_repo

logger = logging.getLogger(__name__)


EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_IMAGE_DIM = 8192
MAX_IMAGE_PIXELS = 40_000_000


def _iter_png_chunks(data: bytes) -> Iterable[Tuple[bytes, bytes]]:
    """Yield validated PNG (chunk_type, chunk_data) tuples after the 8-byte signature."""
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        chunk_type = data[pos + 4:pos + 8]
        chunk_start = pos + 8
        chunk_end = chunk_start + length
        crc_end = chunk_end + 4
        if crc_end > len(data):
            raise ValueError("Truncated PNG chunk.")
        yield chunk_type, data[chunk_start:chunk_end]
        if chunk_type == b"IEND":
            return
        pos = crc_end


def _decode_png_dimensions(data: bytes) -> Tuple[int, int]:
    """Structurally decode PNG chunks, decompress IDAT stream, and verify IEND."""
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Invalid PNG header.")

    width = height = 0
    idat_chunks: List[bytes] = []
    saw_ihdr = saw_iend = False
    for chunk_type, chunk_data in _iter_png_chunks(data):
        if chunk_type == b"IHDR":
            if len(chunk_data) != 13:
                raise ValueError("Corrupt PNG IHDR chunk.")
            width, height = struct.unpack(">II", chunk_data[:8])
            saw_ihdr = True
        elif chunk_type == b"IDAT":
            idat_chunks.append(chunk_data)
        elif chunk_type == b"IEND":
            saw_iend = True

    if not saw_ihdr or not idat_chunks or not saw_iend:
        raise ValueError("Incomplete PNG structure (missing IHDR, IDAT, or IEND).")

    try:
        if not zlib.decompress(b"".join(idat_chunks)):
            raise ValueError("Empty PNG pixel stream.")
    except zlib.error as e:
        raise ValueError(f"Corrupt PNG image stream: {e}") from e
    return width, height


_JPEG_SOF_MARKERS = frozenset({
    0xC0, 0xC1, 0xC2, 0xC3,
    0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB,
    0xCD, 0xCE, 0xCF,
})


def _skip_jpeg_ff_padding(data: bytes, pos: int) -> int:
    while pos < len(data) and data[pos] != 0xFF:
        pos += 1
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    return pos


def _parse_jpeg_segment(data: bytes, pos: int) -> Tuple[Optional[Tuple[int, int]], int]:
    """Inspect a single JPEG marker segment; returns (dims, next_pos) or raises on invalid marker."""
    marker = data[pos]
    pos += 1
    if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
        return None, pos
    if pos + 2 > len(data):
        return None, len(data)
    seg_len = struct.unpack(">H", data[pos:pos + 2])[0]
    if seg_len < 2 or pos + seg_len > len(data):
        raise ValueError("Corrupt JPEG segment length.")
    if marker in _JPEG_SOF_MARKERS:
        if pos + 7 > len(data):
            raise ValueError("Truncated JPEG frame header.")
        height, width = struct.unpack(">HH", data[pos + 3:pos + 7])
        return (width, height), len(data)
    if marker == 0xDA:
        return None, len(data)
    return None, pos + seg_len


def _decode_jpeg_dimensions(data: bytes) -> Tuple[int, int]:
    """Structurally parse JPEG markers to extract frame dimensions and verify EOI."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("Invalid JPEG header.")
    if b"\xff\xd9" not in data[2:]:
        raise ValueError("Truncated JPEG image (missing EOI marker).")

    pos = 2
    while pos + 2 <= len(data):
        pos = _skip_jpeg_ff_padding(data, pos)
        if pos >= len(data):
            break
        dims, pos = _parse_jpeg_segment(data, pos)
        if dims is not None:
            return dims

    raise ValueError("JPEG frame dimensions (SOF marker) not found.")


def _decode_webp_dimensions(data: bytes) -> Tuple[int, int]:
    """Structurally parse WEBP RIFF container and VP8/VP8L/VP8X header for dimensions."""
    if len(data) < 28 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("Invalid WEBP container.")
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size + 8 > len(data) + 1:
        raise ValueError("Truncated WEBP RIFF payload.")

    chunk_id = data[12:16]
    if chunk_id == b"VP8X" and len(data) >= 30:
        w = int.from_bytes(data[24:27], "little") + 1
        h = int.from_bytes(data[27:30], "little") + 1
        return w, h
    if chunk_id == b"VP8 " and len(data) >= 30:
        if data[23:26] != b"\x9d\x01\x2a":
            raise ValueError("Invalid VP8 bitstream signature.")
        w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
        h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
        return w, h
    if chunk_id == b"VP8L" and len(data) >= 25:
        if data[20] != 0x2F:
            raise ValueError("Invalid VP8L bitstream signature.")
        b0, b1, b2, b3 = data[21:25]
        bits = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
        w = (bits & 0x3FFF) + 1
        h = ((bits >> 14) & 0x3FFF) + 1
        return w, h

    raise ValueError("Unsupported or corrupt WEBP chunk header.")


def detect_image_mime_from_bytes(data: bytes) -> str:
    """Inspect magic bytes to determine real image MIME type without trusting headers."""
    if not data or len(data) < 12:
        return ""
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return ""


def validate_image_upload(content_type: str, data: bytes) -> str:
    """
    Validate image size, claimed MIME type, magic bytes, structural decoding,
    and safe image dimensions (1..8192px, <= 40M pixels).
    """
    if not data:
        raise ValueError("Uploaded image file is empty.")
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError(
            f"Image size ({len(data)} bytes) exceeds max permitted size of {MAX_IMAGE_BYTES} bytes."
        )
    claimed = (content_type or "").lower().strip()
    if claimed not in ALLOWED_MIME_TYPES:
        raise ValueError(
            f"Invalid image type '{content_type}'. Allowed types: {', '.join(sorted(ALLOWED_MIME_TYPES))}"
        )
    detected = detect_image_mime_from_bytes(data)
    if not detected or detected not in ALLOWED_MIME_TYPES:
        raise ValueError("Uploaded file bytes do not match a valid JPEG, PNG, or WEBP image.")
    if detected != claimed:
        raise ValueError(f"Image header mismatch: claimed '{claimed}' but file bytes are '{detected}'.")

    if detected == "image/png":
        width, height = _decode_png_dimensions(data)
    elif detected == "image/jpeg":
        width, height = _decode_jpeg_dimensions(data)
    else:
        width, height = _decode_webp_dimensions(data)

    if width < 1 or height < 1 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise ValueError(f"Image dimensions ({width}x{height}) must be between 1x1 and {MAX_IMAGE_DIM}x{MAX_IMAGE_DIM}.")
    if width * height > MAX_IMAGE_PIXELS:
        raise ValueError(f"Image resolution ({width}x{height}) exceeds maximum pixel limit.")

    return detected


def validate_email(email: str) -> str:
    """Validate basic email format; raises ValueError if invalid."""
    clean = (email or "").strip()
    if not clean or len(clean) > 254 or not EMAIL_REGEX.match(clean):
        raise ValueError("A valid contact email address is required.")
    return clean


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a secret token for safe storage/binding."""
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def sanitize_text(text: str, max_len: int = 1000) -> str:
    """Strips control chars/whitespace, truncates to max_len, and escapes HTML tags."""
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", str(text))
    stripped = cleaned.strip()
    truncated = stripped[:max_len]
    return html.escape(truncated)


def wrap_untrusted_text(label: str, text: str, max_len: int = 1000) -> str:
    """
    Wrap untrusted user input inside explicit XML-style delimiters after stripping
    closing tag spoofing so LLM prompts treat it strictly as data.
    """
    safe = (text or "")[:max_len]
    safe = re.sub(r"</?\s*untrusted_[a-z0-9_]+\s*>", " ", safe, flags=re.IGNORECASE)
    return f"<untrusted_{label}>\n{safe}\n</untrusted_{label}>"


def redact_private_clues(text: str, hidden_facts: Iterable[str]) -> str:
    """
    Remove exact private clue phrases or distinctive multi-word segments
    from public-facing explanations or audit reasons.
    """
    if not text:
        return ""
    sanitized = str(text)
    for fact in hidden_facts or []:
        clean_fact = (fact or "").strip()
        if len(clean_fact) < 4:
            continue
        sanitized = re.sub(re.escape(clean_fact), "[redacted detail]", sanitized, flags=re.IGNORECASE)
        words = [w for w in re.findall(r"[A-Za-z0-9'-]+", clean_fact) if len(w) > 2]
        if len(words) >= 3:
            for idx in range(len(words) - 2):
                phrase = r"\s+".join(re.escape(w) for w in words[idx:idx + 3])
                sanitized = re.sub(phrase, "[redacted detail]", sanitized, flags=re.IGNORECASE)
    return sanitized


def safe_json_list(raw: Any) -> list:
    """Safely parse a JSON-encoded list or return a shallow list copy."""
    if isinstance(raw, list):
        return list(raw)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring malformed JSON list payload: %s", type(exc).__name__)
        return []


def decode_base64_image(b64_str: Optional[str]) -> Optional[bytes]:
    """Decode an optional raw or data-URI base64 image string safely."""
    if not b64_str:
        return None
    try:
        raw = b64_str.split(",", 1)[1] if "," in b64_str else b64_str
        return base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error, TypeError) as exc:
        logger.warning("Failed to decode base64 image payload: %s", type(exc).__name__)
        return None


def parse_iso_utc(ts: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string and normalize it to UTC."""
    if not ts or not str(ts).strip():
        return None
    try:
        dt = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_timestamp_expired(ts: Optional[str]) -> bool:
    """Return True if the ISO-8601 timestamp is valid and earlier than current UTC time."""
    dt = parse_iso_utc(ts)
    if dt is None:
        return False
    return datetime.now(timezone.utc) > dt


def filter_genuinely_private_facts(
    hidden_facts: Iterable[str],
    public_fields: Iterable[str],
) -> list[str]:
    """
    Keep only hidden verification facts that are specific and NOT already exposed
    in publicly visible fields (brand, primary_color, category, item_name, public_summary).
    """
    public_blob = " ".join((f or "").lower() for f in public_fields)
    public_tokens = {w for w in re.findall(r"[a-z0-9]+", public_blob) if len(w) > 2}

    private_facts: list[str] = []
    seen_norm: set[str] = set()
    for fact in hidden_facts or []:
        f_clean = (fact or "").strip()
        if len(f_clean) < 6:
            continue
        norm = " ".join(f_clean.lower().split())
        if norm in seen_norm or norm in public_blob:
            continue
        fact_tokens = {w for w in re.findall(r"[a-z0-9]+", norm) if len(w) > 2}
        if not fact_tokens:
            continue
        novel_tokens = fact_tokens - public_tokens
        if not novel_tokens:
            continue
        seen_norm.add(norm)
        private_facts.append(f_clean)
    return private_facts


class SlidingWindowRateLimiter:
    """
    Database-backed sliding-window rate limiter tracking attempts per
    namespace:client_id:item_id. Uses in-memory tracking only when the local
    rate_limits table does not exist yet in standalone tests; storage failures
    on security-critical limiters fail closed when fail_closed=True.
    """

    def __init__(
        self,
        max_attempts: int = 3,
        window_seconds: int = 600,
        namespace: str = "default",
        fail_closed: bool = True,
    ):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.namespace = namespace
        self.fail_closed = fail_closed
        self.attempts: Dict[str, List[float]] = {}

    def _get_key(self, client_id: str, item_id: str) -> str:
        return f"{self.namespace}:{client_id}:{item_id}"

    def _clean_and_get_memory(self, key: str, now: float) -> List[float]:
        cutoff = now - self.window_seconds
        timestamps = [t for t in self.attempts.get(key, []) if t > cutoff]
        if timestamps:
            self.attempts[key] = timestamps
        elif key in self.attempts:
            del self.attempts[key]
        return timestamps

    @staticmethod
    def _is_db_driver_error(exc: Exception) -> bool:
        """Identify SQLite or psycopg database driver exceptions cleanly."""
        if isinstance(exc, (sqlite3.Error, OSError)):
            return True
        mod = type(exc).__module__ or ""
        return mod.startswith("psycopg")

    @staticmethod
    def _rate_repo() -> Any:
        return sys.modules.get("db.database") or _ops_repo

    def _db_op(self, client_id: str, item_id: str, record: bool) -> Optional[tuple[bool, int]]:
        try:
            key = self._get_key(client_id, item_id)
            return self._rate_repo().check_and_record_rate_limit(
                scope_key=key,
                max_attempts=self.max_attempts,
                window_seconds=self.window_seconds,
                record=record,
            )
        except Exception as exc:
            if not self._is_db_driver_error(exc):
                raise
            if isinstance(exc, sqlite3.OperationalError) and "no such table" in str(exc).lower():
                logger.debug("Rate limiter table uninitialized in test context; using local window")
                return None
            logger.warning("Rate limiter storage error (%s); fail_closed=%s", type(exc).__name__, self.fail_closed)
            if self.fail_closed:
                return False, 0
            return None

    def is_allowed(self, client_id: str, item_id: str) -> bool:
        """Return True if an attempt is allowed under rate limits."""
        db_res = self._db_op(client_id, item_id, record=False)
        if db_res is not None:
            return db_res[0]
        key = self._get_key(client_id, item_id)
        timestamps = self._clean_and_get_memory(key, time.time())
        return len(timestamps) < self.max_attempts

    def record_attempt(self, client_id: str, item_id: str) -> bool:
        """Record an attempt. Returns True if attempt was allowed & recorded, False otherwise."""
        db_res = self._db_op(client_id, item_id, record=True)
        if db_res is not None:
            return db_res[0]
        key = self._get_key(client_id, item_id)
        now = time.time()
        timestamps = self._clean_and_get_memory(key, now)
        if len(timestamps) >= self.max_attempts:
            return False
        timestamps.append(now)
        self.attempts[key] = timestamps
        return True

    def check_rate_limit(self, client_id: str, item_id: str) -> bool:
        """Alias for record_attempt for convenience."""
        return self.record_attempt(client_id, item_id)

    def get_remaining_attempts(self, client_id: str, item_id: str) -> int:
        """Returns the number of remaining attempts in the current window."""
        db_res = self._db_op(client_id, item_id, record=False)
        if db_res is not None:
            return db_res[1]
        key = self._get_key(client_id, item_id)
        timestamps = self._clean_and_get_memory(key, time.time())
        return max(0, self.max_attempts - len(timestamps))

    def clear(self) -> None:
        """Reset all tracked rate-limit counters for this limiter namespace."""
        self.attempts.clear()
        try:
            self._rate_repo().clear_rate_limits(f"{self.namespace}:")
        except (sqlite3.Error, ImportError, OSError, RuntimeError, ValueError) as exc:
            logger.warning("Skipped persisted rate-limit cleanup (%s)", type(exc).__name__)
