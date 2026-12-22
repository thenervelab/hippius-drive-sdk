"""Writes ``tests/vectors/file-v0.json``, the frozen v0 file-cipher fixtures.

Run only for a deliberate change agreed with every client that reads these files::

    uv run python -m tests.crypto.file_vectors

``tests/crypto/test_file_truncation.py`` replays the file; it never writes it.
"""

import hashlib
import json
from pathlib import Path

from hippius_drive.crypto import file_cipher as fc

KEY = bytes(range(32))
NONCE = bytes(range(0x40, 0x58))
VECTORS = Path(__file__).parent.parent / "vectors" / "file-v0.json"
INLINE_LIMIT = 1024
"""Cases up to this plaintext size store the whole blob; larger ones its SHA-256."""

VECTOR_CASES = [
    ("empty", 0),
    ("one_byte", 1),
    ("one_frame", fc.CHUNK_SIZE),
    ("one_frame_plus_one", fc.CHUNK_SIZE + 1),
    ("three_frames", 3 * fc.CHUNK_SIZE),
]


def pattern(size: int) -> bytes:
    """The deterministic plaintext the vectors use: byte ``i`` is ``(31 * i + 7) % 256``."""
    return bytes((31 * i + 7) & 0xFF for i in range(size))


def vector_case(name: str, size: int) -> dict[str, object]:
    """One case: sizes and hashes, plus the whole blob when it is small."""
    plaintext = pattern(size)
    blob = fc.encrypt_bytes(plaintext, KEY, base_nonce=NONCE)
    case: dict[str, object] = {
        "name": name,
        "plaintext_len": size,
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "chunk_count": fc.chunk_count(size),
        "ciphertext_len": len(blob),
        "ciphertext_sha256": hashlib.sha256(blob).hexdigest(),
    }
    if size <= INLINE_LIMIT:
        case["ciphertext_hex"] = blob.hex()
    return case


def document() -> dict[str, object]:
    """The whole fixture file."""
    return {
        "format": "hcfs file v0: [base_nonce 24][chunk_count u32 LE] then per frame "
        "[len u32 LE][ciphertext][tag 16], XChaCha20-Poly1305, AAD empty, frame "
        "nonce = base_nonce with the u64 LE frame index XORed into bytes 0..8",
        "plaintext": "byte i is (31 * i + 7) mod 256",
        "chunk_size": fc.CHUNK_SIZE,
        "key_hex": KEY.hex(),
        "base_nonce_hex": NONCE.hex(),
        "cases": [vector_case(name, size) for name, size in VECTOR_CASES],
    }


if __name__ == "__main__":  # pragma: no cover - run by hand
    VECTORS.write_text(json.dumps(document(), indent=2) + "\n")
