"""HCFS framed XChaCha20-Poly1305 file format (hcfs-client ``crypto.rs``).

Layout::

    [base_nonce 24][chunk_count u32 LE] then per chunk [len u32 LE][ct][tag 16]

``len`` includes the 16-byte Poly1305 tag. Each chunk uses
``chunk_nonce(base, index)``, so one stored nonce covers the whole file. A
zero-byte file is one empty frame, not zero frames.

The decoder also reads stream v2 (hcfs #1579): the magic ``HCFSSTR2``, then the
same header and frames, each frame authenticating its index and whether it is
the last. Nothing here writes v2: every client that reads these files has to
read it first (hcfs #1596).

Both directions are generators so a multi-gigabyte file never has to be
resident: the upload path streams frames into the request body and the
download path writes plaintext out frame by frame, authenticating each one
before it yields.
"""

from __future__ import annotations

import io
import os
from collections.abc import Iterator
from typing import IO, Protocol

from nacl import bindings
from nacl.exceptions import CryptoError

from hippius_drive.errors import DecryptError, SizeMismatch

CHUNK_SIZE = 256 * 1024
"""Plaintext bytes per frame. Fixed by the wire format; never tune it."""

TAG_LEN = 16
NONCE_LEN = 24
HEADER_LEN = NONCE_LEN + 4
FRAME_HEADER_LEN = 4
MAX_FRAME_LEN = CHUNK_SIZE + TAG_LEN
STREAM_V2_MAGIC = b"HCFSSTR2"
_V2_DOMAIN = b"hcfs-stream-v2\0"


class ByteReader(Protocol):
    """Anything ``encrypt_stream`` can pull plaintext from."""

    def read(self, size: int = -1, /) -> bytes:
        """Read up to ``size`` bytes."""
        ...


def chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    """XOR the u64 little-endian chunk index into the first 8 nonce bytes.

    Args:
        base_nonce: The 24-byte nonce stored in the blob header.
        index: Zero-based frame index.

    Returns:
        The 24-byte nonce for that frame.
    """
    idx = index.to_bytes(8, "little")
    head = bytes(a ^ b for a, b in zip(base_nonce[:8], idx, strict=True))
    return head + base_nonce[8:]


def _v2_aad(index: int, *, last: bool) -> bytes:
    """Return the 24 bytes of associated data of v2 frame ``index``."""
    return _V2_DOMAIN + index.to_bytes(8, "little") + (b"\x01" if last else b"\x00")


def chunk_count(plaintext_size: int) -> int:
    """Return the number of frames for ``plaintext_size`` bytes; never zero.

    Args:
        plaintext_size: Size of the plaintext in bytes.

    Returns:
        The frame count, at least 1.
    """
    return max(1, -(-plaintext_size // CHUNK_SIZE))


def ciphertext_size(plaintext_size: int) -> int:
    """Return the exact blob length for ``plaintext_size`` bytes.

    Upload sessions declare this up front, so it must be exact rather than an
    upper bound.

    Args:
        plaintext_size: Size of the plaintext in bytes.

    Returns:
        The length of the encrypted blob in bytes.
    """
    frames = chunk_count(plaintext_size)
    return HEADER_LEN + frames * (FRAME_HEADER_LEN + TAG_LEN) + plaintext_size


def _read_upto(reader: ByteReader, size: int) -> bytes:
    """Read up to ``size`` bytes, looping over short reads until EOF."""
    parts: list[bytes] = []
    remaining = size
    while remaining > 0:
        block = reader.read(remaining)
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


def encrypt_stream(
    reader: ByteReader,
    key: bytes,
    plaintext_size: int,
    base_nonce: bytes | None = None,
) -> Iterator[bytes]:
    """Yield the blob in wire order: header first, then one framed chunk at a time.

    ``plaintext_size`` fixes ``chunk_count`` before any plaintext is read, which
    is what lets the header go out ahead of the body. The caller must pass the
    true size; a reader that disagrees raises rather than emitting a blob the
    server would reject.

    Args:
        reader: Binary stream positioned at the start of the plaintext.
        key: The 32-byte folder encryption key.
        plaintext_size: Exact size of the plaintext in bytes.
        base_nonce: 24-byte nonce; drawn from ``os.urandom`` when omitted.

    Yields:
        The header, then each framed chunk.

    Raises:
        ValueError: If ``base_nonce`` is not 24 bytes or the reader's length
            does not match ``plaintext_size``.
    """
    nonce = base_nonce if base_nonce is not None else os.urandom(NONCE_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"base_nonce must be {NONCE_LEN} bytes, got {len(nonce)}")
    frames = chunk_count(plaintext_size)
    yield nonce + frames.to_bytes(4, "little")

    read_total = 0
    for index in range(frames):
        chunk = _read_upto(reader, CHUNK_SIZE) if plaintext_size else b""
        read_total += len(chunk)
        frame = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chunk, None, chunk_nonce(nonce, index), key
        )
        yield len(frame).to_bytes(4, "little") + frame

    if read_total != plaintext_size:
        raise ValueError(f"declared plaintext_size {plaintext_size}, read {read_total} bytes")


def encrypt_bytes(plaintext: bytes, key: bytes, base_nonce: bytes | None = None) -> bytes:
    """Encrypt an in-memory buffer, as used for the ``encrypted_path`` field.

    Args:
        plaintext: The bytes to encrypt.
        key: The 32-byte folder encryption key.
        base_nonce: 24-byte nonce; drawn from ``os.urandom`` when omitted.

    Returns:
        The complete blob.
    """
    return b"".join(encrypt_stream(io.BytesIO(plaintext), key, len(plaintext), base_nonce))


def _read_exact(reader: IO[bytes], size: int) -> bytes:
    data = _read_upto(reader, size)
    if len(data) != size:
        raise DecryptError(f"truncated ciphertext: wanted {size} bytes, got {len(data)}")
    return data


def _check_count(plaintext_size: int, frames: int) -> None:
    """Refuse a ``chunk_count`` that a ``plaintext_size``-byte file cannot have."""
    if plaintext_size < 0:
        raise ValueError(f"expected_plaintext_size must be >= 0, got {plaintext_size}")
    want = chunk_count(plaintext_size)
    if frames != want:
        raise SizeMismatch(
            f"incomplete ciphertext: chunk_count is {frames}, but the declared "
            f"{plaintext_size}-byte plaintext needs {want} frames"
        )


def _frame_len(plaintext_size: int, index: int) -> int:
    """Return the stored length of frame ``index`` for a ``plaintext_size``-byte file.

    Every encoder fills each frame but the last to ``CHUNK_SIZE``, so the size
    fixes every length. Computed per frame: a header can claim billions of frames.
    """
    return min(CHUNK_SIZE, plaintext_size - index * CHUNK_SIZE) + TAG_LEN


def _read_header(reader: IO[bytes]) -> tuple[bytes, bool]:
    """Read the nonce and count, past the v2 magic if the blob starts with it."""
    head = _read_exact(reader, len(STREAM_V2_MAGIC))
    v2 = head == STREAM_V2_MAGIC
    if v2:
        head = b""
    return head + _read_exact(reader, HEADER_LEN - len(head)), v2


def decrypt_stream(
    reader: IO[bytes], key: bytes, *, expected_plaintext_size: int | None = None
) -> Iterator[bytes]:
    """Yield plaintext frame by frame, authenticating each before it is yielded.

    Nothing unauthenticated ever reaches the caller, so a partially written
    output file can only ever hold verified bytes.

    A v2 blob authenticates each frame's index and whether it is the last, so it
    cannot be cut short at all. Its frames before the cut are yielded before the
    cut is detected, so a caller must discard its output on any error.

    The v0 header is not authenticated and no frame is marked last, so a v0 blob
    cut at a frame boundary with ``chunk_count`` lowered to match decrypts
    cleanly to a prefix. ``expected_plaintext_size``, a size from outside the
    blob such as ``X-Size-Bytes``, closes that: the count must match the size
    before any frame is read, and every frame must have the length the encoder
    writes for that size. It catches a blob truncated in storage or transit; it
    cannot catch a server that lowers the size it reports along with the blob.

    Args:
        reader: Binary stream positioned at the start of the blob.
        key: The 32-byte folder encryption key.
        expected_plaintext_size: The plaintext size the blob must decrypt to,
            or None to trust the blob's own ``chunk_count``.

    Yields:
        One plaintext chunk per frame.

    Raises:
        DecryptError: If the blob is malformed, truncated, has trailing bytes,
            or any frame fails authentication.
        SizeMismatch: A ``DecryptError``: the blob's frame count or a frame's
            length does not match ``expected_plaintext_size``.
        ValueError: If ``expected_plaintext_size`` is negative.
    """
    header, v2 = _read_header(reader)
    nonce = header[:NONCE_LEN]
    frames = int.from_bytes(header[NONCE_LEN:], "little")
    if frames == 0:
        raise DecryptError("invalid ciphertext: chunk_count is 0")
    if expected_plaintext_size is not None:
        _check_count(expected_plaintext_size, frames)

    for index in range(frames):
        frame_len = int.from_bytes(_read_exact(reader, FRAME_HEADER_LEN), "little")
        if frame_len < TAG_LEN or frame_len > MAX_FRAME_LEN:
            raise DecryptError(f"frame {index} length {frame_len} out of range")
        if expected_plaintext_size is not None:
            want = _frame_len(expected_plaintext_size, index)
            if frame_len != want:
                raise SizeMismatch(
                    f"frame {index} is {frame_len} bytes, expected {want} for the "
                    f"declared {expected_plaintext_size}-byte plaintext"
                )
        frame = _read_exact(reader, frame_len)
        aad = _v2_aad(index, last=index == frames - 1) if v2 else None
        try:
            yield bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                frame, aad, chunk_nonce(nonce, index), key
            )
        except CryptoError as exc:
            raise DecryptError(f"frame {index} failed authentication") from exc

    # A lowered chunk_count leaves the dropped frames' bytes behind, so the
    # header would disagree with the body. hcfs rejects that; so do we.
    if reader.read(1):
        raise DecryptError(f"trailing bytes after {frames} declared chunks")


def decrypt_bytes(blob: bytes, key: bytes, *, expected_plaintext_size: int | None = None) -> bytes:
    """Decrypt an in-memory blob, as used for the ``encrypted_path`` field.

    Args:
        blob: The complete encrypted blob.
        key: The 32-byte folder encryption key.
        expected_plaintext_size: As for :func:`decrypt_stream`.

    Returns:
        The plaintext.

    Raises:
        DecryptError: If the blob is malformed or fails authentication.
    """
    stream = decrypt_stream(io.BytesIO(blob), key, expected_plaintext_size=expected_plaintext_size)
    return b"".join(stream)
