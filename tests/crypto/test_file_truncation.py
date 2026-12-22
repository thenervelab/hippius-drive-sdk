"""Truncation of a v0 blob, and the frozen v0 fixtures.

The v0 header (``base_nonce || u32 chunk_count``) is not authenticated, and no
frame binds its position as last. Dropping trailing frames and lowering
``chunk_count`` to match leaves a blob that decrypts cleanly to a prefix. Only a
plaintext size from outside the blob (``X-Size-Bytes``) can catch that, which is
what ``expected_plaintext_size`` checks.

``tests/vectors/file-v0.json`` freezes today's encoder output for a fixed key and
nonce (written by ``tests/crypto/file_vectors.py``; rewrite it only on purpose).
"""

import hashlib
import io
import json
import os
import tracemalloc

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from hippius_drive.crypto import file_cipher as fc
from hippius_drive.errors import DecryptError, SizeMismatch
from tests.crypto.file_vectors import KEY, VECTORS, pattern

POC_SIZE = 3 * fc.CHUNK_SIZE + 100
"""The S1 proof of concept: three full frames and a 100-byte fourth."""


def frames_of(blob: bytes) -> tuple[bytes, list[bytes]]:
    """Split a blob into its nonce and its length-prefixed frames."""
    nonce = blob[: fc.NONCE_LEN]
    count = int.from_bytes(blob[fc.NONCE_LEN : fc.HEADER_LEN], "little")
    frames: list[bytes] = []
    offset = fc.HEADER_LEN
    for _ in range(count):
        length = int.from_bytes(blob[offset : offset + fc.FRAME_HEADER_LEN], "little")
        end = offset + fc.FRAME_HEADER_LEN + length
        frames.append(blob[offset:end])
        offset = end
    return nonce, frames


def truncate(blob: bytes, keep: int) -> bytes:
    """Keep the first ``keep`` frames and lower ``chunk_count`` to match."""
    nonce, frames = frames_of(blob)
    return nonce + keep.to_bytes(4, "little") + b"".join(frames[:keep])


def test_poc_a_truncated_blob_with_a_lowered_count_still_decrypts_without_a_size() -> None:
    # The v0 limitation this module exists for, pinned so it is not forgotten:
    # without a size from outside the blob, a cut at a frame boundary is clean.
    plaintext = os.urandom(POC_SIZE)
    blob = fc.encrypt_bytes(plaintext, KEY)
    for keep in (1, 2, 3):
        assert fc.decrypt_bytes(truncate(blob, keep), KEY) == plaintext[: keep * fc.CHUNK_SIZE]


@pytest.mark.parametrize("keep", [1, 2, 3])
def test_poc_a_truncated_blob_is_refused_against_the_declared_size(keep: int) -> None:
    blob = fc.encrypt_bytes(os.urandom(POC_SIZE), KEY)
    with pytest.raises(SizeMismatch, match="chunk_count"):
        fc.decrypt_bytes(truncate(blob, keep), KEY, expected_plaintext_size=POC_SIZE)


def test_a_truncated_stream_yields_nothing_before_it_is_refused() -> None:
    blob = fc.encrypt_bytes(os.urandom(POC_SIZE), KEY)
    stream = fc.decrypt_stream(io.BytesIO(truncate(blob, 2)), KEY, expected_plaintext_size=POC_SIZE)
    with pytest.raises(DecryptError):
        next(stream)


@pytest.mark.parametrize("size", [0, 1, fc.CHUNK_SIZE, fc.CHUNK_SIZE + 1, POC_SIZE])
def test_the_declared_size_accepts_a_whole_blob(size: int) -> None:
    plaintext = os.urandom(size)
    blob = fc.encrypt_bytes(plaintext, KEY)
    assert fc.decrypt_bytes(blob, KEY, expected_plaintext_size=size) == plaintext


def test_a_short_final_frame_is_refused_against_the_declared_size() -> None:
    plaintext = os.urandom(fc.CHUNK_SIZE + 100)
    blob = fc.encrypt_bytes(plaintext, KEY)
    with pytest.raises(DecryptError, match="frame 1 is 116 bytes, expected 216"):
        fc.decrypt_bytes(blob, KEY, expected_plaintext_size=fc.CHUNK_SIZE + 200)


def test_a_declared_size_smaller_than_the_last_frame_is_refused() -> None:
    blob = fc.encrypt_bytes(os.urandom(500), KEY)
    with pytest.raises(DecryptError, match="frame 0 is 516 bytes, expected 116"):
        fc.decrypt_bytes(blob, KEY, expected_plaintext_size=100)


def _sealed(nonce: bytes, chunks: list[bytes]) -> bytes:
    """A blob with frames of the given plaintext lengths, which no encoder writes."""
    out = [nonce, len(chunks).to_bytes(4, "little")]
    for index, chunk in enumerate(chunks):
        frame = fc.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chunk, None, fc.chunk_nonce(nonce, index), KEY
        )
        out.append(len(frame).to_bytes(4, "little") + frame)
    return b"".join(out)


def test_a_short_non_final_frame_is_refused_against_the_declared_size() -> None:
    # Right count, right total, wrong split: every encoder fills each frame but
    # the last, so a short middle frame means the frames are not the ones written.
    size = fc.CHUNK_SIZE + 1
    blob = _sealed(bytes(24), [b"a" * (fc.CHUNK_SIZE - 1), b"bc"])
    assert len(fc.decrypt_bytes(blob, KEY)) == size
    with pytest.raises(DecryptError, match="frame 0 is"):
        fc.decrypt_bytes(blob, KEY, expected_plaintext_size=size)


def test_a_negative_declared_size_is_a_value_error() -> None:
    blob = fc.encrypt_bytes(b"x", KEY)
    with pytest.raises(ValueError, match="expected_plaintext_size"):
        fc.decrypt_bytes(blob, KEY, expected_plaintext_size=-1)


SIZES = st.integers(min_value=fc.CHUNK_SIZE + 1, max_value=5 * fc.CHUNK_SIZE)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(SIZES, st.data())
def test_any_truncation_at_a_frame_boundary_is_refused(size: int, data: st.DataObject) -> None:
    blob = fc.encrypt_bytes(pattern(size), KEY)
    frames = fc.chunk_count(size)
    keep = data.draw(st.integers(min_value=1, max_value=frames - 1), label="keep")
    with pytest.raises(DecryptError):
        fc.decrypt_bytes(truncate(blob, keep), KEY, expected_plaintext_size=size)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(SIZES, st.data())
def test_any_truncation_that_keeps_the_count_is_refused(size: int, data: st.DataObject) -> None:
    # Already refused before the size check (the next frame header is missing);
    # pinned so the size check never becomes the only line of defence for it.
    blob = fc.encrypt_bytes(pattern(size), KEY)
    _, frames = frames_of(blob)
    keep = data.draw(st.integers(min_value=1, max_value=len(frames) - 1), label="keep")
    cut = blob[: fc.HEADER_LEN] + b"".join(frames[:keep])
    with pytest.raises(DecryptError):
        fc.decrypt_bytes(cut, KEY)


def test_a_huge_declared_count_fails_fast_and_small() -> None:
    # A 28-byte body whose header claims 40 million frames, matching the declared
    # size: the check must not build anything per frame before reading one.
    frames = 40_000_000
    blob = bytes(24) + frames.to_bytes(4, "little")
    tracemalloc.start()
    try:
        with pytest.raises(DecryptError, match="truncated ciphertext"):
            fc.decrypt_bytes(blob, KEY, expected_plaintext_size=frames * fc.CHUNK_SIZE)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1024 * 1024


SIZES_ANY = st.integers(min_value=0, max_value=4 * fc.CHUNK_SIZE + 3)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(SIZES_ANY, st.integers(min_value=-2 * fc.CHUNK_SIZE, max_value=2 * fc.CHUNK_SIZE))
def test_any_other_declared_size_is_refused(size: int, delta: int) -> None:
    declared = size + delta
    if delta == 0 or declared < 0:
        return
    blob = fc.encrypt_bytes(pattern(size), KEY)
    with pytest.raises(SizeMismatch):
        fc.decrypt_bytes(blob, KEY, expected_plaintext_size=declared)


@pytest.mark.parametrize("frames", [1, 2, 3, 4])
def test_exact_multiples_of_the_frame_size_round_trip(frames: int) -> None:
    plaintext = pattern(frames * fc.CHUNK_SIZE)
    blob = fc.encrypt_bytes(plaintext, KEY)
    assert fc.decrypt_bytes(blob, KEY, expected_plaintext_size=len(plaintext)) == plaintext


# Frozen v0 fixtures -----------------------------------------------------------

FROZEN = json.loads(VECTORS.read_text())


def _frozen_blob(case: dict[str, object]) -> bytes:
    """The case's blob: inline when stored, else today's encoder, held to the frozen hash."""
    if "ciphertext_hex" in case:
        return bytes.fromhex(str(case["ciphertext_hex"]))
    nonce = bytes.fromhex(FROZEN["base_nonce_hex"])
    return fc.encrypt_bytes(pattern(int(str(case["plaintext_len"]))), KEY, base_nonce=nonce)


@pytest.mark.parametrize("case", FROZEN["cases"], ids=lambda case: case["name"])
def test_the_encoder_still_writes_the_frozen_bytes(case: dict[str, object]) -> None:
    nonce = bytes.fromhex(FROZEN["base_nonce_hex"])
    size = int(str(case["plaintext_len"]))
    blob = fc.encrypt_bytes(pattern(size), KEY, base_nonce=nonce)
    assert len(blob) == case["ciphertext_len"] == fc.ciphertext_size(size)
    assert hashlib.sha256(blob).hexdigest() == case["ciphertext_sha256"]
    assert int.from_bytes(blob[fc.NONCE_LEN : fc.HEADER_LEN], "little") == case["chunk_count"]


@pytest.mark.parametrize("case", FROZEN["cases"], ids=lambda case: case["name"])
def test_a_frozen_blob_still_decrypts_with_and_without_its_size(case: dict[str, object]) -> None:
    blob = _frozen_blob(case)
    assert hashlib.sha256(blob).hexdigest() == case["ciphertext_sha256"]
    size = int(str(case["plaintext_len"]))
    for declared in (None, size):
        plaintext = fc.decrypt_bytes(blob, KEY, expected_plaintext_size=declared)
        assert hashlib.sha256(plaintext).hexdigest() == case["plaintext_sha256"]


def test_the_frozen_three_frame_blob_truncated_is_refused() -> None:
    (case,) = (c for c in FROZEN["cases"] if c["name"] == "three_frames")
    blob = _frozen_blob(case)
    for keep in (1, 2):
        with pytest.raises(DecryptError, match="chunk_count"):
            fc.decrypt_bytes(
                truncate(blob, keep), KEY, expected_plaintext_size=case["plaintext_len"]
            )
