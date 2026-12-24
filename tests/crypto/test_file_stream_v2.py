"""Reading hcfs stream v2 (``HCFSSTR2``). The SDK never writes it.

The encoder here is a test fixture. ``tests/vectors/file-v2.json`` holds the
hcfs known answers, which pin both it and the decoder.
"""

import io
import json
from pathlib import Path

import pytest
from blake3 import blake3
from nacl import bindings

from hippius_drive.crypto import file_cipher as fc
from hippius_drive.errors import DecryptError, SizeMismatch

VECTORS = json.loads((Path(__file__).parent.parent / "vectors" / "file-v2.json").read_text())
KEY = bytes.fromhex(VECTORS["key_hex"])
NONCE = bytes.fromhex(VECTORS["base_nonce_hex"])


def pattern(size: int) -> bytes:
    return bytes(i % 251 for i in range(size))


def seal_v2(plaintext: bytes) -> bytes:
    frames = fc.chunk_count(len(plaintext))
    out = bytearray(b"HCFSSTR2" + NONCE + frames.to_bytes(4, "little"))
    for index in range(frames):
        chunk = plaintext[index * fc.CHUNK_SIZE : (index + 1) * fc.CHUNK_SIZE]
        last = b"\x01" if index == frames - 1 else b"\x00"
        aad = b"hcfs-stream-v2\x00" + index.to_bytes(8, "little") + last
        frame = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chunk, aad, fc.chunk_nonce(NONCE, index), KEY
        )
        out += len(frame).to_bytes(4, "little") + frame
    return bytes(out)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_known_answers(case: dict) -> None:
    if "ciphertext_hex" in case:
        plaintext = case["plaintext_utf8"].encode()
        blob = bytes.fromhex(case["ciphertext_hex"])
        assert seal_v2(plaintext) == blob
    else:
        plaintext = pattern(case["plaintext_len"])
        blob = seal_v2(plaintext)
        assert len(blob) == case["ciphertext_len"]
        assert blake3(blob).hexdigest() == case["ciphertext_blake3"]
    assert fc.decrypt_bytes(blob, KEY) == plaintext
    assert fc.decrypt_bytes(blob, KEY, expected_plaintext_size=len(plaintext)) == plaintext


def test_a_cut_at_a_frame_boundary_is_refused_without_a_size() -> None:
    blob = seal_v2(pattern(fc.CHUNK_SIZE + 5))
    first_frame_end = 8 + fc.HEADER_LEN + fc.FRAME_HEADER_LEN + fc.MAX_FRAME_LEN
    cut = bytearray(blob[:first_frame_end])
    cut[32:36] = (1).to_bytes(4, "little")
    with pytest.raises(DecryptError, match="frame 0 failed authentication"):
        fc.decrypt_bytes(bytes(cut), KEY)


def test_a_wrong_size_is_still_a_size_mismatch() -> None:
    with pytest.raises(SizeMismatch):
        fc.decrypt_bytes(seal_v2(b"abc"), KEY, expected_plaintext_size=4)


def test_the_two_formats_do_not_open_as_each_other() -> None:
    with pytest.raises(DecryptError):
        fc.decrypt_bytes(seal_v2(b"hello")[8:], KEY)
    v0 = fc.encrypt_bytes(b"hello", KEY, base_nonce=NONCE)
    with pytest.raises(DecryptError):
        fc.decrypt_bytes(b"HCFSSTR2" + v0, KEY)


@pytest.mark.parametrize("keep", [0, 7, 8, 35])
def test_a_header_cut_short_is_refused(keep: int) -> None:
    with pytest.raises(DecryptError, match="truncated ciphertext"):
        list(fc.decrypt_stream(io.BytesIO(seal_v2(b"")[:keep]), KEY))


def test_the_sdk_still_writes_v0() -> None:
    assert fc.encrypt_bytes(b"hello", KEY, base_nonce=NONCE)[:24] == NONCE
