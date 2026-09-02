#!/usr/bin/env python3
"""Pure-Python NaCl `crypto_box` (X25519 + XSalsa20-Poly1305).

The KeePassXC browser protocol wraps every message in a NaCl box, so the
bridge needs exactly one primitive: `crypto_box_easy` / `crypto_box_open_easy`.
Depending on PyNaCl would mean asking every user of this plugin to install a
compiled dependency, and calling libsodium through `ctypes` would tie the
plugin to a soname that changes between releases. Both cost more than the
~150 lines below, which need nothing but the standard library.

Correctness is pinned two ways: `tests/test_keepassxc_nacl.py` runs the
RFC 7748 and NaCl reference vectors, and cross-checks against libsodium
whenever it happens to be installed on the machine running the tests.

Not constant-time. Python integers cannot be, and the threat this protects
against is a passive reader of the socket, not an attacker already running
code as the user — who could read the plaintext out of this process anyway.
"""

from __future__ import annotations

import os
from typing import Sequence

__all__ = ["generate_keypair", "public_key", "box", "box_open", "NONCE_SIZE", "KEY_SIZE"]

KEY_SIZE = 32
NONCE_SIZE = 24
MAC_SIZE = 16

_P = 2**255 - 19
_A24 = 121665
_SIGMA = b"expand 32-byte k"
_MASK32 = 0xFFFFFFFF


# --- Curve25519 ------------------------------------------------------------


def _clamp(scalar: bytes) -> int:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def _x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    """RFC 7748 §5 Montgomery ladder."""
    k = _clamp(scalar)
    u = int.from_bytes(u_coordinate, "little") & ((1 << 255) - 1)

    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for bit in range(254, -1, -1):
        k_t = (k >> bit) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = pow(da + cb, 2, _P)
        z3 = x1 * pow(da - cb, 2, _P) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def generate_keypair() -> tuple[bytes, bytes]:
    """Return a fresh (secret_key, public_key) pair."""
    secret = os.urandom(KEY_SIZE)
    return secret, public_key(secret)


def public_key(secret: bytes) -> bytes:
    return _x25519(secret, (9).to_bytes(32, "little"))


# --- Salsa20 ---------------------------------------------------------------


def _rotl32(value: int, count: int) -> int:
    return ((value << count) & _MASK32) | (value >> (32 - count))


def _salsa20_rounds(state: list[int]) -> list[int]:
    x = list(state)
    for _ in range(10):
        for a, b, c, d in (
            (4, 0, 12, 8), (9, 5, 1, 13), (14, 10, 6, 2), (3, 15, 11, 7),
            (1, 0, 3, 2), (6, 5, 4, 7), (11, 10, 9, 8), (12, 15, 14, 13),
        ):
            x[a] ^= _rotl32((x[b] + x[c]) & _MASK32, 7)
            x[d] ^= _rotl32((x[a] + x[b]) & _MASK32, 9)
            x[c] ^= _rotl32((x[d] + x[a]) & _MASK32, 13)
            x[b] ^= _rotl32((x[c] + x[d]) & _MASK32, 18)
    return x


def _words(data: bytes) -> Sequence[int]:
    return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]


def _state(key: bytes, nonce_words: Sequence[int]) -> list[int]:
    c = _words(_SIGMA)
    k = _words(key)
    return [
        c[0], k[0], k[1], k[2],
        k[3], c[1], nonce_words[0], nonce_words[1],
        nonce_words[2], nonce_words[3], c[2], k[4],
        k[5], k[6], k[7], c[3],
    ]


def _hsalsa20(key: bytes, nonce16: bytes) -> bytes:
    x = _salsa20_rounds(_state(key, _words(nonce16)))
    out = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]]
    return b"".join(word.to_bytes(4, "little") for word in out)


def _salsa20_stream(key: bytes, nonce8: bytes, length: int) -> bytes:
    stream = bytearray()
    counter = 0
    nonce_words = list(_words(nonce8))
    while len(stream) < length:
        state = _state(key, nonce_words + [counter & _MASK32, counter >> 32])
        mixed = _salsa20_rounds(state)
        block = b"".join(((mixed[i] + state[i]) & _MASK32).to_bytes(4, "little") for i in range(16))
        stream += block
        counter += 1
    return bytes(stream[:length])


def _xsalsa20_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    return _salsa20_stream(_hsalsa20(key, nonce[:16]), nonce[16:], length)


# --- Poly1305 --------------------------------------------------------------


def _poly1305(message: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    modulus = (1 << 130) - 5

    accumulator = 0
    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        accumulator += int.from_bytes(block, "little") + (1 << (8 * len(block)))
        accumulator = accumulator * r % modulus

    return ((accumulator + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _constant_time_equals(left: bytes, right: bytes) -> bool:
    if len(left) != len(right):
        return False
    difference = 0
    for a, b in zip(left, right):
        difference |= a ^ b
    return difference == 0


# --- crypto_box ------------------------------------------------------------


def _shared_key(their_public: bytes, our_secret: bytes) -> bytes:
    return _hsalsa20(_x25519(our_secret, their_public), bytes(16))


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def box(message: bytes, nonce: bytes, their_public: bytes, our_secret: bytes) -> bytes:
    """Encrypt `message`, returning the 16-byte tag followed by the ciphertext."""
    _check_sizes(nonce, their_public, our_secret)
    key = _shared_key(their_public, our_secret)
    stream = _xsalsa20_stream(key, nonce, 32 + len(message))
    ciphertext = _xor(message, stream[32:])
    return _poly1305(ciphertext, stream[:32]) + ciphertext


def box_open(sealed: bytes, nonce: bytes, their_public: bytes, our_secret: bytes) -> bytes:
    """Verify and decrypt a `box()` result. Raises ValueError on a bad tag."""
    _check_sizes(nonce, their_public, our_secret)
    if len(sealed) < MAC_SIZE:
        raise ValueError("ciphertext is too short to carry an authentication tag")

    key = _shared_key(their_public, our_secret)
    tag, ciphertext = sealed[:MAC_SIZE], sealed[MAC_SIZE:]
    stream = _xsalsa20_stream(key, nonce, 32 + len(ciphertext))
    if not _constant_time_equals(_poly1305(ciphertext, stream[:32]), tag):
        raise ValueError("message authentication failed")
    return _xor(ciphertext, stream[32:])


def _check_sizes(nonce: bytes, their_public: bytes, our_secret: bytes) -> None:
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")
    if len(their_public) != KEY_SIZE:
        raise ValueError(f"public key must be {KEY_SIZE} bytes, got {len(their_public)}")
    if len(our_secret) != KEY_SIZE:
        raise ValueError(f"secret key must be {KEY_SIZE} bytes, got {len(our_secret)}")
