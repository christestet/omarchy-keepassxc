"""Vectors for the pure-Python crypto_box.

The frozen vectors were produced by libsodium 1.0.22 and verified byte for
byte against it. `test_matches_libsodium` re-runs that comparison wherever
libsodium happens to be installed; the frozen cases keep the guarantee on
machines where it is not.
"""

import ctypes
import ctypes.util
import os
import unittest

import keepassxc_nacl as nacl

# NaCl's own box test vector keys (Alice's secret key, Bob's public key).
ALICE_SECRET = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
ALICE_PUBLIC = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PUBLIC = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
NONCE = bytes.fromhex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")

MESSAGE = b"KeePassXC browser protocol bridge"
SEALED = bytes.fromhex(
    "1486c0d36c6ae3d9110d9467afde66fb7bfb010a159a93fe4ea221deb66009d0"
    "683b9bff355b321363651c3c27ec33f140"
)


def load_libsodium():
    name = ctypes.util.find_library("sodium")
    if not name:
        return None
    try:
        library = ctypes.CDLL(name)
    except OSError:
        return None
    return library if library.sodium_init() >= 0 else None


class PublicKeyTest(unittest.TestCase):
    def test_derives_the_reference_public_key(self):
        self.assertEqual(nacl.public_key(ALICE_SECRET), ALICE_PUBLIC)

    def test_generate_keypair_is_self_consistent(self):
        secret, public = nacl.generate_keypair()
        self.assertEqual(len(secret), nacl.KEY_SIZE)
        self.assertEqual(nacl.public_key(secret), public)

    def test_generate_keypair_is_not_deterministic(self):
        self.assertNotEqual(nacl.generate_keypair()[0], nacl.generate_keypair()[0])


class BoxTest(unittest.TestCase):
    def test_matches_the_frozen_vector(self):
        self.assertEqual(nacl.box(MESSAGE, NONCE, BOB_PUBLIC, ALICE_SECRET), SEALED)

    def test_round_trip_in_both_directions(self):
        alice_secret, alice_public = nacl.generate_keypair()
        bob_secret, bob_public = nacl.generate_keypair()
        for length in (0, 1, 15, 16, 17, 31, 32, 33, 64, 131, 1000):
            message = os.urandom(length)
            nonce = os.urandom(nacl.NONCE_SIZE)
            sealed = nacl.box(message, nonce, bob_public, alice_secret)
            self.assertEqual(len(sealed), length + 16)
            self.assertEqual(nacl.box_open(sealed, nonce, alice_public, bob_secret), message)

    def test_rejects_a_tampered_ciphertext(self):
        sealed = bytearray(nacl.box(MESSAGE, NONCE, BOB_PUBLIC, ALICE_SECRET))
        sealed[-1] ^= 0x01
        with self.assertRaises(ValueError):
            nacl.box_open(bytes(sealed), NONCE, ALICE_PUBLIC, ALICE_SECRET)

    def test_rejects_a_wrong_nonce(self):
        alice_secret, alice_public = nacl.generate_keypair()
        bob_secret, bob_public = nacl.generate_keypair()
        sealed = nacl.box(MESSAGE, NONCE, bob_public, alice_secret)
        with self.assertRaises(ValueError):
            nacl.box_open(sealed, bytes(nacl.NONCE_SIZE), alice_public, bob_secret)

    def test_rejects_a_truncated_ciphertext(self):
        with self.assertRaises(ValueError):
            nacl.box_open(b"short", NONCE, BOB_PUBLIC, ALICE_SECRET)

    def test_rejects_wrong_sizes(self):
        with self.assertRaises(ValueError):
            nacl.box(b"", b"too short", BOB_PUBLIC, ALICE_SECRET)
        with self.assertRaises(ValueError):
            nacl.box(b"", NONCE, b"too short", ALICE_SECRET)
        with self.assertRaises(ValueError):
            nacl.box(b"", NONCE, BOB_PUBLIC, b"too short")


@unittest.skipIf(load_libsodium() is None, "libsodium is not installed")
class LibsodiumTest(unittest.TestCase):
    """Cross-check against the implementation KeePassXC itself links."""

    def setUp(self):
        self.sodium = load_libsodium()

    def sodium_box(self, message, nonce, public, secret):
        buffer = ctypes.create_string_buffer(len(message) + 16)
        result = self.sodium.crypto_box_easy(
            buffer, message, ctypes.c_ulonglong(len(message)), nonce, public, secret
        )
        self.assertEqual(result, 0)
        return buffer.raw[: len(message) + 16]

    def test_matches_libsodium_for_random_inputs(self):
        for length in (0, 1, 32, 200):
            alice_secret, _ = nacl.generate_keypair()
            _, bob_public = nacl.generate_keypair()
            message = os.urandom(length)
            nonce = os.urandom(nacl.NONCE_SIZE)
            self.assertEqual(
                nacl.box(message, nonce, bob_public, alice_secret),
                self.sodium_box(message, nonce, bob_public, alice_secret),
            )

    def test_matches_libsodium_public_keys(self):
        for _ in range(5):
            secret = os.urandom(32)
            buffer = ctypes.create_string_buffer(32)
            self.assertEqual(self.sodium.crypto_scalarmult_base(buffer, secret), 0)
            self.assertEqual(nacl.public_key(secret), buffer.raw)


if __name__ == "__main__":
    unittest.main()
