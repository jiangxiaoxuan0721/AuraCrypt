#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit Tests for ECDH Engine Module

Tests for Elliptic Curve Diffie-Hellman key exchange implementation.

Author: Chen Jing
Date: 2025-01-21
"""

import pytest
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.ecdh_engine import ECDHEngine


class TestECDHEngine:
    """Test cases for ECDH Engine"""

    def test_key_generation(self):
        """Test ECC key pair generation"""
        ecdh = ECDHEngine('secp256r1')
        priv_key, pub_key = ecdh.generate_keypair()

        assert priv_key is not None
        assert pub_key is not None
        assert priv_key.key_size == 256
        assert pub_key.key_size == 256

    def test_keypair_generation_multiple(self):
        """Test that multiple key generations produce different keys"""
        ecdh = ECDHEngine('secp256r1')
        priv1, pub1 = ecdh.generate_keypair()
        priv2, pub2 = ecdh.generate_keypair()

        # Keys should be different
        assert priv1 != priv2
        assert pub1 != pub2

        # Fingerprints should be different
        fp1 = ecdh.get_key_fingerprint(pub1)
        fp2 = ecdh.get_key_fingerprint(pub2)
        assert fp1 != fp2

    def test_public_key_serialization_uncompressed(self):
        """Test public key serialization in uncompressed format"""
        ecdh = ECDHEngine('secp256r1')
        _, pub_key = ecdh.generate_keypair()

        serialized = ecdh.serialize_public_key(pub_key, 'uncompressed')
        assert len(serialized) == 65  # 1 byte prefix + 32 bytes X + 32 bytes Y
        assert serialized[0] == 0x04  # Uncompressed point format marker

    def test_public_key_serialization_roundtrip(self):
        """Test that serialization and deserialization are consistent"""
        ecdh = ECDHEngine('secp256r1')
        _, pub_key = ecdh.generate_keypair()

        serialized = ecdh.serialize_public_key(pub_key)
        deserialized = ecdh.deserialize_public_key(serialized)

        # Both keys should be identical
        assert ecdh.get_key_fingerprint(pub_key) == ecdh.get_key_fingerprint(deserialized)

    def test_ecdh_shared_secret(self):
        """Test ECDH shared secret calculation"""
        ecdh = ECDHEngine('secp256r1')

        # Alice generates keys
        alice_priv, alice_pub = ecdh.generate_keypair()
        # Bob generates keys
        bob_priv, bob_pub = ecdh.generate_keypair()

        # Exchange public keys
        alice_pub_bytes = ecdh.serialize_public_key(alice_pub)
        bob_pub_bytes = ecdh.serialize_public_key(bob_pub)

        alice_pub_from_bytes = ecdh.deserialize_public_key(alice_pub_bytes)
        bob_pub_from_bytes = ecdh.deserialize_public_key(bob_pub_bytes)

        # Compute shared secrets
        alice_shared = ecdh.compute_shared_secret(alice_priv, bob_pub_from_bytes)
        bob_shared = ecdh.compute_shared_secret(bob_priv, alice_pub_from_bytes)

        # Both should compute the same shared secret
        assert alice_shared == bob_shared
        assert len(alice_shared) == 32  # secp256r1 produces 32-byte shared secret

    def test_ecdh_different_curves(self):
        """Test ECDH with different curves"""
        for curve in ['secp256r1', 'secp384r1', 'secp521r1']:
            ecdh = ECDHEngine(curve)

            alice_priv, alice_pub = ecdh.generate_keypair()
            bob_priv, bob_pub = ecdh.generate_keypair()

            alice_pub_bytes = ecdh.serialize_public_key(alice_pub)
            bob_pub_bytes = ecdh.serialize_public_key(bob_pub)

            alice_shared = ecdh.compute_shared_secret(
                alice_priv,
                ecdh.deserialize_public_key(bob_pub_bytes)
            )
            bob_shared = ecdh.compute_shared_secret(
                bob_priv,
                ecdh.deserialize_public_key(alice_pub_bytes)
            )

            assert alice_shared == bob_shared
            print(f"Curve {curve}: Shared secret length = {len(alice_shared)} bytes")

    def test_unsupported_curve(self):
        """Test that unsupported curves raise error"""
        with pytest.raises(ValueError, match="Unsupported curve"):
            ECDHEngine('invalid_curve')

    def test_key_fingerprint(self):
        """Test key fingerprint computation"""
        ecdh = ECDHEngine('secp256r1')
        _, pub_key = ecdh.generate_keypair()

        fingerprint = ecdh.get_key_fingerprint(pub_key)

        # SHA-256 produces 32-byte fingerprint
        assert len(fingerprint) == 64  # 32 bytes * 2 hex chars/byte
        assert all(c in '0123456789abcdef' for c in fingerprint)

    def test_get_public_key_info(self):
        """Test public key information retrieval"""
        ecdh = ECDHEngine('secp256r1')
        _, pub_key = ecdh.generate_keypair()

        info = ecdh.get_public_key_info(pub_key)

        assert 'curve' in info
        assert 'key_size' in info
        assert 'public_key_length' in info
        assert 'fingerprint' in info
        assert info['curve'] == 'secp256r1'
        assert info['key_size'] == 256
        assert info['public_key_length'] == 65

    def test_get_curve_info(self):
        """Test curve information retrieval"""
        info = ECDHEngine.get_curve_info('secp256r1')

        assert info is not None
        assert 'name' in info
        assert 'key_size' in info
        assert 'security_bits' in info
        assert 'equivalent_rsa' in info
        assert 'description' in info
        assert info['key_size'] == 256
        assert info['security_bits'] == 128

    def test_forward_secrecy_simulation(self):
        """Simulate forward secrecy: different session keys"""
        ecdh = ECDHEngine('secp256r1')

        # Long-term keys for signing
        alice_long_priv, alice_long_pub = ecdh.generate_keypair()

        # Session 1: Use ephemeral keys
        alice_session1_priv, alice_session1_pub = ecdh.generate_keypair()
        bob_session1_priv, bob_session1_pub = ecdh.generate_keypair()

        session1_secret = ecdh.compute_shared_secret(
            alice_session1_priv,
            ecdh.deserialize_public_key(ecdh.serialize_public_key(bob_session1_pub))
        )

        # Session 2: Use different ephemeral keys
        alice_session2_priv, alice_session2_pub = ecdh.generate_keypair()
        bob_session2_priv, bob_session2_pub = ecdh.generate_keypair()

        session2_secret = ecdh.compute_shared_secret(
            alice_session2_priv,
            ecdh.deserialize_public_key(ecdh.serialize_public_key(bob_session2_pub))
        )

        # Session secrets should be different
        assert session1_secret != session2_secret

        print("Forward secrecy verified: Different sessions produce different shared secrets")


def run_tests():
    """Run all tests"""
    pytest.main([__file__, '-v'])


if __name__ == "__main__":
    run_tests()
