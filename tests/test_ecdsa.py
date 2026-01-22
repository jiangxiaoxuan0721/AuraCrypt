#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit Tests for ECDSA Signer Module

Tests for Elliptic Curve Digital Signature Algorithm.

Author: AuraCrypt Team
Date: 2025-01-21
"""

import pytest
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.ecdsa_signer import ECDSASigner


class TestECDSASigner:
    """Test cases for ECDSA Signer"""

    def test_key_generation(self):
        """Test ECDSA key pair generation"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        assert priv_key is not None
        assert pub_key is not None
        assert priv_key.key_size == 256

    def test_sign_and_verify(self):
        """Test signing and verification"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b"Test message for signing"
        signature = signer.sign(message, priv_key)

        assert len(signature) == 64  # secp256r1 produces 64-byte signatures

        is_valid = signer.verify(message, signature, pub_key)
        assert is_valid is True

    def test_verify_tampered_message(self):
        """Test that tampered messages fail verification"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b"Original message"
        signature = signer.sign(message, priv_key)

        # Tamper with message
        tampered = b"0riginal message"

        is_valid = signer.verify(tampered, signature, pub_key)
        assert is_valid is False

    def test_verify_tampered_signature(self):
        """Test that tampered signatures fail verification"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b"Test message"
        signature = signer.sign(message, priv_key)

        # Tamper with signature
        tampered_sig = bytearray(signature)
        tampered_sig[0] ^= 0xFF

        is_valid = signer.verify(message, bytes(tampered_sig), pub_key)
        assert is_valid is False

    def test_different_hash_algorithms(self):
        """Test signing with different hash algorithms"""
        for hash_algo in ['SHA256', 'SHA384', 'SHA512']:
            signer = ECDSASigner('secp256r1', hash_algo)
            priv_key, pub_key = signer.generate_keypair()

            message = b"Test message"
            signature = signer.sign(message, priv_key)

            is_valid = signer.verify(message, signature, pub_key)
            assert is_valid is True
            print(f"Hash algorithm {hash_algo}: OK")

    def test_different_curves(self):
        """Test signing with different curves"""
        for curve in ['secp256r1', 'secp384r1', 'secp521r1']:
            signer = ECDSASigner(curve, 'SHA256')
            priv_key, pub_key = signer.generate_keypair()

            message = b"Test message"
            signature = signer.sign(message, priv_key)

            is_valid = signer.verify(message, signature, pub_key)
            assert is_valid is True

            expected_size = ECDSASigner.get_signature_size(curve)
            assert len(signature) == expected_size
            print(f"Curve {curve}: Signature size = {len(signature)} bytes")

    def test_multiple_signatures(self):
        """Test that multiple signatures of same message are different"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b"Test message"
        sig1 = signer.sign(message, priv_key)
        sig2 = signer.sign(message, priv_key)

        # Different nonces produce different signatures
        assert sig1 != sig2

        # But both verify correctly
        assert signer.verify(message, sig1, pub_key) is True
        assert signer.verify(message, sig2, pub_key) is True

    def test_get_signature_info(self):
        """Test signature information retrieval"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b"Test message"
        signature = signer.sign(message, priv_key)

        info = signer.get_signature_info(signature)

        assert 'signature_length' in info
        assert 'signature_hex' in info
        assert 'hash_algorithm' in info
        assert 'curve' in info
        assert info['signature_length'] == 64
        assert info['hash_algorithm'] == 'SHA256'
        assert info['curve'] == 'secp256r1'

    def test_sign_empty_message(self):
        """Test signing empty message"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        message = b""
        signature = signer.sign(message, priv_key)

        is_valid = signer.verify(message, signature, pub_key)
        assert is_valid is True

    def test_sign_large_message(self):
        """Test signing large message"""
        signer = ECDSASigner('secp256r1', 'SHA256')
        priv_key, pub_key = signer.generate_keypair()

        # 1MB message
        message = b"A" * (1024 * 1024)
        signature = signer.sign(message, priv_key)

        is_valid = signer.verify(message, signature, pub_key)
        assert is_valid is True

    def test_get_signature_size(self):
        """Test signature size for different curves"""
        sizes = {
            'secp256r1': 64,
            'secp384r1': 96,
            'secp521r1': 132,
        }

        for curve, expected_size in sizes.items():
            size = ECDSASigner.get_signature_size(curve)
            assert size == expected_size


def run_tests():
    """Run all tests"""
    pytest.main([__file__, '-v'])


if __name__ == "__main__":
    run_tests()
