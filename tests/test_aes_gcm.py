#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit Tests for AES-GCM Encryptor Module

Tests for AES-GCM authenticated encryption.

Author: AuraCrypt Team
Date: 2025-01-21
"""

import pytest
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.aes_gcm_encryptor import AESGCMEncryptor


class TestAESGCMEncryptor:
    """Test cases for AES-GCM Encryptor"""

    def test_key_generation(self):
        """Test AES key generation"""
        for key_length in [128, 192, 256]:
            encryptor = AESGCMEncryptor(key_length)
            key = encryptor.generate_key()

            expected_size = key_length // 8
            assert len(key) == expected_size
            assert key != encryptor.generate_key()  # Keys should be random

    def test_iv_generation(self):
        """Test IV generation"""
        encryptor = AESGCMEncryptor(256)
        iv1 = encryptor.generate_iv()
        iv2 = encryptor.generate_iv()

        assert len(iv1) == 12  # Recommended IV length
        assert len(iv2) == 12
        assert iv1 != iv2  # IVs should be random

    def test_encrypt_and_decrypt(self):
        """Test encryption and decryption"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b"Hello, AuraCrypt! This is a test message."
        iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

        decrypted = encryptor.decrypt(iv, ciphertext, tag, key)

        assert decrypted == plaintext

    def test_encrypt_with_aad(self):
        """Test encryption with additional authenticated data"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b"Secret message"
        aad = b"Additional authenticated data"

        iv, ciphertext, tag = encryptor.encrypt(plaintext, key, aad)

        # Decrypt with correct AAD
        decrypted = encryptor.decrypt(iv, ciphertext, tag, key, aad)
        assert decrypted == plaintext

    def test_decrypt_with_wrong_aad(self):
        """Test that decryption fails with wrong AAD"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b"Secret message"
        aad = b"Correct AAD"

        iv, ciphertext, tag = encryptor.encrypt(plaintext, key, aad)

        # Try decrypting with wrong AAD
        with pytest.raises(ValueError, match="Decryption failed"):
            encryptor.decrypt(iv, ciphertext, tag, key, b"Wrong AAD")

    def test_detect_tampering(self):
        """Test that tampering is detected"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b"Secret message"
        iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

        # Tamper with ciphertext
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0x01

        with pytest.raises(ValueError, match="Decryption failed"):
            encryptor.decrypt(iv, bytes(tampered), tag, key)

    def test_detect_tag_tampering(self):
        """Test that tag tampering is detected"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b"Secret message"
        iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

        # Tamper with tag
        tampered_tag = bytearray(tag)
        tampered_tag[0] ^= 0x01

        with pytest.raises(ValueError, match="Decryption failed"):
            encryptor.decrypt(iv, ciphertext, bytes(tampered_tag), key)

    def test_different_key_lengths(self):
        """Test encryption with different key lengths"""
        for key_length in [128, 192, 256]:
            encryptor = AESGCMEncryptor(key_length)
            key = encryptor.generate_key()

            plaintext = b"Test message"
            iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

            decrypted = encryptor.decrypt(iv, ciphertext, tag, key)
            assert decrypted == plaintext

    def test_empty_message(self):
        """Test encryption of empty message"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        plaintext = b""
        iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

        decrypted = encryptor.decrypt(iv, ciphertext, tag, key)
        assert decrypted == plaintext

    def test_large_message(self):
        """Test encryption of large message"""
        encryptor = AESGCMEncryptor(256)
        key = encryptor.generate_key()

        # 1MB message
        plaintext = b"A" * (1024 * 1024)
        iv, ciphertext, tag = encryptor.encrypt(plaintext, key)

        decrypted = encryptor.decrypt(iv, ciphertext, tag, key)
        assert decrypted == plaintext

    def test_wrong_key_length(self):
        """Test that wrong key length raises error"""
        encryptor = AESGCMEncryptor(256)
        wrong_key = b"Wrong key" * 10  # 90 bytes, should be 32 bytes

        with pytest.raises(ValueError, match="Key length mismatch"):
            encryptor.encrypt(b"Test", wrong_key)

    def test_get_key_info(self):
        """Test key information retrieval"""
        for key_length in [128, 192, 256]:
            info = AESGCMEncryptor.get_key_info(key_length)

            assert info['algorithm'] == f'AES-{key_length}-GCM'
            assert info['key_length'] == key_length
            assert info['iv_length'] == 12
            assert info['tag_length'] == 16

    def test_unsupported_key_length(self):
        """Test that unsupported key length raises error"""
        with pytest.raises(ValueError, match="Unsupported key length"):
            AESGCMEncryptor(512)


def run_tests():
    """Run all tests"""
    pytest.main([__file__, '-v'])


if __name__ == "__main__":
    run_tests()
