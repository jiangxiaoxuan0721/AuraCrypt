#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AES-GCM Encryptor Module - Authenticated Encryption with Galois/Counter Mode

This module implements AES-GCM authenticated encryption which provides both
confidentiality and integrity protection.

Author: AuraCrypt Team
Date: 2025-01-21
"""

from typing import Tuple, Optional
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESGCMEncryptor:
    """
    AES-GCM Authenticated Encryption

    Supports AES-128, AES-192, and AES-256 key sizes.
    Provides authenticated encryption with additional authenticated data (AAD).
    """

    # Supported key sizes (in bits)
    KEY_SIZES = [128, 192, 256]

    # Recommended IV length (in bytes)
    IV_LENGTH = 12

    # Tag length (in bytes)
    TAG_LENGTH = 16

    def __init__(self, key_length: int = 256):
        """
        Initialize AES-GCM encryptor with specified key length.

        Args:
            key_length: Key size in bits (128, 192, or 256)
        """
        if key_length not in self.KEY_SIZES:
            raise ValueError(
                f"Unsupported key length: {key_length}. "
                f"Supported: {self.KEY_SIZES}"
            )
        self.key_length = key_length
        self.key_size_bytes = key_length // 8

    def generate_key(self) -> bytes:
        """
        Generate a random AES key.

        Returns:
            Random AES key as bytes
        """
        return os.urandom(self.key_size_bytes)

    def generate_iv(self) -> bytes:
        """
        Generate a random IV (nonce).

        Returns:
            Random IV as bytes (12 bytes recommended)
        """
        return os.urandom(self.IV_LENGTH)

    def encrypt(self,
                plaintext: bytes,
                key: bytes,
                aad: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt plaintext using AES-GCM.

        Args:
            plaintext: Data to encrypt
            key: AES encryption key
            aad: Additional authenticated data (optional)

        Returns:
            Tuple of (iv, ciphertext, tag)

        Raises:
            ValueError: If key length doesn't match configured length
        """
        if len(key) != self.key_size_bytes:
            raise ValueError(
                f"Key length mismatch: expected {self.key_size_bytes} bytes, "
                f"got {len(key)} bytes"
            )

        iv = self.generate_iv()
        aesgcm = AESGCM(key)

        # AESGCM.encrypt returns ciphertext + tag concatenated
        output = aesgcm.encrypt(iv, plaintext, aad)

        # Split ciphertext and tag
        ciphertext = output[:-self.TAG_LENGTH]
        tag = output[-self.TAG_LENGTH:]

        return iv, ciphertext, tag

    def decrypt(self,
                iv: bytes,
                ciphertext: bytes,
                tag: bytes,
                key: bytes,
                aad: Optional[bytes] = None) -> bytes:
        """
        Decrypt ciphertext using AES-GCM.

        Args:
            iv: Initialization vector (nonce)
            ciphertext: Encrypted data
            tag: Authentication tag
            key: AES decryption key
            aad: Additional authenticated data (optional)

        Returns:
            Decrypted plaintext

        Raises:
            ValueError: If tag verification fails or key length mismatch
        """
        if len(key) != self.key_size_bytes:
            raise ValueError(
                f"Key length mismatch: expected {self.key_size_bytes} bytes, "
                f"got {len(key)} bytes"
            )

        aesgcm = AESGCM(key)

        # Concatenate ciphertext and tag for decryption
        ciphertext_with_tag = ciphertext + tag

        try:
            plaintext = aesgcm.decrypt(iv, ciphertext_with_tag, aad)
            return plaintext
        except Exception as e:
            raise ValueError(f"Decryption failed (tag verification): {str(e)}")

    def encrypt_file(self,
                     input_path: str,
                     output_path: str,
                     key: bytes,
                     chunk_size: int = 64 * 1024,
                     aad: Optional[bytes] = None):
        """
        Encrypt a file using AES-GCM with chunking for large files.

        Args:
            input_path: Path to input file
            output_path: Path to output encrypted file
            key: AES encryption key
            chunk_size: Size of each chunk (default: 64KB)
            aad: Additional authenticated data (optional)
        """
        # Generate IV for the file
        iv = self.generate_iv()
        aesgcm = AESGCM(key)

        with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
            # Write header: magic number, version, IV length, IV
            fout.write(b'AURA')  # Magic number
            fout.write(b'\x01')  # Version 1
            fout.write(bytes([len(iv)]))  # IV length
            fout.write(iv)  # IV

            # Encrypt and write chunks
            chunk_index = 0
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break

                # Encrypt chunk
                output = aesgcm.encrypt(iv, chunk, aad)

                # Write chunk length and encrypted data
                chunk_len = len(output)
                fout.write(chunk_len.to_bytes(4, 'big'))
                fout.write(output)

                chunk_index += 1

            # Write end marker
            fout.write(b'\x00\x00\x00\x00')

    def decrypt_file(self,
                     input_path: str,
                     output_path: str,
                     key: bytes,
                     aad: Optional[bytes] = None):
        """
        Decrypt a file encrypted with AES-GCM.

        Args:
            input_path: Path to encrypted file
            output_path: Path to output decrypted file
            key: AES decryption key
            aad: Additional authenticated data (optional)
        """
        aesgcm = AESGCM(key)

        with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
            # Read and verify header
            magic = fin.read(4)
            if magic != b'AURA':
                raise ValueError("Invalid file format")

            version = fin.read(1)
            if version != b'\x01':
                raise ValueError(f"Unsupported version: {version[0]}")

            iv_length = ord(fin.read(1))
            iv = fin.read(iv_length)

            # Read and decrypt chunks
            while True:
                chunk_len_bytes = fin.read(4)
                if len(chunk_len_bytes) < 4:
                    break

                chunk_len = int.from_bytes(chunk_len_bytes, 'big')
                if chunk_len == 0:
                    # End marker
                    break

                encrypted_chunk = fin.read(chunk_len)

                # Decrypt chunk
                plaintext = aesgcm.decrypt(iv, encrypted_chunk, aad)
                fout.write(plaintext)

    @staticmethod
    def get_key_info(key_length: int = 256) -> dict:
        """
        Get information about AES-GCM with specified key length.

        Args:
            key_length: Key size in bits

        Returns:
            Dictionary with key information
        """
        return {
            'algorithm': f'AES-{key_length}-GCM',
            'key_length': key_length,
            'key_size_bytes': key_length // 8,
            'iv_length': 12,
            'tag_length': 16,
            'security_bits': key_length,
            'description': f'AES-{key_length} in Galois/Counter Mode'
        }


def example_usage():
    """Example usage of AES-GCM Encryptor"""
    # Initialize encryptor
    encryptor = AESGCMEncryptor(256)

    # Generate key and IV
    key = encryptor.generate_key()
    iv = encryptor.generate_iv()

    # Encrypt a message
    plaintext = b"Hello, AuraCrypt! This is a secret message."
    iv_out, ciphertext, tag = encryptor.encrypt(plaintext, key)

    print(f"Plaintext: {plaintext}")
    print(f"Key (hex): {key.hex()}")
    print(f"IV (hex): {iv_out.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Tag (hex): {tag.hex()}")

    # Decrypt the message
    decrypted = encryptor.decrypt(iv_out, ciphertext, tag, key)
    print(f"\nDecrypted: {decrypted}")
    print(f"Decryption successful: {decrypted == plaintext}")

    # Try with tampered data
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01  # Flip one bit

    try:
        encryptor.decrypt(iv_out, bytes(tampered_ciphertext), tag, key)
        print("\nTampering detected: FALSE (ERROR)")
    except ValueError:
        print("\nTampering detected: TRUE (SUCCESS)")

    # Get key info
    info = AESGCMEncryptor.get_key_info(256)
    print(f"\nKey info: {info}")


if __name__ == "__main__":
    example_usage()
