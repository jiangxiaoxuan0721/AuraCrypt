#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HKDF Key Derivation Function Module

This module implements HMAC-based Key Derivation Function (HKDF) as specified
in RFC 5869, for deriving cryptographic keys from a master secret.

Author: AuraCrypt Team
Date: 2025-01-21
"""

from typing import Dict, Optional
import os
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.backends import default_backend


class HKDFDeriver:
    """
    HMAC-based Key Derivation Function (HKDF) implementation.

    Extracts entropy from input key material and expands it into multiple keys.
    Supports SHA-256, SHA-384, and SHA-512 hash functions.
    """

    HASH_FUNCTIONS = {
        'SHA256': hashes.SHA256(),
        'SHA384': hashes.SHA384(),
        'SHA512': hashes.SHA512(),
    }

    def __init__(self, hash_algorithm: str = 'SHA256'):
        """
        Initialize HKDF deriver with specified hash algorithm.

        Args:
            hash_algorithm: Hash algorithm to use (default: SHA256)
        """
        if hash_algorithm not in self.HASH_FUNCTIONS:
            raise ValueError(
                f"Unsupported hash algorithm: {hash_algorithm}. "
                f"Supported: {list(self.HASH_FUNCTIONS.keys())}"
            )
        self.hash_algorithm = self.HASH_FUNCTIONS[hash_algorithm]
        self.hash_name = hash_algorithm
        self.hash_length = self._get_hash_length(hash_algorithm)
        self.backend = default_backend()

    def _get_hash_length(self, hash_name: str) -> int:
        """Get hash output length in bytes"""
        lengths = {
            'SHA256': 32,
            'SHA384': 48,
            'SHA512': 64,
        }
        return lengths[hash_name]

    def derive_key(self,
                   shared_secret: bytes,
                   salt: Optional[bytes] = None,
                   info: Optional[bytes] = None,
                   length: int = 32) -> bytes:
        """
        Derive a key of specified length using HKDF.

        Args:
            shared_secret: Input key material (e.g., ECDH shared secret)
            salt: Optional salt (recommended to be random)
            info: Optional context/application-specific information
            length: Desired output key length in bytes

        Returns:
            Derived key of specified length
        """
        if salt is None:
            # Use zero-length salt if not provided
            salt = b'\x00' * self.hash_length

        if info is None:
            info = b'AuraCrypt Key Derivation'

        hkdf = HKDF(
            algorithm=self.hash_algorithm,
            length=length,
            salt=salt,
            info=info,
            backend=self.backend
        )

        key = hkdf.derive(shared_secret)
        return key

    def derive_encryption_keys(self,
                              shared_secret: bytes,
                              salt: Optional[bytes] = None,
                              info: Optional[bytes] = None) -> Dict[str, bytes]:
        """
        Derive multiple keys for encryption from shared secret.

        Derives:
        - encryption_key: AES key (32 bytes for AES-256)
        - iv: Initialization vector (12 bytes for GCM)

        Args:
            shared_secret: Input key material (e.g., ECDH shared secret)
            salt: Optional salt
            info: Optional context information

        Returns:
            Dictionary with 'encryption_key' and 'iv'
        """
        # Derive 44 bytes: 32 bytes for key + 12 bytes for IV
        key_material = self.derive_key(
            shared_secret,
            salt=salt,
            info=info,
            length=44
        )

        return {
            'encryption_key': key_material[:32],
            'iv': key_material[32:44]
        }

    def derive_multiple_keys(self,
                            shared_secret: bytes,
                            key_lengths: Dict[str, int],
                            salt: Optional[bytes] = None,
                            info: Optional[bytes] = None) -> Dict[str, bytes]:
        """
        Derive multiple keys of different lengths from shared secret.

        Args:
            shared_secret: Input key material
            key_lengths: Dictionary mapping key names to desired lengths
            salt: Optional salt
            info: Optional context information

        Returns:
            Dictionary with derived keys
        """
        total_length = sum(key_lengths.values())
        key_material = self.derive_key(
            shared_secret,
            salt=salt,
            info=info,
            length=total_length
        )

        result = {}
        offset = 0
        for name, length in key_lengths.items():
            result[name] = key_material[offset:offset + length]
            offset += length

        return result

    def extract(self,
               shared_secret: bytes,
               salt: Optional[bytes] = None) -> bytes:
        """
        HKDF Extract phase: Compress input key material.

        Args:
            shared_secret: Input key material
            salt: Optional salt (recommended to be random)

        Returns:
            Pseudorandom key (PRK)
        """
        if salt is None:
            salt = b'\x00' * self.hash_length

        h = HMAC(salt, self.hash_algorithm, backend=self.backend)
        h.update(shared_secret)
        return h.finalize()

    def expand(self,
               prk: bytes,
               info: Optional[bytes] = None,
               length: int = 32) -> bytes:
        """
        HKDF Expand phase: Expand PRK to desired length.

        Args:
            prk: Pseudorandom key from extract phase
            info: Optional context information
            length: Desired output length

        Returns:
            Expanded key material
        """
        if info is None:
            info = b'AuraCrypt Key Derivation'

        hkdf = HKDF(
            algorithm=self.hash_algorithm,
            length=length,
            salt=None,
            info=info,
            backend=self.backend
        )

        return hkdf.derive(prk)

    @staticmethod
    def get_hash_info(hash_algorithm: str = 'SHA256') -> dict:
        """
        Get information about a hash algorithm.

        Args:
            hash_algorithm: Name of hash algorithm

        Returns:
            Dictionary with hash information
        """
        info = {
            'SHA256': {
                'name': 'SHA-256',
                'output_length': 32,
                'security_bits': 256,
                'description': 'Secure Hash Algorithm 256-bit'
            },
            'SHA384': {
                'name': 'SHA-384',
                'output_length': 48,
                'security_bits': 384,
                'description': 'Secure Hash Algorithm 384-bit'
            },
            'SHA512': {
                'name': 'SHA-512',
                'output_length': 64,
                'security_bits': 512,
                'description': 'Secure Hash Algorithm 512-bit'
            }
        }
        return info.get(hash_algorithm, {})


def example_usage():
    """Example usage of HKDF Deriver"""
    # Simulate ECDH shared secret
    shared_secret = os.urandom(32)
    print(f"Shared secret (hex): {shared_secret.hex()}")

    # Initialize deriver
    deriver = HKDFDeriver('SHA256')

    # Derive encryption keys
    keys = deriver.derive_encryption_keys(shared_secret)
    print(f"\nEncryption key (hex): {keys['encryption_key'].hex()}")
    print(f"IV (hex): {keys['iv'].hex()}")

    # Derive multiple keys
    key_lengths = {
        'enc_key': 32,
        'mac_key': 32,
        'iv': 12
    }
    keys = deriver.derive_multiple_keys(shared_secret, key_lengths)
    print(f"\nMultiple keys derived:")
    for name, key in keys.items():
        print(f"  {name} (hex): {key.hex()}")

    # Separate extract and expand
    prk = deriver.extract(shared_secret)
    print(f"\nPRK (hex): {prk.hex()}")

    expanded = deriver.expand(prk, length=64)
    print(f"Expanded key (hex): {expanded.hex()}")


if __name__ == "__main__":
    example_usage()
