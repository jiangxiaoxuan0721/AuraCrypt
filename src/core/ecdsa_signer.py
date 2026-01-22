#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ECDSA Signer Module - Elliptic Curve Digital Signature Algorithm

This module implements the Elliptic Curve Digital Signature Algorithm (ECDSA)
using standard curves for digital signatures and verification.

Author: AuraCrypt Team
Date: 2025-01-21
"""

from typing import Tuple
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend


class ECDSASigner:
    """
    Elliptic Curve Digital Signature Algorithm Signer

    Supports secp256r1, secp384r1, and secp521r1 curves.
    Provides signing and verification capabilities with multiple hash algorithms.
    """

    # Supported hash algorithms
    HASH_ALGORITHMS = {
        'SHA256': hashes.SHA256(),
        'SHA384': hashes.SHA384(),
        'SHA512': hashes.SHA512(),
        'SHA3_256': hashes.SHA3_256(),
        'SHA3_384': hashes.SHA3_384(),
        'SHA3_512': hashes.SHA3_512(),
    }

    def __init__(self, curve_name: str = 'secp256r1', hash_algorithm: str = 'SHA256'):
        """
        Initialize ECDSA signer with specified curve and hash algorithm.

        Args:
            curve_name: Name of the elliptic curve (default: secp256r1)
            hash_algorithm: Hash algorithm name (default: SHA256)
        """
        self.curve = self._get_curve(curve_name)
        self.curve_name = curve_name
        self.hash_algorithm = self._get_hash_algorithm(hash_algorithm)
        self.hash_name = hash_algorithm
        self.backend = default_backend()

    def _get_curve(self, curve_name: str):
        """Get curve object from name"""
        curves = {
            'secp256r1': ec.SECP256R1(),
            'secp384r1': ec.SECP384R1(),
            'secp521r1': ec.SECP521R1(),
        }
        if curve_name not in curves:
            raise ValueError(
                f"Unsupported curve: {curve_name}. "
                f"Supported curves: {list(curves.keys())}"
            )
        return curves[curve_name]

    def _get_hash_algorithm(self, hash_name: str):
        """Get hash algorithm object from name"""
        if hash_name not in self.HASH_ALGORITHMS:
            raise ValueError(
                f"Unsupported hash algorithm: {hash_name}. "
                f"Supported: {list(self.HASH_ALGORITHMS.keys())}"
            )
        return self.HASH_ALGORITHMS[hash_name]

    def generate_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey,
                                       ec.EllipticCurvePublicKey]:
        """
        Generate an ECC key pair for signing.

        Returns:
            Tuple of (private_key, public_key)
        """
        private_key = ec.generate_private_key(self.curve, self.backend)
        public_key = private_key.public_key()
        return private_key, public_key

    def sign(self, message: bytes, private_key: ec.EllipticCurvePrivateKey, der_format: bool = False) -> bytes:
        """
        Sign a message using ECDSA.

        Args:
            message: Message to sign (bytes)
            private_key: Private key for signing
            der_format: If True, return DER-encoded signature; if False, return raw (r + s concatenated)

        Returns:
            Digital signature as bytes
        """
        if not isinstance(message, bytes):
            raise TypeError("Message must be bytes")

        signature = private_key.sign(
            message,
            ec.ECDSA(self.hash_algorithm)
        )

        # Convert DER to raw format if requested
        if not der_format:
            signature = self._der_to_raw(signature)

        return signature

    def _der_to_raw(self, der_signature: bytes) -> bytes:
        """Convert DER-encoded signature to raw (r + s) format"""
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r, s = decode_dss_signature(der_signature)
        # Convert r and s to the correct length based on curve
        curve_order_bits = self.curve.key_size
        # Use ceiling division to handle cases like secp521r1 (needs 66 bytes, not 65)
        curve_order_bytes = (curve_order_bits + 7) // 8

        # Pad r and s to the correct length
        # Handle the case where r or s needs more bytes (rare but possible)
        r_bytes = r.to_bytes((r.bit_length() + 7) // 8, byteorder='big')
        s_bytes = s.to_bytes((s.bit_length() + 7) // 8, byteorder='big')

        # Pad to full curve order length if needed
        r_bytes = r_bytes.rjust(curve_order_bytes, b'\x00')
        s_bytes = s_bytes.rjust(curve_order_bytes, b'\x00')

        return r_bytes + s_bytes

    def _raw_to_der(self, raw_signature: bytes) -> bytes:
        """Convert raw (r + s) signature to DER format"""
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        curve_order_bits = self.curve.key_size
        # Use ceiling division to handle cases like secp521r1
        curve_order_bytes = (curve_order_bits + 7) // 8

        # Split raw signature into r and s
        r = int.from_bytes(raw_signature[:curve_order_bytes], byteorder='big')
        s = int.from_bytes(raw_signature[curve_order_bytes:], byteorder='big')

        return encode_dss_signature(r, s)

    def sign_file(self, file_path: str, private_key: ec.EllipticCurvePrivateKey) -> bytes:
        """
        Sign a file using ECDSA.

        Args:
            file_path: Path to file to sign
            private_key: Private key for signing

        Returns:
            Digital signature as bytes
        """
        with open(file_path, 'rb') as f:
            message = f.read()
        return self.sign(message, private_key)

    def verify(self, message: bytes, signature: bytes,
               public_key: ec.EllipticCurvePublicKey, der_format: bool = False) -> bool:
        """
        Verify an ECDSA signature.

        Args:
            message: Original message (bytes)
            signature: Signature to verify (bytes)
            public_key: Public key for verification
            der_format: If True, expect DER-encoded signature; if False, expect raw format

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            # Convert raw to DER if necessary
            if not der_format:
                signature = self._raw_to_der(signature)

            public_key.verify(
                signature,
                message,
                ec.ECDSA(self.hash_algorithm)
            )
            return True
        except Exception:
            return False

    def verify_file(self, file_path: str, signature: bytes,
                    public_key: ec.EllipticCurvePublicKey) -> bool:
        """
        Verify a file signature.

        Args:
            file_path: Path to original file
            signature: Signature to verify
            public_key: Public key for verification

        Returns:
            True if signature is valid, False otherwise
        """
        with open(file_path, 'rb') as f:
            message = f.read()
        return self.verify(message, signature, public_key)

    def get_signature_info(self, signature: bytes) -> dict:
        """
        Get information about a signature.

        Args:
            signature: Signature bytes

        Returns:
            Dictionary with signature information
        """
        return {
            'signature_length': len(signature),
            'signature_hex': signature.hex()[:64] + '...' if len(signature) > 32 else signature.hex(),
            'hash_algorithm': self.hash_name,
            'curve': self.curve_name
        }

    @staticmethod
    def get_signature_size(curve_name: str = 'secp256r1') -> int:
        """
        Get expected signature size for a curve.

        Args:
            curve_name: Name of the curve

        Returns:
            Signature size in bytes (2 * curve_order_bytes)
        """
        # Calculate signature size based on curve key size
        curve_sizes = {
            'secp256r1': 256,   # bits
            'secp384r1': 384,   # bits
            'secp521r1': 521,   # bits
        }

        key_bits = curve_sizes.get(curve_name, 256)
        key_bytes = (key_bits + 7) // 8  # Round up to nearest byte

        # Signature is r + s, each is key_bytes long
        return 2 * key_bytes


def example_usage():
    """Example usage of ECDSA Signer"""
    # Initialize signer
    signer = ECDSASigner('secp256r1', 'SHA256')

    # Generate key pair
    priv_key, pub_key = signer.generate_keypair()

    # Sign a message
    message = b"Hello, AuraCrypt! This is a test message for ECDSA."
    signature = signer.sign(message, priv_key)

    print(f"Message: {message}")
    print(f"Signature length: {len(signature)} bytes")
    print(f"Signature (hex): {signature.hex()}")

    # Verify the signature
    is_valid = signer.verify(message, signature, pub_key)
    print(f"\nSignature valid: {is_valid}")

    # Try with modified message
    modified_message = message[:-1] + b'X'
    is_valid_modified = signer.verify(modified_message, signature, pub_key)
    print(f"Modified message signature valid: {is_valid_modified}")

    # Get signature info
    info = signer.get_signature_info(signature)
    print(f"\nSignature info: {info}")


if __name__ == "__main__":
    example_usage()
