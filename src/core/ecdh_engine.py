#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ECDH Engine Module - Elliptic Curve Diffie-Hellman Key Exchange

This module implements the Elliptic Curve Diffie-Hellman (ECDH) key exchange
protocol using the secp256r1 (P-256) standard curve.

Author: Zhang Ming
Date: 2025-01-21
"""

from typing import Tuple
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


class ECDHEngine:
    """
    Elliptic Curve Diffie-Hellman Key Exchange Engine

    Supports secp256r1, secp384r1, and secp521r1 curves.
    Implements ephemeral key pairs for forward secrecy.
    """

    # Supported curves
    CURVES = {
        'secp256r1': ec.SECP256R1(),
        'secp384r1': ec.SECP384R1(),
        'secp521r1': ec.SECP521R1(),
    }

    def __init__(self, curve_name: str = 'secp256r1'):
        """
        Initialize ECDH engine with specified curve.

        Args:
            curve_name: Name of the elliptic curve (default: secp256r1)
        """
        if curve_name not in self.CURVES:
            raise ValueError(
                f"Unsupported curve: {curve_name}. "
                f"Supported curves: {list(self.CURVES.keys())}"
            )

        self.curve = self.CURVES[curve_name]
        self.curve_name = curve_name
        self.backend = default_backend()

    def generate_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey,
                                       ec.EllipticCurvePublicKey]:
        """
        Generate an ephemeral ECC key pair.

        Returns:
            Tuple of (private_key, public_key)
        """
        private_key = ec.generate_private_key(
            self.curve,
            self.backend
        )
        public_key = private_key.public_key()
        return private_key, public_key

    def serialize_public_key(self,
                             public_key: ec.EllipticCurvePublicKey,
                             format_type: str = 'uncompressed') -> bytes:
        """
        Serialize public key to bytes.

        Args:
            public_key: Public key to serialize
            format_type: Serialization format ('uncompressed', 'compressed', 'x962')

        Returns:
            Serialized public key as bytes
        """
        if format_type == 'uncompressed':
            return public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint
            )
        elif format_type == 'compressed':
            return public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.CompressedPoint
            )
        elif format_type == 'x962':
            return public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint
            )
        else:
            raise ValueError(f"Unsupported format: {format_type}")

    def deserialize_public_key(self,
                               public_bytes: bytes) -> ec.EllipticCurvePublicKey:
        """
        Deserialize public key from bytes.

        Args:
            public_bytes: Serialized public key (X962 format)

        Returns:
            EllipticCurvePublicKey object
        """
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve,
                public_bytes
            )
        except Exception as e:
            raise ValueError(f"Failed to deserialize public key: {str(e)}")

    def serialize_private_key(self,
                               private_key: ec.EllipticCurvePrivateKey,
                               password: bytes = None) -> bytes:
        """
        Serialize private key to bytes (PEM format with optional encryption).

        Args:
            private_key: Private key to serialize
            password: Optional password for encryption

        Returns:
            Serialized private key as PEM bytes
        """
        if password is None:
            encryption = serialization.NoEncryption()
        else:
            encryption = serialization.BestAvailableEncryption(password)

        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )

    def deserialize_private_key(self,
                                 private_bytes: bytes,
                                 password: bytes = None) -> ec.EllipticCurvePrivateKey:
        """
        Deserialize private key from bytes.

        Args:
            private_bytes: Serialized private key (PEM or DER)
            password: Optional password if key is encrypted

        Returns:
            EllipticCurvePrivateKey object
        """
        try:
            return serialization.load_pem_private_key(
                private_bytes,
                password=password,
                backend=self.backend
            )
        except Exception as e:
            raise ValueError(f"Failed to deserialize private key: {str(e)}")

    def compute_shared_secret(self,
                              private_key: ec.EllipticCurvePrivateKey,
                              peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        """
        Compute ECDH shared secret using private key and peer's public key.

        Args:
            private_key: Your private key
            peer_public_key: Peer's public key

        Returns:
            Shared secret as bytes (32 bytes for secp256r1)
        """
        try:
            shared_key = private_key.exchange(
                ec.ECDH(),
                peer_public_key
            )
            return shared_key
        except Exception as e:
            raise ValueError(f"Failed to compute shared secret: {str(e)}")

    def get_key_fingerprint(self, public_key: ec.EllipticCurvePublicKey,
                            hash_algorithm=hashes.SHA256()) -> str:
        """
        Compute fingerprint of public key.

        Args:
            public_key: Public key to fingerprint
            hash_algorithm: Hash algorithm (default: SHA256)

        Returns:
            Fingerprint as hex string
        """
        public_bytes = self.serialize_public_key(public_key, 'uncompressed')
        digest = hashes.Hash(hash_algorithm, backend=self.backend)
        digest.update(public_bytes)
        return digest.finalize().hex()

    def get_public_key_info(self, public_key: ec.EllipticCurvePublicKey) -> dict:
        """
        Get information about public key.

        Args:
            public_key: Public key

        Returns:
            Dictionary with key information
        """
        public_bytes = self.serialize_public_key(public_key, 'uncompressed')
        return {
            'curve': self.curve_name,
            'key_size': self.curve.key_size,
            'public_key_length': len(public_bytes),
            'fingerprint': self.get_key_fingerprint(public_key)
        }

    def generate_epphemeral_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey,
                                                  ec.EllipticCurvePublicKey]:
        """
        Alias for generate_keypair() - generates ephemeral key pair.
        Used for forward secrecy in ECDH key exchange.

        Returns:
            Tuple of (private_key, public_key)
        """
        return self.generate_keypair()

    @staticmethod
    def get_curve_info(curve_name: str) -> dict:
        """
        Get information about a specific curve.

        Args:
            curve_name: Name of the curve

        Returns:
            Dictionary with curve information
        """
        curves = {
            'secp256r1': {
                'name': 'P-256 (secp256r1)',
                'key_size': 256,
                'security_bits': 128,
                'equivalent_rsa': 3072,
                'description': 'NIST P-256 curve, widely supported'
            },
            'secp384r1': {
                'name': 'P-384 (secp384r1)',
                'key_size': 384,
                'security_bits': 192,
                'equivalent_rsa': 7680,
                'description': 'NIST P-384 curve, higher security'
            },
            'secp521r1': {
                'name': 'P-521 (secp521r1)',
                'key_size': 521,
                'security_bits': 256,
                'equivalent_rsa': 15360,
                'description': 'NIST P-521 curve, highest security'
            }
        }

        return curves.get(curve_name, {})


def example_usage():
    """Example usage of ECDH Engine"""
    # Initialize ECDH engine
    ecdh = ECDHEngine('secp256r1')

    # Alice generates key pair
    alice_priv, alice_pub = ecdh.generate_keypair()

    # Bob generates key pair
    bob_priv, bob_pub = ecdh.generate_keypair()

    # Serialize and exchange public keys
    alice_pub_bytes = ecdh.serialize_public_key(alice_pub)
    bob_pub_bytes = ecdh.serialize_public_key(bob_pub)

    # Deserialize public keys
    alice_pub_from_bytes = ecdh.deserialize_public_key(alice_pub_bytes)
    bob_pub_from_bytes = ecdh.deserialize_public_key(bob_pub_bytes)

    # Compute shared secrets
    alice_shared = ecdh.compute_shared_secret(alice_priv, bob_pub_from_bytes)
    bob_shared = ecdh.compute_shared_secret(bob_priv, alice_pub_from_bytes)

    # Verify both parties get the same shared secret
    assert alice_shared == bob_shared
    print("ECDH key exchange successful!")
    print(f"Shared secret (hex): {alice_shared.hex()}")

    # Get key information
    print("\nAlice's public key info:")
    print(ecdh.get_public_key_info(alice_pub))

    print("\nCurve info:")
    print(ECDHEngine.get_curve_info('secp256r1'))


if __name__ == "__main__":
    example_usage()
