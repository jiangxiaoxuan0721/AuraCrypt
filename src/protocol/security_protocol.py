#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Security Protocol Module - Complete Encryption/Decryption Protocol

This module implements the complete security protocol combining ECDH key exchange,
ECDSA signatures, and AES-GCM authenticated encryption.

Author: AuraCrypt Team
Date: 2025-01-21
"""

from typing import TYPE_CHECKING
import base64
import json
from src.core.ecdh_engine import ECDHEngine
from src.core.ecdsa_signer import ECDSASigner
from src.core.aes_gcm_encryptor import AESGCMEncryptor
from src.core.kdf import HKDFDeriver

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ec
else:
    # Import for runtime use (avoiding TYPE_CHECKING limitation with type annotations)
    from cryptography.hazmat.primitives.asymmetric import ec


class SecurityProtocol:
    """
    Complete security protocol for authenticated, encrypted communication.

    Protocol flow:
    1. Generate ephemeral key pair for key exchange
    2. Compute shared secret using ECDH
    3. Derive encryption keys using HKDF
    4. Encrypt data using AES-GCM
    5. Sign data using ECDSA (optional)
    """

    PACKET_VERSION: int = 1
    MAGIC_NUMBER: bytes = b'AURA'

    def __init__(self,
                 curve: str = 'secp256r1',
                 hash_algorithm: str = 'SHA256',
                 key_length: int = 256):
        """
        Initialize security protocol.

        Args:
            curve: Elliptic curve for ECDH/ECDSA
            hash_algorithm: Hash algorithm for signatures and HKDF
            key_length: AES key length in bits
        """
        self.ecdh: ECDHEngine = ECDHEngine(curve)
        self.ecdsa: ECDSASigner = ECDSASigner(curve, hash_algorithm)
        self.aes_gcm: AESGCMEncryptor = AESGCMEncryptor(key_length)
        self.hkdf: HKDFDeriver = HKDFDeriver(hash_algorithm)

        # Keys
        self.signing_keypair: tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey] | None = None  # (priv, pub) for ECDSA signing
        self.peer_signing_pubkey: ec.EllipticCurvePublicKey | None = None  # Peer's signing public key

        # Ephemeral key for this session
        self.session_keypair: tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey] | None = None  # (priv, pub) for ECDH

    def generate_signing_keypair(self) -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """
        Generate long-term signing key pair.

        Returns:
            Tuple of (private_key, public_key)
        """
        self.signing_keypair = self.ecdsa.generate_keypair()
        return self.signing_keypair

    def generate_session_keypair(self) -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """
        Generate ephemeral session key pair for key exchange.

        Returns:
            Tuple of (private_key, public_key)
        """
        self.session_keypair = self.ecdh.generate_keypair()
        return self.session_keypair

    def encrypt_message(self,
                       message: bytes,
                       recipient_pubkey: bytes) -> dict[str, str]:
        """
        Encrypt a message for a recipient.

        Args:
            message: Plaintext message to encrypt
            recipient_pubkey: Recipient's ECDH public key (serialized)

        Returns:
            Dictionary with packet data
        """
        # Use existing session key pair if available, otherwise generate new one
        if self.session_keypair is None:
            session_priv, session_pub = self.generate_session_keypair()
        else:
            session_priv, session_pub = self.session_keypair

        # Deserialize recipient's public key
        peer_pub = self.ecdh.deserialize_public_key(recipient_pubkey)

        # Compute shared secret
        shared_secret = self.ecdh.compute_shared_secret(session_priv, peer_pub)

        # Derive encryption keys
        keys = self.hkdf.derive_encryption_keys(shared_secret)

        # Encrypt message
        iv, ciphertext, tag = self.aes_gcm.encrypt(
            message,
            keys['encryption_key']
        )

        # Serialize our session public key
        my_pub_bytes = self.ecdh.serialize_public_key(session_pub)

        # Return packet data
        return {
            'version': str(self.PACKET_VERSION),
            'sender_pubkey': base64.b64encode(my_pub_bytes).decode(),
            'iv': base64.b64encode(iv).decode(),
            'ciphertext': base64.b64encode(ciphertext).decode(),
            'tag': base64.b64encode(tag).decode()
        }

    def decrypt_message(self, packet: dict[str, str]) -> bytes:
        """
        Decrypt a message from a packet.

        Args:
            packet: Packet dictionary with encrypted data

        Returns:
            Decrypted plaintext

        Raises:
            ValueError: If decryption fails
        """
        # Decode packet data
        sender_pubkey = base64.b64decode(packet['sender_pubkey'])
        iv = base64.b64decode(packet['iv'])
        ciphertext = base64.b64decode(packet['ciphertext'])
        tag = base64.b64decode(packet['tag'])

        # Deserialize sender's public key
        sender_pub = self.ecdh.deserialize_public_key(sender_pubkey)

        # For demo/demo mode: use our session keypair to compute shared secret
        # In real scenario, each party has their own key pair
        if self.session_keypair is None:
            raise ValueError("No session key pair. Call generate_session_keypair() first.")

        # Note: In demo mode, we're using the same keypair as both sender and receiver
        # This is for demonstration only. In real usage, receiver would have their own keypair
        # The shared_secret should be computed with our private key and sender's public key
        shared_secret = self.ecdh.compute_shared_secret(
            self.session_keypair[0],
            sender_pub
        )

        # Derive encryption keys
        keys = self.hkdf.derive_encryption_keys(shared_secret)

        # Decrypt message
        plaintext = self.aes_gcm.decrypt(
            iv,
            ciphertext,
            tag,
            keys['encryption_key']
        )

        return plaintext

    def encrypt_and_sign(self,
                        message: bytes,
                        recipient_pubkey: bytes) -> dict[str, str]:
        """
        Encrypt and sign a message.

        Args:
            message: Plaintext message
            recipient_pubkey: Recipient's ECDH public key

        Returns:
            Dictionary with packet data including signature
        """
        # Encrypt the message
        packet = self.encrypt_message(message, recipient_pubkey)

        # Create data to sign: sender_pubkey + ciphertext + tag
        data_to_sign = (
            packet['sender_pubkey'].encode() +
            packet['ciphertext'].encode() +
            packet['tag'].encode()
        )

        # Sign if we have a signing key pair
        if self.signing_keypair is None:
            _ = self.generate_signing_keypair()

        signature = self.ecdsa.sign(
            data_to_sign,
            self.signing_keypair[0] if self.signing_keypair else self.ecdsa.generate_keypair()[0]
        )

        # Add signature to packet
        packet['signature'] = base64.b64encode(signature).decode()

        return packet

    def verify_and_decrypt(self, packet: dict[str, str]) -> bytes:
        """
        Verify signature and decrypt a message.

        Args:
            packet: Packet dictionary with signature

        Returns:
            Decrypted plaintext

        Raises:
            ValueError: If signature verification or decryption fails
        """
        # Verify signature first
        if 'signature' in packet and self.peer_signing_pubkey is not None:
            data_to_sign = (
                packet['sender_pubkey'].encode() +
                packet['ciphertext'].encode() +
                packet['tag'].encode()
            )

            signature = base64.b64decode(packet['signature'])

            is_valid = self.ecdsa.verify(
                data_to_sign,
                signature,
                self.peer_signing_pubkey
            )

            if not is_valid:
                raise ValueError("Signature verification failed")

        # Decrypt the message
        plaintext = self.decrypt_message(packet)

        return plaintext

    def packet_to_json(self, packet: dict[str, str]) -> str:
        """
        Convert packet dictionary to JSON string.

        Args:
            packet: Packet dictionary

        Returns:
            JSON string representation
        """
        return json.dumps(packet, indent=2)

    def packet_from_json(self, json_str: str) -> dict[str, str]:
        """
        Parse packet from JSON string.

        Args:
            json_str: JSON string representation

        Returns:
            Packet dictionary
        """
        return json.loads(json_str)  # type: ignore[return-value]

    def set_peer_signing_pubkey(self, pubkey: ec.EllipticCurvePublicKey) -> None:
        """
        Set peer's signing public key for verification.

        Args:
            pubkey: Peer's ECDSA public key
        """
        self.peer_signing_pubkey = pubkey


def example_usage():
    """Example usage of Security Protocol"""
    # Initialize two parties
    alice = SecurityProtocol('secp256r1', 'SHA256', 256)
    bob = SecurityProtocol('secp256r1', 'SHA256', 256)

    # Generate signing key pairs for authentication
    _, alice_sign_pub = alice.generate_signing_keypair()
    _, bob_sign_pub = bob.generate_signing_keypair()

    # Exchange signing public keys
    alice.set_peer_signing_pubkey(bob_sign_pub)
    bob.set_peer_signing_pubkey(alice_sign_pub)

    # Alice sends message to Bob
    message = b"Hello Bob! This is a secret message from Alice."

    # Alice needs Bob's ECDH public key
    _, bob_session_pub = bob.generate_session_keypair()
    bob_pub_bytes = alice.ecdh.serialize_public_key(bob_session_pub)

    # Alice encrypts and signs
    packet: dict[str, str] = alice.encrypt_and_sign(message, bob_pub_bytes)

    print("Alice's packet:")
    print(alice.packet_to_json(packet))

    # Bob verifies and decrypts
    try:
        decrypted = bob.verify_and_decrypt(packet)
        print(f"\nBob decrypted: {decrypted}")
        print(f"\nDecryption successful: {decrypted == message}")
    except ValueError as e:
        print(f"Decryption failed: {e}")


if __name__ == "__main__":
    example_usage()
