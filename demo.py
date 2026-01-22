#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AuraCrypt Demo Script

Demonstrates the complete functionality of the AuraCrypt system.

Author: AuraCrypt Team
Date: 2025-01-21
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from protocol.security_protocol import SecurityProtocol
from core.ecdh_engine import ECDHEngine


def print_section(title):
    """Print a section header"""
    print("\n" + "="*60)
    print(f"  {title}")
    print("="*60 + "\n")


def demo_ecdh():
    """Demonstrate ECDH key exchange"""
    print_section("ECDH Key Exchange Demo")

    ecdh = ECDHEngine('secp256r1')

    # Alice generates keys
    print("Alice generates key pair...")
    alice_priv, alice_pub = ecdh.generate_keypair()

    # Bob generates keys
    print("Bob generates key pair...")
    bob_priv, bob_pub = ecdh.generate_keypair()

    # Exchange public keys
    print("\nExchanging public keys...")
    alice_pub_bytes = ecdh.serialize_public_key(alice_pub)
    bob_pub_bytes = ecdh.serialize_public_key(bob_pub)

    # Compute shared secrets
    print("Computing shared secrets...")
    alice_shared = ecdh.compute_shared_secret(
        alice_priv,
        ecdh.deserialize_public_key(bob_pub_bytes)
    )
    bob_shared = ecdh.compute_shared_secret(
        bob_priv,
        ecdh.deserialize_public_key(alice_pub_bytes)
    )

    print(f"\nAlice's shared secret (hex): {alice_shared.hex()[:40]}...")
    print(f"Bob's shared secret (hex):   {bob_shared.hex()[:40]}...")
    print(f"\nShared secrets match: {alice_shared == bob_shared}")


def demo_ecdsa():
    """Demonstrate ECDSA digital signatures"""
    print_section("ECDSA Digital Signature Demo")

    from core.ecdsa_signer import ECDSASigner

    signer = ECDSASigner('secp256r1', 'SHA256')

    # Generate key pair
    print("Generating signing key pair...")
    priv_key, pub_key = signer.generate_keypair()

    # Sign a message
    message = b"Hello, AuraCrypt!"
    print(f"\nOriginal message: {message}")

    signature = signer.sign(message, priv_key)
    print(f"Signature (hex): {signature.hex()[:40]}...")
    print(f"Signature length: {len(signature)} bytes")

    # Verify signature
    is_valid = signer.verify(message, signature, pub_key)
    print(f"\nSignature verification: {'✓ Valid' if is_valid else '✗ Invalid'}")

    # Try with tampered message
    tampered = message[:-1] + b'X'
    print(f"\nTampered message: {tampered}")
    is_valid_tampered = signer.verify(tampered, signature, pub_key)
    print(f"Signature verification: {'✓ Valid' if is_valid_tampered else '✗ Invalid'}")


def demo_aes_gcm():
    """Demonstrate AES-GCM authenticated encryption"""
    print_section("AES-GCM Authenticated Encryption Demo")

    from core.aes_gcm_encryptor import AESGCMEncryptor

    encryptor = AESGCMEncryptor(256)

    # Generate key
    print("Generating AES-256 key...")
    key = encryptor.generate_key()
    print(f"Key (hex): {key.hex()[:40]}...")

    # Encrypt message
    message = b"This is a secret message!"
    print(f"\nPlaintext: {message}")

    iv, ciphertext, tag = encryptor.encrypt(message, key)
    print(f"IV (hex): {iv.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()[:40]}...")
    print(f"Tag (hex): {tag.hex()}")

    # Decrypt message
    decrypted = encryptor.decrypt(iv, ciphertext, tag, key)
    print(f"\nDecrypted: {decrypted}")
    print(f"Decryption successful: {decrypted == message}")

    # Tampering detection
    print("\n" + "-"*40)
    print("Testing tampering detection...")
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01

    try:
        encryptor.decrypt(iv, bytes(tampered), tag, key)
        print("ERROR: Tampering not detected!")
    except ValueError:
        print("✓ Tampering successfully detected!")


def demo_hkdf():
    """Demonstrate HKDF key derivation"""
    print_section("HKDF Key Derivation Demo")

    from core.kdf import HKDFDeriver
    import os

    deriver = HKDFDeriver('SHA256')

    # Simulate ECDH shared secret
    shared_secret = os.urandom(32)
    print(f"Input secret (hex): {shared_secret.hex()[:40]}...")

    # Derive encryption keys
    keys = deriver.derive_encryption_keys(shared_secret)
    print(f"\nDerived encryption key (hex): {keys['encryption_key'].hex()[:40]}...")
    print(f"Derived IV (hex): {keys['iv'].hex()}")

    # Derive multiple keys
    key_lengths = {
        'enc_key': 32,
        'mac_key': 32,
        'iv': 12
    }
    keys = deriver.derive_multiple_keys(shared_secret, key_lengths)
    print("\nDerived multiple keys:")
    for name, key in keys.items():
        print(f"  {name}: {key.hex()[:30]}...")


def demo_complete_protocol():
    """Demonstrate complete security protocol"""
    print_section("Complete Security Protocol Demo")

    # Initialize two parties
    print("Initializing Alice and Bob...")
    alice = SecurityProtocol('secp256r1', 'SHA256', 256)
    bob = SecurityProtocol('secp256r1', 'SHA256', 256)

    # Generate signing key pairs
    print("\nGenerating signing key pairs...")
    alice_priv, alice_pub = alice.generate_signing_keypair()
    bob_priv, bob_pub = bob.generate_signing_keypair()

    # Exchange signing public keys
    print("Exchanging signing public keys...")
    alice.set_peer_signing_pubkey(bob_pub)
    bob.set_peer_signing_pubkey(alice_pub)

    # Alice sends encrypted and signed message to Bob
    message = b"Hello Bob! This is a secret, authenticated message from Alice."
    print(f"\nAlice wants to send: {message}")

    # Bob generates ephemeral key for key exchange
    print("\nBob generates ephemeral key pair for key exchange...")
    bob_priv, bob_pub = bob.generate_session_keypair()
    bob_pub_bytes = alice.ecdh.serialize_public_key(bob_pub)

    # Alice encrypts and signs
    print("\nAlice encrypts and signs the message...")
    packet = alice.encrypt_and_sign(message, bob_pub_bytes)

    print(f"\nEncrypted packet created:")
    print(f"  Version: {packet['version']}")
    print(f"  Sender's public key length: {len(packet['sender_pubkey'])} bytes")
    print(f"  Ciphertext length: {len(packet['ciphertext'])} bytes")
    print(f"  Tag length: {len(packet['tag'])} bytes")
    print(f"  Signature length: {len(packet['signature'])} bytes")

    # Bob verifies and decrypts
    print("\nBob verifies signature and decrypts...")
    try:
        decrypted = bob.verify_and_decrypt(packet)
        print(f"✓ Signature verified")
        print(f"✓ Message decrypted: {decrypted}")
        print(f"\nProtocol success: {decrypted == message}")
    except ValueError as e:
        print(f"✗ Protocol failed: {e}")


def main():
    """Run all demos"""
    print("\n" + "="*60)
    print("  AuraCrypt - Modern Hybrid Encryption System")
    print("  Complete Functionality Demonstration")
    print("="*60)

    # Run all demos
    demo_ecdh()
    demo_ecdsa()
    demo_aes_gcm()
    demo_hkdf()
    demo_complete_protocol()

    print("\n" + "="*60)
    print("  Demo Complete!")
    print("="*60)
    print("\nTo run the GUI application:")
    print("  python main.py")
    print("\nTo run tests:")
    print("  pytest tests/ -v")
    print()


if __name__ == "__main__":
    main()
