#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Main GUI Window for AuraCrypt

Modern graphical user interface using CustomTkinter.

Author: AuraCrypt Team
Date: 2025-01-21
"""

from typing import TYPE_CHECKING
import customtkinter as ctk  # type: ignore[import]
from tkinter import messagebox
import os
import sys

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ec
else:
    from cryptography.hazmat.primitives.asymmetric import ec

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from protocol.security_protocol import SecurityProtocol
from core.ecdh_engine import ECDHEngine


class AuraCryptApp(ctk.CTk):
    """Main application window"""

    def __init__(self):
        super().__init__()

        # Configure appearance
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        # Window setup
        self.title("AuraCrypt - Modern Hybrid Encryption System")
        self.geometry("1100x750")
        self.minsize(800, 600)  # Set minimum window size

        # Initialize protocol
        self.protocol: SecurityProtocol = SecurityProtocol('secp256r1', 'SHA256', 256)
        self.ecdh: ECDHEngine = ECDHEngine('secp256r1')

        # Keys
        self.signing_keypair: tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey] | None = None
        self.session_keypair: tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey] | None = None
        self.peer_signing_pubkey: ec.EllipticCurvePublicKey | None = None

        # UI Components (initialized here to satisfy type checker)
        if TYPE_CHECKING:
            from tkinter import StringVar
            self.tabview: ctk.CTkTabview
            self.status_frame: ctk.CTkFrame
            self.status_label: ctk.CTkLabel
            self.key_type_var: StringVar
            self.key_display_frame: ctk.CTkFrame
            self.pubkey_text: ctk.CTkTextbox
            self.privkey_text: ctk.CTkEntry
            self.show_privkey_btn: ctk.CTkButton
            self.message_text: ctk.CTkTextbox
            self.encrypted_text: ctk.CTkTextbox
            self.decrypted_text: ctk.CTkTextbox
            self.sign_message_text: ctk.CTkTextbox
            self.signature_text: ctk.CTkTextbox
            self.verify_result_label: ctk.CTkLabel

        # Create UI
        self.create_widgets()

    def create_widgets(self):
        """Create all UI widgets"""
        # Title
        title_label = ctk.CTkLabel(
            self,
            text="AuraCrypt",
            font=ctk.CTkFont(size=32, weight="bold")
        )
        title_label.pack(pady=20)

        subtitle_label = ctk.CTkLabel(
            self,
            text="Modern Hybrid Encryption System based on ECC",
            font=ctk.CTkFont(size=14)
        )
        subtitle_label.pack(pady=5)

        # Tabview
        self.tabview = ctk.CTkTabview(self)
        self.tabview.pack(padx=20, pady=15, fill="both", expand=True)

        # Create tabs
        self.tabview.add("Key Management")
        self.tabview.add("Encryption")
        self.tabview.add("Digital Signature")
        self.tabview.add("Help")

        # Setup each tab
        self.setup_key_management_tab()
        self.setup_encryption_tab()
        self.setup_signature_tab()
        self.setup_help_tab()

        # Status bar
        self.status_frame = ctk.CTkFrame(self)
        self.status_frame.pack(side="bottom", fill="x", padx=20, pady=(0, 10))

        self.status_label = ctk.CTkLabel(
            self.status_frame,
            text="Ready",
            anchor="w"
        )
        self.status_label.pack(side="left", padx=10)

    def setup_key_management_tab(self):
        """Setup key management tab"""
        tab = self.tabview.tab("Key Management")

        # Use a scrollable frame for the entire tab content
        scroll_frame = ctk.CTkScrollableFrame(tab)
        scroll_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Key Generation Section
        gen_frame = ctk.CTkFrame(scroll_frame)
        gen_frame.pack(fill="x", pady=(0, 15))

        ctk.CTkLabel(gen_frame, text="Key Generation", font=ctk.CTkFont(size=18, weight="bold")).pack(pady=10)

        # Key type selection
        key_type_frame = ctk.CTkFrame(gen_frame, fg_color="transparent")
        key_type_frame.pack(pady=5)

        ctk.CTkLabel(key_type_frame, text="Key Type:").pack(side="left", padx=5)
        self.key_type_var = ctk.StringVar(value="Signing")
        key_type_menu = ctk.CTkOptionMenu(
            key_type_frame,
            variable=self.key_type_var,
            values=["Signing", "Ephemeral"]
        )
        key_type_menu.pack(side="left", padx=5)

        # Generate button
        gen_btn = ctk.CTkButton(gen_frame, text="Generate Key Pair", command=self.generate_keypair)
        gen_btn.pack(pady=10)

        # Key display section - use grid layout for better control
        self.key_display_frame = ctk.CTkFrame(scroll_frame)
        self.key_display_frame.pack(fill="both", expand=True)

        # Public key display
        ctk.CTkLabel(self.key_display_frame, text="Public Key:", anchor="w").grid(
            row=0, column=0, sticky="w", padx=10, pady=(10, 5)
        )
        self.pubkey_text = ctk.CTkTextbox(self.key_display_frame, height=150)
        self.pubkey_text.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.key_display_frame.grid_rowconfigure(1, weight=1)
        self.key_display_frame.grid_columnconfigure(0, weight=1)

        # Private key display
        ctk.CTkLabel(self.key_display_frame, text="Private Key (hidden):", anchor="w").grid(
            row=2, column=0, sticky="w", padx=10, pady=(0, 5)
        )
        self.privkey_text = ctk.CTkEntry(self.key_display_frame, show="*")
        self.privkey_text.grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 5))
        self.key_display_frame.grid_rowconfigure(3, weight=0)

        # Show/Hide private key button
        self.show_privkey_btn = ctk.CTkButton(
            self.key_display_frame,
            text="Show Private Key",
            command=self.toggle_private_key
        )
        self.show_privkey_btn.grid(row=4, column=0, pady=(0, 10))
        self.key_display_frame.grid_rowconfigure(4, weight=0)

    def setup_encryption_tab(self):
        """Setup encryption tab"""
        tab = self.tabview.tab("Encryption")

        # Use a scrollable frame for the entire tab content
        scroll_frame = ctk.CTkScrollableFrame(tab)
        scroll_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Sender section
        sender_frame = ctk.CTkFrame(scroll_frame)
        sender_frame.pack(fill="both", expand=True, pady=(0, 15))

        ctk.CTkLabel(sender_frame, text="Sender - Encrypt & Sign", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        # Message input
        ctk.CTkLabel(sender_frame, text="Message:", anchor="w").pack(fill="x", padx=10, pady=(0, 5))
        self.message_text = ctk.CTkTextbox(sender_frame, height=120)
        self.message_text.pack(fill="both", expand=True, padx=10, pady=(0, 5))
        self.message_text.insert("1.0", "Hello, this is a secret message!")

        # Encrypt button
        encrypt_btn = ctk.CTkButton(
            sender_frame,
            text="Encrypt and Sign",
            command=self.encrypt_message
        )
        encrypt_btn.pack(pady=10)

        # Encrypted output
        ctk.CTkLabel(sender_frame, text="Encrypted Packet (JSON):", anchor="w").pack(fill="x", padx=10, pady=(0, 5))
        self.encrypted_text = ctk.CTkTextbox(sender_frame, height=180)
        self.encrypted_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        sender_frame.grid_rowconfigure(2, weight=1)

        # Receiver section
        receiver_frame = ctk.CTkFrame(scroll_frame)
        receiver_frame.pack(fill="both", expand=True)

        ctk.CTkLabel(receiver_frame, text="Receiver - Verify & Decrypt", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        # Decrypt button
        decrypt_btn = ctk.CTkButton(
            receiver_frame,
            text="Verify and Decrypt",
            command=self.decrypt_message
        )
        decrypt_btn.pack(pady=10)

        # Decrypted output
        ctk.CTkLabel(receiver_frame, text="Decrypted Message:", anchor="w").pack(fill="x", padx=10, pady=(0, 5))
        self.decrypted_text = ctk.CTkTextbox(receiver_frame, height=180)
        self.decrypted_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def setup_signature_tab(self):
        """Setup digital signature tab"""
        tab = self.tabview.tab("Digital Signature")

        # Use a scrollable frame for the entire tab content
        scroll_frame = ctk.CTkScrollableFrame(tab)
        scroll_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Sign section
        sign_frame = ctk.CTkFrame(scroll_frame)
        sign_frame.pack(fill="both", expand=True, pady=(0, 15))

        ctk.CTkLabel(sign_frame, text="Sign Message", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        ctk.CTkLabel(sign_frame, text="Message to sign:", anchor="w").pack(fill="x", padx=10, pady=(0, 5))
        self.sign_message_text = ctk.CTkTextbox(sign_frame, height=120)
        self.sign_message_text.pack(fill="both", expand=True, padx=10, pady=(0, 5))
        self.sign_message_text.insert("1.0", "This message needs to be signed!")

        sign_btn = ctk.CTkButton(sign_frame, text="Sign", command=self.sign_message)
        sign_btn.pack(pady=10)

        ctk.CTkLabel(sign_frame, text="Signature (hex):", anchor="w").pack(fill="x", padx=10, pady=(0, 5))
        self.signature_text = ctk.CTkTextbox(sign_frame, height=100)
        self.signature_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        sign_frame.grid_rowconfigure(2, weight=1)

        # Verify section
        verify_frame = ctk.CTkFrame(scroll_frame)
        verify_frame.pack(fill="x")

        ctk.CTkLabel(verify_frame, text="Verify Signature", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        verify_btn = ctk.CTkButton(verify_frame, text="Verify", command=self.verify_signature)
        verify_btn.pack(pady=10)

        self.verify_result_label = ctk.CTkLabel(verify_frame, text="Not verified", text_color="gray")
        self.verify_result_label.pack(pady=(0, 10))

    def setup_help_tab(self):
        """Setup help tab"""
        tab = self.tabview.tab("Help")

        # Scrollable frame for help content
        scroll_frame = ctk.CTkScrollableFrame(tab, label_text="AuraCrypt Help")
        scroll_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Overview section
        overview_label = ctk.CTkLabel(
            scroll_frame,
            text="Overview",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        overview_label.pack(anchor="w", pady=(10, 5))

        overview_text = ctk.CTkTextbox(scroll_frame, height=120)
        overview_text.pack(fill="x", padx=5, pady=5)
        overview_text.insert("1.0",
            "AuraCrypt is a modern hybrid encryption system that combines:\n"
            "• ECDH: Elliptic Curve Diffie-Hellman key exchange\n"
            "• ECDSA: Elliptic Curve Digital Signatures\n"
            "• AES-GCM: Authenticated symmetric encryption\n"
            "• HKDF: Key derivation from shared secrets\n\n"
            "This provides secure, authenticated, and forward-secret communication."
        )
        overview_text.configure(state="disabled")

        # Features section
        features_label = ctk.CTkLabel(
            scroll_frame,
            text="Security Features",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        features_label.pack(anchor="w", pady=(10, 5))

        features_text = ctk.CTkTextbox(scroll_frame, height=150)
        features_text.pack(fill="x", padx=5, pady=5)
        features_text.insert("1.0",
            "1. Forward Secrecy: Each message uses a new ephemeral key\n"
            "   - Compromise of long-term keys doesn't reveal past messages\n\n"
            "2. Authentication: ECDSA signatures verify sender identity\n"
            "   - Prevents message tampering and spoofing\n\n"
            "3. Authenticated Encryption: AES-GCM provides integrity\n"
            "   - Decrypting incorrect data is detected\n\n"
            "4. Strong Security: Uses secp256r1 (NIST P-256) curve\n"
            "   - 128-bit security level, widely vetted"
        )
        features_text.configure(state="disabled")

        # Usage section
        usage_label = ctk.CTkLabel(
            scroll_frame,
            text="How to Use",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        usage_label.pack(anchor="w", pady=(10, 5))

        usage_text = ctk.CTkTextbox(scroll_frame, height=200)
        usage_text.pack(fill="x", padx=5, pady=5)
        usage_text.insert("1.0",
            "Step-by-Step Guide:\n\n"
            "1. Key Management Tab:\n"
            "   • Generate 'Signing' keys for digital signatures\n"
            "   • Generate 'Ephemeral' keys for session encryption\n"
            "   • Export your public keys and share securely\n\n"
            "2. Encryption Tab:\n"
            "   • Enter your message in the Sender section\n"
            "   • Click 'Encrypt and Sign' to create secure packet\n"
            "   • Share the JSON packet with the recipient\n"
            "   • Recipient clicks 'Verify and Decrypt'\n\n"
            "3. Digital Signature Tab:\n"
            "   • Enter message and click 'Sign' to create signature\n"
            "   • Share message + signature with others\n"
            "   • Others can verify using your public key"
        )
        usage_text.configure(state="disabled")

        # Security Best Practices section
        security_label = ctk.CTkLabel(
            scroll_frame,
            text="Security Best Practices",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        security_label.pack(anchor="w", pady=(10, 5))

        security_text = ctk.CTkTextbox(scroll_frame, height=150)
        security_text.pack(fill="x", padx=5, pady=5)
        security_text.insert("1.0",
            "⚠️ Important Security Notes:\n\n"
            "• NEVER share your private keys\n"
            "  - Only export and share PUBLIC keys\n\n"
            "• Use 'Ephemeral' keys for each new session\n"
            "  - This provides forward secrecy\n\n"
            "• Verify signatures before trusting messages\n"
            "  - Check the green ✓ in the Signature tab\n\n"
            "• Keep your signing key secure\n"
            "  - If compromised, generate a new key pair"
        )
        security_text.configure(state="disabled")

        # Technical Details section
        tech_label = ctk.CTkLabel(
            scroll_frame,
            text="Technical Details",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        tech_label.pack(anchor="w", pady=(10, 5))

        tech_text = ctk.CTkTextbox(scroll_frame, height=200)
        tech_text.pack(fill="both", expand=True, padx=5, pady=5)
        tech_text.insert("1.0",
            "Cryptography Standards:\n"
            "• Curve: secp256r1 (NIST P-256, 256-bit)\n"
            "• Hash: SHA-256 for signatures and KDF\n"
            "• Encryption: AES-256-GCM (256-bit key)\n"
            "• Key Derivation: HKDF with SHA-256\n\n"
            "Packet Structure (JSON):\n"
            "{\n"
            "  'version': '1',\n"
            "  'sender_pubkey': 'base64...',\n"
            "  'iv': 'base64...',\n"
            "  'ciphertext': 'base64...',\n"
            "  'tag': 'base64...',\n"
            "  'signature': 'base64...' (optional)\n"
            "}\n\n"
            "This application provides a modern, secure, and user-friendly\n"
            "interface for cryptographic operations using elliptic curve\n"
            "cryptography standards."
        )
        tech_text.configure(state="disabled")

    def generate_keypair(self):
        """Generate a new key pair"""
        try:
            key_type = self.key_type_var.get()

            if key_type == "Signing":
                priv, pub = self.protocol.generate_signing_keypair()
                self.signing_keypair = (priv, pub)
            else:
                priv, pub = self.protocol.generate_session_keypair()
                self.session_keypair = (priv, pub)

            # Display keys
            pub_bytes = self.ecdh.serialize_public_key(pub)
            self.pubkey_text.delete("1.0", "end")
            self.pubkey_text.insert("1.0", pub_bytes.hex())

            # Display private key (hidden by default)
            self.privkey_text.delete(0, "end")
            self.privkey_text.insert(0, "Keep this secret!")

            self.update_status(f"Generated {key_type} key pair")

        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate keys: {str(e)}")

    def toggle_private_key(self):
        """Toggle private key visibility"""
        current = self.privkey_text.cget("show")
        if current == "*":
            self.privkey_text.configure(show="")
            self.show_privkey_btn.configure(text="Hide Private Key")
            # Show actual private key
            if self.signing_keypair and self.key_type_var.get() == "Signing":
                priv_bytes = self.ecdh.serialize_private_key(self.signing_keypair[0])
                self.privkey_text.delete(0, "end")
                self.privkey_text.insert(0, priv_bytes.decode())
        else:
            self.privkey_text.configure(show="*")
            self.show_privkey_btn.configure(text="Show Private Key")
            self.privkey_text.delete(0, "end")
            self.privkey_text.insert(0, "Keep this secret!")

    def encrypt_message(self):
        """Encrypt and sign a message"""
        try:
            message = self.message_text.get("1.0", "end").strip().encode()

            if not self.session_keypair:
                messagebox.showwarning("Warning", "Generate an ephemeral key pair first!")
                return

            # For demo, use the same key as recipient (in practice, exchange keys)
            recipient_pub = self.ecdh.serialize_public_key(self.session_keypair[1])

            packet = self.protocol.encrypt_and_sign(message, recipient_pub)

            # Display encrypted packet
            packet_json = self.protocol.packet_to_json(packet)
            self.encrypted_text.delete("1.0", "end")
            self.encrypted_text.insert("1.0", packet_json)

            self.update_status("Message encrypted and signed")

        except Exception as e:
            messagebox.showerror("Error", f"Encryption failed: {str(e)}")

    def decrypt_message(self):
        """Verify and decrypt a message"""
        try:
            packet_json = self.encrypted_text.get("1.0", "end").strip()
            packet = self.protocol.packet_from_json(packet_json)

            plaintext = self.protocol.verify_and_decrypt(packet)

            # Display decrypted message
            self.decrypted_text.delete("1.0", "end")
            self.decrypted_text.insert("1.0", plaintext.decode())

            self.update_status("Message verified and decrypted")

        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {str(e)}")

    def sign_message(self):
        """Sign a message"""
        try:
            if not self.signing_keypair:
                messagebox.showwarning("Warning", "Generate a signing key pair first!")
                return

            message = self.sign_message_text.get("1.0", "end").strip().encode()
            signature = self.protocol.ecdsa.sign(message, self.signing_keypair[0])

            # Display signature
            self.signature_text.delete("1.0", "end")
            self.signature_text.insert("1.0", signature.hex())

            self.update_status("Message signed")

        except Exception as e:
            messagebox.showerror("Error", f"Signing failed: {str(e)}")

    def verify_signature(self):
        """Verify a signature"""
        try:
            if not self.signing_keypair:
                messagebox.showwarning("Warning", "No public key for verification!")
                return

            message = self.sign_message_text.get("1.0", "end").strip().encode()
            signature_hex = self.signature_text.get("1.0", "end").strip()
            signature = bytes.fromhex(signature_hex)

            is_valid = self.protocol.ecdsa.verify(message, signature, self.signing_keypair[1])

            if is_valid:
                self.verify_result_label.configure(text="✓ Signature Valid", text_color="#00ff00")
                self.update_status("Signature verification: Valid")
            else:
                self.verify_result_label.configure(text="✗ Signature Invalid", text_color="#ff0000")
                self.update_status("Signature verification: Invalid")

        except Exception as e:
            messagebox.showerror("Error", f"Verification failed: {str(e)}")

    def update_status(self, message: str) -> None:
        """Update status bar"""
        self.status_label.configure(text=message)


def main():
    """Run the application"""
    app = AuraCryptApp()
    app.mainloop()


if __name__ == "__main__":
    main()
