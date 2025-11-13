"""
Symmetric encryption algorithm implementations for benchmarking
Supports: AES-256-GCM, ChaCha20-Poly1305, 3DES
"""

import os
from typing import Tuple, Any
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from .base import CryptoAlgorithm


class SymmetricAlgorithm(CryptoAlgorithm):
    """Base class for symmetric encryption benchmarking"""

    def __init__(self, name: str, key_size: int):
        super().__init__(name)
        self.key_size = key_size
        self.key = None
        self.cipher = None
        self.ciphertext = None
        self.plaintext = None

    def setup(self) -> None:
        """Generate random key for encryption"""
        self.key = os.urandom(self.key_size)
        self.ciphertext = None
        self.plaintext = None

    def execute_operation(self, data: bytes) -> Tuple[bytes, bytes]:
        """
        Execute encryption followed by decryption
        Returns: (ciphertext, decrypted_plaintext)
        """
        ciphertext = self.encrypt(data)
        plaintext = self.decrypt(ciphertext)

        # Verify correctness
        if plaintext != data:
            raise ValueError(f"{self.name}: Decryption failed - data mismatch")

        return ciphertext, plaintext

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt data - to be implemented by subclasses"""
        raise NotImplementedError

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt data - to be implemented by subclasses"""
        raise NotImplementedError

    def get_metadata(self):
        """Return encryption-specific metadata"""
        return {
            'key_size_bits': self.key_size * 8,
            'ciphertext_size': len(self.ciphertext) if self.ciphertext else 0,
            'category': 'symmetric_encryption'
        }


class AES256GCM(SymmetricAlgorithm):
    """AES-256 in GCM (Galois/Counter Mode) - authenticated encryption"""

    def __init__(self):
        super().__init__("AES-256-GCM", 32)  # 256 bits = 32 bytes
        self.nonce = None
        self.tag = None

    def setup(self) -> None:
        """Generate random key and nonce"""
        super().setup()
        self.nonce = os.urandom(12)  # 96-bit nonce recommended for GCM
        self.tag = None

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt using AES-256-GCM"""
        cipher = Cipher(
            algorithms.AES(self.key),
            modes.GCM(self.nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        self.tag = encryptor.tag
        self.ciphertext = ciphertext
        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt using AES-256-GCM"""
        cipher = Cipher(
            algorithms.AES(self.key),
            modes.GCM(self.nonce, self.tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        self.plaintext = plaintext
        return plaintext

    def get_metadata(self):
        """Return AES-GCM specific metadata"""
        meta = super().get_metadata()
        meta['mode'] = 'GCM'
        meta['authenticated'] = True
        meta['nonce_size_bits'] = 96
        return meta


class ChaCha20Poly1305Cipher(SymmetricAlgorithm):
    """ChaCha20-Poly1305 authenticated encryption"""

    def __init__(self):
        super().__init__("ChaCha20-Poly1305", 32)  # 256 bits = 32 bytes
        self.nonce = None
        self.tag = None

    def setup(self) -> None:
        """Generate random key and nonce"""
        super().setup()
        self.nonce = os.urandom(12)  # 96-bit nonce for ChaCha20-Poly1305 AEAD
        self.tag = None

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt using ChaCha20-Poly1305"""
        cipher = Cipher(
            algorithms.ChaCha20(self.key, self.nonce),
            mode=None,
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        self.ciphertext = ciphertext

        # For Poly1305 authentication, we use AEAD construction
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        aead = ChaCha20Poly1305(self.key)
        authenticated_ciphertext = aead.encrypt(self.nonce, plaintext, None)

        self.ciphertext = authenticated_ciphertext
        return authenticated_ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt using ChaCha20-Poly1305"""
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        aead = ChaCha20Poly1305(self.key)
        plaintext = aead.decrypt(self.nonce, ciphertext, None)
        self.plaintext = plaintext
        return plaintext

    def get_metadata(self):
        """Return ChaCha20-Poly1305 specific metadata"""
        meta = super().get_metadata()
        meta['authenticated'] = True
        meta['nonce_size_bits'] = 96
        return meta


class TripleDES(SymmetricAlgorithm):
    """3DES (Triple DES) encryption in CBC mode"""

    def __init__(self):
        super().__init__("3DES", 24)  # 192 bits = 24 bytes
        self.iv = None

    def setup(self) -> None:
        """Generate random key and IV"""
        super().setup()
        self.iv = os.urandom(8)  # 64-bit IV for DES block size

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt using 3DES in CBC mode"""
        # Pad plaintext to block size (8 bytes for DES)
        padding_length = 8 - (len(plaintext) % 8)
        padded_plaintext = plaintext + bytes([padding_length] * padding_length)

        cipher = Cipher(
            algorithms.TripleDES(self.key),
            modes.CBC(self.iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
        self.ciphertext = ciphertext
        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt using 3DES in CBC mode"""
        cipher = Cipher(
            algorithms.TripleDES(self.key),
            modes.CBC(self.iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove padding
        padding_length = padded_plaintext[-1]
        plaintext = padded_plaintext[:-padding_length]
        self.plaintext = plaintext
        return plaintext

    def get_metadata(self):
        """Return 3DES specific metadata"""
        meta = super().get_metadata()
        meta['mode'] = 'CBC'
        meta['block_size_bits'] = 64
        meta['authenticated'] = False
        return meta


def get_available_symmetric_algorithms():
    """Return list of available symmetric encryption algorithm instances"""
    return [
        AES256GCM(),
        ChaCha20Poly1305Cipher(),
        TripleDES(),
    ]
