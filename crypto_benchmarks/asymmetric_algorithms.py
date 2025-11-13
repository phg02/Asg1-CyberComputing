"""
Asymmetric encryption algorithm implementations for benchmarking
Supports: RSA-2048, Ed25519, ElGamal
"""

import os
from typing import Tuple, Any
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from .base import CryptoAlgorithm

try:
    from Crypto.PublicKey import ElGamal
    from Crypto.Random import get_random_bytes
    from Crypto import Random
    ELGAMAL_AVAILABLE = True
except ImportError:
    ELGAMAL_AVAILABLE = False


class AsymmetricAlgorithm(CryptoAlgorithm):
    """Base class for asymmetric encryption benchmarking"""

    def __init__(self, name: str):
        super().__init__(name)
        self.private_key = None
        self.public_key = None
        self.ciphertext = None
        self.signature = None

    def setup(self) -> None:
        """Generate key pair"""
        self.generate_keypair()
        self.ciphertext = None
        self.signature = None

    def generate_keypair(self) -> None:
        """Generate public/private key pair - to be implemented by subclasses"""
        raise NotImplementedError

    def execute_operation(self, data: bytes) -> Tuple[Any, bytes]:
        """
        Execute encryption/signing followed by decryption/verification
        Returns: (ciphertext/signature, decrypted_data)
        """
        raise NotImplementedError

    def get_metadata(self):
        """Return asymmetric encryption-specific metadata"""
        return {
            'category': 'asymmetric_encryption'
        }


class RSA2048(AsymmetricAlgorithm):
    """RSA-2048 asymmetric encryption"""

    def __init__(self):
        super().__init__("RSA-2048")
        self.key_size = 2048

    def generate_keypair(self) -> None:
        """Generate RSA-2048 key pair"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()

    def execute_operation(self, data: bytes) -> Tuple[bytes, bytes]:
        """
        Encrypt and decrypt data using RSA-OAEP
        Note: RSA can only encrypt data smaller than the key size minus padding
        """
        # Limit data size for RSA (max ~190 bytes for RSA-2048 with OAEP)
        max_size = (self.key_size // 8) - 2 * 32 - 2  # OAEP overhead
        if len(data) > max_size:
            data = data[:max_size]

        # Encryption
        ciphertext = self.public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        self.ciphertext = ciphertext

        # Decryption
        plaintext = self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Verify correctness
        if plaintext != data:
            raise ValueError("RSA: Decryption failed - data mismatch")

        return ciphertext, plaintext

    def get_metadata(self):
        """Return RSA-specific metadata"""
        meta = super().get_metadata()
        meta['key_size_bits'] = self.key_size
        meta['padding'] = 'OAEP'
        meta['hash_algorithm'] = 'SHA-256'
        return meta


class Ed25519Signature(AsymmetricAlgorithm):
    """Ed25519 digital signature (signing/verification)"""

    def __init__(self):
        super().__init__("Ed25519")

    def generate_keypair(self) -> None:
        """Generate Ed25519 key pair"""
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()

    def execute_operation(self, data: bytes) -> Tuple[bytes, bool]:
        """
        Sign and verify data using Ed25519
        Returns: (signature, verification_result)
        """
        # Sign the data
        signature = self.private_key.sign(data)
        self.signature = signature

        # Verify the signature
        try:
            self.public_key.verify(signature, data)
            verification_success = True
        except Exception as e:
            verification_success = False
            raise ValueError(f"Ed25519: Signature verification failed: {e}")

        return signature, verification_success

    def get_metadata(self):
        """Return Ed25519-specific metadata"""
        meta = super().get_metadata()
        meta['key_size_bits'] = 256
        meta['signature_size_bytes'] = 64
        meta['operation_type'] = 'digital_signature'
        return meta


class ElGamalCipher(AsymmetricAlgorithm):
    """ElGamal asymmetric encryption"""

    def __init__(self):
        if not ELGAMAL_AVAILABLE:
            raise ImportError("ElGamal requires pycryptodome. Install with: pip install pycryptodome")
        super().__init__("ElGamal")
        self.key_size = 1024  # Using 1024-bit for faster key generation in benchmarks

    def generate_keypair(self) -> None:
        """Generate ElGamal key pair"""
        # Generate ElGamal key (1024-bit for reasonable benchmark performance)
        self.private_key = ElGamal.generate(self.key_size, Random.new().read)
        self.public_key = self.private_key.publickey()

    def execute_operation(self, data: bytes) -> Tuple[Tuple[int, int], bytes]:
        """
        Encrypt and decrypt data using ElGamal
        Note: ElGamal works with integers, so we convert bytes
        """
        # Convert bytes to integer (limit size to avoid overflow)
        max_bytes = (self.key_size // 8) - 1
        if len(data) > max_bytes:
            data = data[:max_bytes]

        data_int = int.from_bytes(data, byteorder='big')

        # Convert IntegerGMP to int for compatibility
        p_int = int(self.public_key.p)
        g_int = int(self.public_key.g)
        y_int = int(self.public_key.y)
        x_int = int(self.private_key.x)

        # Ensure data is within valid range
        if data_int >= p_int:
            data_int = data_int % (p_int - 1)

        # Manual ElGamal encryption
        # Generate random k
        k = get_random_bytes(32)
        k_int = int.from_bytes(k, byteorder='big') % (p_int - 2) + 1

        # c1 = g^k mod p
        c1 = pow(g_int, k_int, p_int)

        # c2 = m * y^k mod p
        c2 = (data_int * pow(y_int, k_int, p_int)) % p_int

        ciphertext = (c1, c2)
        self.ciphertext = ciphertext

        # Manual ElGamal decryption
        # s = c1^x mod p
        s = pow(c1, x_int, p_int)

        # s_inv = s^(-1) mod p (using Fermat's little theorem: s^(-1) = s^(p-2) mod p)
        s_inv = pow(s, p_int - 2, p_int)

        # m = c2 * s_inv mod p
        plaintext_int = (c2 * s_inv) % p_int

        # Convert back to bytes
        byte_length = max(1, (plaintext_int.bit_length() + 7) // 8)
        plaintext = plaintext_int.to_bytes(byte_length, byteorder='big')

        # Pad to original length if necessary
        if len(plaintext) < len(data):
            plaintext = b'\x00' * (len(data) - len(plaintext)) + plaintext

        # Verify correctness
        if plaintext[:len(data)] != data:
            raise ValueError("ElGamal: Decryption mismatch")

        return ciphertext, plaintext

    def get_metadata(self):
        """Return ElGamal-specific metadata"""
        meta = super().get_metadata()
        meta['key_size_bits'] = self.key_size
        meta['ciphertext_expansion'] = '2x (tuple of two integers)'
        return meta


def get_available_asymmetric_algorithms():
    """Return list of available asymmetric encryption algorithm instances"""
    algorithms = [
        RSA2048(),
        Ed25519Signature(),
    ]

    if ELGAMAL_AVAILABLE:
        algorithms.append(ElGamalCipher())

    return algorithms
