"""
Hash algorithm implementations for benchmarking
Supports: SHA-256, SHA-512, BLAKE3
"""

import hashlib
from typing import Any
from .base import CryptoAlgorithm

try:
    import blake3
    BLAKE3_AVAILABLE = True
except ImportError:
    BLAKE3_AVAILABLE = False


class HashAlgorithm(CryptoAlgorithm):
    """Base class for hash function benchmarking"""

    def __init__(self, name: str, hash_function):
        super().__init__(name)
        self.hash_function = hash_function
        self.digest = None

    def setup(self) -> None:
        """Initialize hash state"""
        self.digest = None

    def execute_operation(self, data: bytes) -> bytes:
        """Compute hash digest"""
        self.digest = self.hash_function(data)
        return self.digest

    def get_metadata(self):
        """Return hash-specific metadata"""
        return {
            'digest_size': len(self.digest) if self.digest else 0,
            'category': 'hashing'
        }


class SHA256Hash(HashAlgorithm):
    """SHA-256 hash algorithm"""

    def __init__(self):
        super().__init__("SHA-256", self._compute_hash)

    @staticmethod
    def _compute_hash(data: bytes) -> bytes:
        """Compute SHA-256 digest"""
        hasher = hashlib.sha256()
        hasher.update(data)
        return hasher.digest()


class SHA512Hash(HashAlgorithm):
    """SHA-512 hash algorithm"""

    def __init__(self):
        super().__init__("SHA-512", self._compute_hash)

    @staticmethod
    def _compute_hash(data: bytes) -> bytes:
        """Compute SHA-512 digest"""
        hasher = hashlib.sha512()
        hasher.update(data)
        return hasher.digest()


class BLAKE3Hash(HashAlgorithm):
    """BLAKE3 hash algorithm"""

    def __init__(self):
        if not BLAKE3_AVAILABLE:
            raise ImportError("blake3 library not available. Install with: pip install blake3")
        super().__init__("BLAKE3", self._compute_hash)

    @staticmethod
    def _compute_hash(data: bytes) -> bytes:
        """Compute BLAKE3 digest"""
        return blake3.blake3(data).digest()


def get_available_hash_algorithms():
    """Return list of available hash algorithm instances"""
    algorithms = [
        SHA256Hash(),
        SHA512Hash(),
    ]

    if BLAKE3_AVAILABLE:
        algorithms.append(BLAKE3Hash())

    return algorithms
