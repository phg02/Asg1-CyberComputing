# Cryptography Algorithm Benchmarking Suite

A comprehensive performance benchmarking framework for comparing various cryptographic algorithms across different categories.

## Supported Algorithms

### Hash Functions
- **SHA-256**: Secure Hash Algorithm 256-bit
- **SHA-512**: Secure Hash Algorithm 512-bit
- **BLAKE3**: Modern cryptographic hash function

### Symmetric Encryption
- **AES-256-GCM**: Advanced Encryption Standard with Galois/Counter Mode (authenticated)
- **ChaCha20-Poly1305**: Stream cipher with authentication
- **3DES**: Triple Data Encryption Standard in CBC mode

### Asymmetric Encryption
- **RSA-2048**: Rivest-Shamir-Adleman 2048-bit key
- **Ed25519**: Edwards-curve Digital Signature Algorithm
- **ElGamal**: ElGamal encryption scheme

## Installation

1. Clone the repository
2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Run All Benchmarks
```bash
python main.py --all
```

### Run Specific Benchmark Categories
```bash
# Hash algorithms only
python main.py --hash

# Symmetric encryption only
python main.py --symmetric

# Asymmetric encryption only
python main.py --asymmetric
```

### Advanced Options
```bash
# Run with custom data size (1MB)
python main.py --all --size 1024

# Export results to JSON
python main.py --all --export results.json

# Show performance comparison summary
python main.py --all --summary
```

### Help
```bash
python main.py --help
```

## Architecture

The project follows a modular, object-oriented design:

```
crypto_benchmarks/
├── __init__.py              # Package initialization
├── base.py                  # Abstract base classes and performance monitoring
├── hash_algorithms.py       # Hash function implementations
├── symmetric_algorithms.py  # Symmetric encryption implementations
├── asymmetric_algorithms.py # Asymmetric encryption implementations
└── benchmark_runner.py      # Benchmarking orchestration and reporting
```

## Output

The benchmarking suite provides:
- **Execution time** in milliseconds
- **Memory usage** in kilobytes
- **Throughput** in megabytes per second (where applicable)
- **Comparative rankings** across algorithm categories
- **JSON export** for further analysis

## Performance Metrics

Each benchmark measures:
1. **Time complexity**: Execution time for operations
2. **Space complexity**: Peak memory consumption
3. **Throughput**: Data processing rate
4. **Algorithm-specific metadata**: Key sizes, modes, padding schemes, etc.

## Requirements

- Python 3.8+
- cryptography
- blake3
- pycryptodome
- tabulate

## License

Educational use only.
