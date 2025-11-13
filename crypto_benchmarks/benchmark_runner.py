"""
Unified benchmarking framework for coordinating algorithm tests
"""

import os
from typing import List, Dict, Any
from tabulate import tabulate
from .base import BenchmarkResult, CryptoAlgorithm
from .hash_algorithms import get_available_hash_algorithms
from .symmetric_algorithms import get_available_symmetric_algorithms
from .asymmetric_algorithms import get_available_asymmetric_algorithms


class BenchmarkRunner:
    """Orchestrates and executes benchmarks across multiple algorithms"""

    def __init__(self, data_size_kb: int = 100):
        """
        Initialize benchmark runner

        Args:
            data_size_kb: Size of test data in kilobytes
        """
        self.data_size_kb = data_size_kb
        self.test_data = self._generate_test_data()
        self.results: List[BenchmarkResult] = []

    def _generate_test_data(self) -> bytes:
        """Generate random test data of specified size"""
        size_bytes = self.data_size_kb * 1024
        return os.urandom(size_bytes)

    def run_hash_benchmarks(self) -> List[BenchmarkResult]:
        """Execute benchmarks for all available hash algorithms"""
        print(f"\n{'='*60}")
        print(f"Running Hash Algorithm Benchmarks ({self.data_size_kb} KB data)")
        print(f"{'='*60}")

        algorithms = get_available_hash_algorithms()
        results = []

        for algo in algorithms:
            try:
                print(f"Benchmarking {algo.name}...", end=' ')
                result = algo.benchmark(self.test_data, "hash")
                results.append(result)
                print(f"✓ {result.execution_time_ms:.4f}ms")
            except Exception as e:
                print(f"✗ Error: {str(e)}")

        self.results.extend(results)
        return results

    def run_symmetric_benchmarks(self) -> List[BenchmarkResult]:
        """Execute benchmarks for all available symmetric encryption algorithms"""
        print(f"\n{'='*60}")
        print(f"Running Symmetric Encryption Benchmarks ({self.data_size_kb} KB data)")
        print(f"{'='*60}")

        algorithms = get_available_symmetric_algorithms()
        results = []

        for algo in algorithms:
            try:
                print(f"Benchmarking {algo.name}...", end=' ')
                result = algo.benchmark(self.test_data, "encrypt+decrypt")
                results.append(result)
                print(f"✓ {result.execution_time_ms:.4f}ms")
            except Exception as e:
                print(f"✗ Error: {str(e)}")

        self.results.extend(results)
        return results

    def run_asymmetric_benchmarks(self) -> List[BenchmarkResult]:
        """Execute benchmarks for all available asymmetric encryption algorithms"""
        print(f"\n{'='*60}")
        print(f"Running Asymmetric Encryption Benchmarks")
        print(f"{'='*60}")

        algorithms = get_available_asymmetric_algorithms()
        results = []

        # Use smaller data for asymmetric algorithms (they have size limits)
        small_data = self.test_data[:128]

        for algo in algorithms:
            try:
                print(f"Benchmarking {algo.name}...", end=' ')
                operation_name = "sign+verify" if "Ed25519" in algo.name else "encrypt+decrypt"
                result = algo.benchmark(small_data, operation_name)
                results.append(result)
                print(f"✓ {result.execution_time_ms:.4f}ms")
            except Exception as e:
                print(f"✗ Error: {str(e)}")

        self.results.extend(results)
        return results

    def run_all_benchmarks(self) -> List[BenchmarkResult]:
        """Execute all available benchmarks"""
        self.results = []

        self.run_hash_benchmarks()
        self.run_symmetric_benchmarks()
        self.run_asymmetric_benchmarks()

        return self.results

    def display_results(self, category: str = None):
        """
        Display benchmark results in a formatted table

        Args:
            category: Filter results by category (hashing, symmetric_encryption, asymmetric_encryption)
        """
        if not self.results:
            print("\nNo benchmark results available. Run benchmarks first.")
            return

        # Filter results if category specified
        filtered_results = self.results
        if category:
            filtered_results = [
                r for r in self.results
                if r.metadata.get('category') == category
            ]

        if not filtered_results:
            print(f"\nNo results found for category: {category}")
            return

        # Prepare table data
        headers = ["Algorithm", "Operation", "Time (ms)", "Memory (KB)", "Throughput (MB/s)"]
        table_data = []

        for result in filtered_results:
            throughput = f"{result.throughput_mbps:.2f}" if result.throughput_mbps else "N/A"
            table_data.append([
                result.algorithm_name,
                result.operation_type,
                f"{result.execution_time_ms:.4f}",
                f"{result.memory_usage_kb:.2f}",
                throughput
            ])

        # Display table
        print(f"\n{'='*80}")
        if category:
            category_name = category.replace("_", " ").title()
            title = f"Benchmark Results - {category_name}"
        else:
            title = "Benchmark Results"
        print(f"{title:^80}")
        print(f"{'='*80}")
        print(tabulate(table_data, headers=headers, tablefmt="grid"))
        print()

    def display_comparison_summary(self):
        """Display a comparative summary of results by category"""
        print(f"\n{'='*80}")
        print(f"{'Performance Comparison Summary':^80}")
        print(f"{'='*80}\n")

        categories = {
            'hashing': 'Hash Algorithms',
            'symmetric_encryption': 'Symmetric Encryption',
            'asymmetric_encryption': 'Asymmetric Encryption'
        }

        for cat_key, cat_name in categories.items():
            cat_results = [r for r in self.results if r.metadata.get('category') == cat_key]

            if not cat_results:
                continue

            print(f"\n{cat_name}:")
            print("-" * 40)

            # Sort by execution time
            sorted_results = sorted(cat_results, key=lambda x: x.execution_time_ms)

            for i, result in enumerate(sorted_results, 1):
                rank_symbol = "🥇" if i == 1 else "🥈" if i == 2 else "🥉" if i == 3 else f"{i}."
                print(f"  {rank_symbol} {result.algorithm_name:20s} - {result.execution_time_ms:8.4f}ms")

    def export_results_json(self, filename: str = "benchmark_results.json"):
        """Export results to JSON file"""
        import json

        data = {
            'data_size_kb': self.data_size_kb,
            'results': [r.to_dict() for r in self.results]
        }

        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)

        print(f"\nResults exported to {filename}")

    def get_fastest_algorithm(self, category: str = None) -> BenchmarkResult:
        """Get the fastest algorithm overall or in a specific category"""
        results = self.results
        if category:
            results = [r for r in results if r.metadata.get('category') == category]

        if not results:
            return None

        return min(results, key=lambda x: x.execution_time_ms)
