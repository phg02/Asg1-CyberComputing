#!/usr/bin/env python3
"""
Cryptography Algorithm Benchmarking Suite
Main CLI application for running performance comparisons
"""

import argparse
import sys
from crypto_benchmarks import BenchmarkRunner


def parse_arguments():
    """Parse command-line arguments"""
    parser = argparse.ArgumentParser(
        description="Benchmark cryptographic algorithms for performance comparison",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --all                    # Run all benchmarks
  %(prog)s --hash                   # Run only hash benchmarks
  %(prog)s --symmetric              # Run only symmetric encryption benchmarks
  %(prog)s --asymmetric             # Run only asymmetric encryption benchmarks
  %(prog)s --all --size 1024        # Run all benchmarks with 1MB test data
  %(prog)s --all --export results.json  # Export results to JSON file
        """
    )

    # Benchmark selection
    bench_group = parser.add_argument_group('benchmark selection')
    bench_group.add_argument(
        '--all',
        action='store_true',
        help='Run all available benchmarks'
    )
    bench_group.add_argument(
        '--hash',
        action='store_true',
        help='Run hash algorithm benchmarks (SHA-256, SHA-512, BLAKE3)'
    )
    bench_group.add_argument(
        '--symmetric',
        action='store_true',
        help='Run symmetric encryption benchmarks (AES-256-GCM, ChaCha20-Poly1305, 3DES)'
    )
    bench_group.add_argument(
        '--asymmetric',
        action='store_true',
        help='Run asymmetric encryption benchmarks (RSA-2048, Ed25519, ElGamal)'
    )

    # Configuration options
    config_group = parser.add_argument_group('configuration')
    config_group.add_argument(
        '--size',
        type=int,
        default=100,
        metavar='KB',
        help='Test data size in kilobytes (default: 100KB)'
    )
    config_group.add_argument(
        '--export',
        type=str,
        metavar='FILE',
        help='Export results to JSON file'
    )
    config_group.add_argument(
        '--summary',
        action='store_true',
        help='Show performance comparison summary'
    )

    return parser.parse_args()


def print_banner():
    """Print application banner"""
    banner = """
╔════════════════════════════════════════════════════════════════════════════╗
║                   Cryptography Benchmarking Suite v2.0                     ║
║                     Performance Analysis & Comparison                      ║
╚════════════════════════════════════════════════════════════════════════════╝
    """
    print(banner)


def main():
    """Main application entry point"""
    args = parse_arguments()

    # If no benchmark type specified, show help
    if not any([args.all, args.hash, args.symmetric, args.asymmetric]):
        print("Error: Please specify at least one benchmark type to run.")
        print("Use --help for usage information.\n")
        print("Quick start: python main.py --all")
        return 1

    print_banner()

    # Initialize benchmark runner
    print(f"Initializing benchmark runner with {args.size}KB test data...")
    runner = BenchmarkRunner(data_size_kb=args.size)

    # Run selected benchmarks
    try:
        if args.all:
            runner.run_all_benchmarks()
        else:
            if args.hash:
                runner.run_hash_benchmarks()
            if args.symmetric:
                runner.run_symmetric_benchmarks()
            if args.asymmetric:
                runner.run_asymmetric_benchmarks()

        # Display results
        if args.hash and not args.symmetric and not args.asymmetric:
            runner.display_results(category='hashing')
        elif args.symmetric and not args.hash and not args.asymmetric:
            runner.display_results(category='symmetric_encryption')
        elif args.asymmetric and not args.hash and not args.symmetric:
            runner.display_results(category='asymmetric_encryption')
        else:
            # Show all results grouped by category
            runner.display_results(category='hashing')
            runner.display_results(category='symmetric_encryption')
            runner.display_results(category='asymmetric_encryption')

        # Show summary if requested
        if args.summary or args.all:
            runner.display_comparison_summary()

        # Export results if requested
        if args.export:
            runner.export_results_json(args.export)

        print("\n" + "="*80)
        print("Benchmarking completed successfully!")
        print("="*80 + "\n")

        # Show fastest algorithms
        if runner.results:
            fastest_overall = runner.get_fastest_algorithm()
            print(f"⚡ Fastest overall: {fastest_overall.algorithm_name} "
                  f"({fastest_overall.execution_time_ms:.4f}ms)\n")

        return 0

    except KeyboardInterrupt:
        print("\n\nBenchmarking interrupted by user.")
        return 130
    except Exception as e:
        print(f"\n\nError during benchmarking: {str(e)}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
