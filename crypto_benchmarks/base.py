"""
Base classes and data structures for cryptography benchmarking
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, Dict, Any
import time
import tracemalloc


@dataclass
class BenchmarkResult:
    """Container for benchmark metrics"""
    algorithm_name: str
    operation_type: str
    execution_time_ms: float
    memory_usage_kb: float
    throughput_mbps: Optional[float] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary format"""
        return {
            'algorithm': self.algorithm_name,
            'operation': self.operation_type,
            'time_ms': round(self.execution_time_ms, 6),
            'memory_kb': round(self.memory_usage_kb, 2),
            'throughput_mbps': round(self.throughput_mbps, 2) if self.throughput_mbps else None,
            'metadata': self.metadata
        }

    def __str__(self) -> str:
        """Human-readable string representation"""
        result = f"{self.algorithm_name} ({self.operation_type}): "
        result += f"{self.execution_time_ms:.4f}ms, {self.memory_usage_kb:.2f}KB"
        if self.throughput_mbps:
            result += f", {self.throughput_mbps:.2f}MB/s"
        return result


class PerformanceMonitor:
    """Utility class for measuring performance metrics"""

    def __init__(self):
        self.start_time = None
        self.memory_snapshot = None

    def begin_monitoring(self):
        """Start performance tracking"""
        tracemalloc.start()
        self.memory_snapshot = tracemalloc.take_snapshot()
        self.start_time = time.perf_counter()

    def end_monitoring(self, data_size_bytes: int = 0) -> tuple[float, float, Optional[float]]:
        """
        Stop performance tracking and return metrics
        Returns: (execution_time_ms, memory_kb, throughput_mbps)
        """
        elapsed_time = (time.perf_counter() - self.start_time) * 1000  # Convert to ms

        current_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        memory_kb = peak_mem / 1024

        throughput = None
        if data_size_bytes > 0 and elapsed_time > 0:
            # Calculate throughput in MB/s
            throughput = (data_size_bytes / (1024 * 1024)) / (elapsed_time / 1000)

        return elapsed_time, memory_kb, throughput


class CryptoAlgorithm(ABC):
    """Abstract base class for all cryptographic algorithms"""

    def __init__(self, name: str):
        self.name = name
        self.monitor = PerformanceMonitor()

    @abstractmethod
    def setup(self) -> None:
        """Initialize algorithm-specific parameters"""
        pass

    @abstractmethod
    def execute_operation(self, data: bytes) -> Any:
        """Execute the primary cryptographic operation"""
        pass

    def benchmark(self, data: bytes, operation_name: str = "operation") -> BenchmarkResult:
        """
        Perform a benchmarked execution of the algorithm
        """
        self.setup()
        self.monitor.begin_monitoring()

        try:
            result = self.execute_operation(data)
            time_ms, memory_kb, throughput = self.monitor.end_monitoring(len(data))

            return BenchmarkResult(
                algorithm_name=self.name,
                operation_type=operation_name,
                execution_time_ms=time_ms,
                memory_usage_kb=memory_kb,
                throughput_mbps=throughput,
                metadata=self.get_metadata()
            )
        except Exception as e:
            # Ensure cleanup even on failure
            tracemalloc.stop() if tracemalloc.is_tracing() else None
            raise RuntimeError(f"Benchmark failed for {self.name}: {str(e)}")

    def get_metadata(self) -> Dict[str, Any]:
        """Return algorithm-specific metadata"""
        return {}
