from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from scanner.constants import (
    DEFAULT_CF_TLS_PORTS,
    DEFAULT_CONCURRENCY,
    DEFAULT_LONGEVITY_DURATION,
    DEFAULT_STRICT_UPLOAD_MB,
    DEFAULT_STRICT_UPLOAD_TIMEOUT,
    DEFAULT_STRICT_UPLOAD_TOP,
    DEFAULT_TIMEOUT,
    DEFAULT_UPLOAD_URL,
    DEFAULT_URL,
    MAX_DEFAULT_HOSTS,
    app_dir,
    format_host_port,
)


@dataclass
class VlessConfig:
    raw: str = ""
    uuid: str = ""
    host: str = ""
    port: int = 443
    remark: str = ""
    query: Dict[str, str] = field(default_factory=dict)


@dataclass
class ScanResult:
    ip: str
    ok: bool = False
    port: int = 443
    latency_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    status_code: Optional[int] = None
    error: str = ""
    latency_stats: str = ""
    speed_mbps: Optional[float] = None
    speed_error: str = ""
    download_bytes: int = 0
    download_duration: Optional[float] = None
    upload_mbps: Optional[float] = None
    upload_bytes: int = 0
    upload_duration: Optional[float] = None
    upload_error: str = ""
    strict_upload_mbps: Optional[float] = None
    strict_upload_bytes: int = 0
    strict_upload_duration: Optional[float] = None
    strict_upload_ok: Optional[bool] = None
    strict_upload_ratio: Optional[float] = None
    strict_upload_error: str = ""
    recheck_passed: int = 0
    recheck_total: int = 0
    packet_loss: Optional[float] = None
    jitter_ms: Optional[float] = None
    sustained: Optional[bool] = None
    longevity_loss: Optional[float] = None
    colo: Optional[str] = None
    ip_country: Optional[str] = None
    ip_city: Optional[str] = None
    ip_org: Optional[str] = None

    @property
    def speed_bytes(self) -> int:
        return self.download_bytes

    @speed_bytes.setter
    def speed_bytes(self, val: int) -> None:
        self.download_bytes = val

    @property
    def endpoint(self) -> str:
        return format_host_port(self.ip, self.port)


@dataclass(frozen=True)
class TargetSource:
    start: int
    end: int
    version: int
    label: str = ""
    port: Optional[int] = None

    @property
    def size(self) -> int:
        return max(0, self.end - self.start + 1)


@dataclass
class AppSettings:
    vless_raw: str = ""
    ports: List[int] = field(default_factory=lambda: list(DEFAULT_CF_TLS_PORTS))
    workers: int = DEFAULT_CONCURRENCY
    timeout: int = DEFAULT_TIMEOUT
    tcp_prefilter: bool = True
    test_url: str = DEFAULT_URL
    max_targets: int = MAX_DEFAULT_HOSTS
    output_dir: Path = field(default_factory=lambda: app_dir() / "results")
    post_scan_mode: str = "full"  # full, stability, speed, longevity, upload_check, none
    top_targets: int = 30
    ping_samples: int = 8
    longevity_test: bool = True
    longevity_duration: int = DEFAULT_LONGEVITY_DURATION
    download_mb: int = 3
    upload_mb: int = 1
    speed_duration: int = 5
    speed_workers: int = 6
    strict_upload_mb: int = DEFAULT_STRICT_UPLOAD_MB
    strict_upload_top: int = DEFAULT_STRICT_UPLOAD_TOP
    strict_upload_timeout: int = DEFAULT_STRICT_UPLOAD_TIMEOUT
    strict_upload_url: str = DEFAULT_UPLOAD_URL
    strict_upload_baseline: bool = True
    strict_upload_in_full: bool = False


@dataclass
class SmartRecommendation:
    category: str
    icon: str
    result: ScanResult
    reason: str
    vless_link: str = ""


class NavigationBack(Exception):
    """Raised internally when the user asks to step back in the TUI."""
    pass


class NavigationExit(Exception):
    """Raised internally when the user asks to exit from the TUI."""
    pass


class ScanInterrupted(Exception):
    """Raised when Ctrl+C interrupts a scan-like stage after partial results exist."""

    def __init__(self, results: List[Any], stage: str = "scan") -> None:
        super().__init__(f"Interrupted during {stage}")
        self.results = results
        self.stage = stage
