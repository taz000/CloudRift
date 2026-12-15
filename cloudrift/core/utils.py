"""CloudRift utility functions for pagination, retries, rate limiting, and config."""

from __future__ import annotations

import functools
import importlib
import ipaddress
import logging
import random
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Generator, TypeVar

import yaml

logger = logging.getLogger(__name__)

T = TypeVar("T")


# ---------------------------------------------------------------------------
# AWS pagination helper
# ---------------------------------------------------------------------------

def paginate(client: Any, method: str, key: str, **kwargs: Any) -> list[Any]:
    """Generic AWS API paginator that collects all pages into a single list.

    Works with any boto3 client method that supports pagination via
    NextToken / Marker patterns.

    Args:
        client: A boto3 service client.
        method: Name of the client method to call (e.g. 'describe_instances').
        key: Response key that holds the results list (e.g. 'Reservations').
        **kwargs: Additional keyword arguments passed to the API call.

    Returns:
        Flattened list of all results across all pages.
    """
    results: list[Any] = []
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        items = page.get(key, [])
        if isinstance(items, list):
            results.extend(items)
        else:
            results.append(items)
    return results


# ---------------------------------------------------------------------------
# Retry with exponential backoff
# ---------------------------------------------------------------------------

def retry_with_backoff(
    func: Callable[..., T] | None = None,
    *,
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    retryable_exceptions: tuple[type[BaseException], ...] = (Exception,),
) -> Any:
    """Retry decorator with exponential backoff and jitter.

    Can be used as a decorator with or without arguments::

        @retry_with_backoff
        def my_func(): ...

        @retry_with_backoff(max_retries=5, base_delay=2.0)
        def my_func(): ...

    Args:
        func: The function to wrap (when used without parentheses).
        max_retries: Maximum number of retry attempts.
        base_delay: Base delay in seconds for the first retry.
        max_delay: Maximum delay cap in seconds.
        retryable_exceptions: Tuple of exception types that trigger a retry.

    Returns:
        Decorated function with retry logic.
    """
    def decorator(fn: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            last_exception: BaseException | None = None
            for attempt in range(max_retries + 1):
                try:
                    return fn(*args, **kwargs)
                except retryable_exceptions as exc:
                    last_exception = exc
                    if attempt == max_retries:
                        break
                    delay = min(base_delay * (2 ** attempt), max_delay)
                    jitter = random.uniform(0, delay * 0.5)  # noqa: S311
                    total_delay = delay + jitter
                    logger.warning(
                        "Attempt %d/%d for %s failed: %s. Retrying in %.1fs",
                        attempt + 1,
                        max_retries + 1,
                        fn.__name__,
                        exc,
                        total_delay,
                    )
                    time.sleep(total_delay)
            raise last_exception  # type: ignore[misc]
        return wrapper

    if func is not None:
        # Used as @retry_with_backoff without parentheses
        return decorator(func)
    return decorator


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

class _RateLimiterState:
    """Thread-safe token bucket rate limiter state."""

    def __init__(self, calls_per_minute: int) -> None:
        self.calls_per_minute = calls_per_minute
        self.interval = 60.0 / calls_per_minute
        self._lock = threading.Lock()
        self._last_call: float = 0.0

    def acquire(self) -> None:
        """Block until the next call is permitted."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self.interval:
                time.sleep(self.interval - elapsed)
            self._last_call = time.monotonic()


_rate_limiters: dict[int, _RateLimiterState] = {}


@contextmanager
def rate_limiter(calls_per_minute: int) -> Generator[None, None, None]:
    """Context manager that enforces a maximum call rate.

    Uses a simple interval-based approach: each entry into the context
    blocks until enough time has passed since the last call.

    Args:
        calls_per_minute: Maximum number of calls allowed per minute.

    Yields:
        None, after waiting the appropriate time.

    Example::

        for item in items:
            with rate_limiter(30):
                client.describe_instance(InstanceId=item)
    """
    if calls_per_minute not in _rate_limiters:
        _rate_limiters[calls_per_minute] = _RateLimiterState(calls_per_minute)
    state = _rate_limiters[calls_per_minute]
    state.acquire()
    yield


def rate_limit(calls_per_minute: int) -> Callable:
    """Decorator that rate-limits a function to N calls per minute.

    Args:
        calls_per_minute: Maximum invocations per minute.

    Returns:
        Decorator function.
    """
    state = _RateLimiterState(calls_per_minute)

    def decorator(fn: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            state.acquire()
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Datetime formatting
# ---------------------------------------------------------------------------

def format_datetime(dt: datetime) -> str:
    """Format a datetime object to ISO 8601 string.

    If the datetime is naive (no timezone), UTC is assumed.

    Args:
        dt: Datetime to format.

    Returns:
        ISO 8601 formatted string.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


# ---------------------------------------------------------------------------
# Scan ID generation
# ---------------------------------------------------------------------------

def generate_scan_id() -> str:
    """Generate a unique scan identifier.

    Returns:
        A UUID4-based scan ID prefixed with 'scan-'.
    """
    return f"scan-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# Configuration loading
# ---------------------------------------------------------------------------

def load_config(config_path: Path) -> dict:
    """Load configuration from a YAML file.

    Args:
        config_path: Path to the YAML configuration file.

    Returns:
        Parsed configuration dictionary.

    Raises:
        FileNotFoundError: If the config file does not exist.
        yaml.YAMLError: If the YAML is malformed.
    """
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValueError(f"Configuration must be a YAML mapping, got {type(config).__name__}")
    return config


def merge_configs(base: dict, override: dict) -> dict:
    """Deep-merge two configuration dictionaries.

    Values from ``override`` take precedence. Nested dicts are merged
    recursively; all other types are replaced.

    Args:
        base: Base configuration dictionary.
        override: Override configuration dictionary.

    Returns:
        New merged dictionary (inputs are not mutated).
    """
    merged = dict(base)
    for key, value in override.items():
        if (
            key in merged
            and isinstance(merged[key], dict)
            and isinstance(value, dict)
        ):
            merged[key] = merge_configs(merged[key], value)
        else:
            merged[key] = value
    return merged


# ---------------------------------------------------------------------------
# SDK availability check
# ---------------------------------------------------------------------------

def check_sdk_available(provider: str) -> tuple[bool, str]:
    """Check if the SDK for a given cloud provider is importable.

    Args:
        provider: Cloud provider name ('aws', 'azure', 'gcp').

    Returns:
        Tuple of (available, message). If the SDK is available,
        returns (True, version_string). Otherwise (False, error_message).
    """
    sdk_map: dict[str, tuple[str, str]] = {
        "aws": ("boto3", "boto3"),
        "azure": ("azure.identity", "azure-identity"),
        "gcp": ("google.cloud.resourcemanager", "google-cloud-resource-manager"),
    }

    provider_lower = provider.lower()
    if provider_lower not in sdk_map:
        return False, f"Unknown provider '{provider}'. Supported: {', '.join(sdk_map)}"

    module_name, package_name = sdk_map[provider_lower]
    try:
        mod = importlib.import_module(module_name)
        version = getattr(mod, "__version__", "unknown")
        return True, f"{package_name} {version}"
    except ImportError:
        return False, (
            f"SDK '{package_name}' is not installed. "
            f"Install it with: pip install {package_name}"
        )


# ---------------------------------------------------------------------------
# Sensitive value masking
# ---------------------------------------------------------------------------

def mask_sensitive(value: str) -> str:
    """Mask a sensitive string for safe display.

    Shows the first 4 characters followed by asterisks.
    Strings shorter than 4 characters are fully masked.

    Args:
        value: The sensitive string to mask.

    Returns:
        Masked string.
    """
    if len(value) <= 4:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 4)


# ---------------------------------------------------------------------------
# CIDR checks
# ---------------------------------------------------------------------------

def is_public_cidr(cidr: str) -> bool:
    """Check if a CIDR block represents unrestricted public access.

    Args:
        cidr: CIDR notation string (e.g. '0.0.0.0/0', '::/0', '10.0.0.0/8').

    Returns:
        True if the CIDR is 0.0.0.0/0 or ::/0 (fully open to the internet).
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        # 0.0.0.0/0 or ::/0 means "all addresses"
        return network.prefixlen == 0
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Severity display colors (for Rich console output)
# ---------------------------------------------------------------------------

def severity_color(severity: str) -> str:
    """Return a Rich-compatible color string for a severity level.

    Args:
        severity: Severity name (case-insensitive).

    Returns:
        Rich color name suitable for use with rich.console.Console.
    """
    color_map: dict[str, str] = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "dim",
    }
    return color_map.get(severity.upper(), "white")
