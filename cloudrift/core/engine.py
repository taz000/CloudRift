"""CloudRift scan orchestrator for dispatching and managing cloud security scans."""

from __future__ import annotations

import importlib
import logging
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from cloudrift.core.models import Finding, ScanResult, Severity
from cloudrift.core.rules import RuleEngine
from cloudrift.core.utils import check_sdk_available, generate_scan_id, merge_configs

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Provider scanner protocol
# ---------------------------------------------------------------------------

class ProviderScanner(Protocol):
    """Protocol that all provider scanners must implement."""

    def get_identity(self, profile: str | None = None) -> str:
        """Return the account/project ID for the authenticated identity."""
        ...

    def get_default_regions(self) -> list[str]:
        """Return the default regions to scan for this provider."""
        ...

    def list_services(self) -> list[str]:
        """Return the list of supported service names."""
        ...

    def scan_service(
        self,
        service: str,
        regions: list[str],
        rule_engine: RuleEngine,
        **kwargs: Any,
    ) -> list[Finding]:
        """Scan a single service across specified regions.

        Args:
            service: Service name to scan.
            regions: Regions to scan.
            rule_engine: Rule engine loaded with applicable rules.
            **kwargs: Additional provider-specific options.

        Returns:
            List of findings for the service.
        """
        ...


# ---------------------------------------------------------------------------
# Scan progress callback
# ---------------------------------------------------------------------------

class ScanProgress:
    """Tracks and reports scan progress."""

    def __init__(self, total_tasks: int, callback: Callable[[str, int, int], None] | None = None) -> None:
        self.total = total_tasks
        self.completed = 0
        self.callback = callback

    def update(self, message: str) -> None:
        """Mark one task as completed and invoke the progress callback.

        Args:
            message: Description of the completed task.
        """
        self.completed += 1
        if self.callback:
            self.callback(message, self.completed, self.total)
        logger.info("[%d/%d] %s", self.completed, self.total, message)


# ---------------------------------------------------------------------------
# Scan engine
# ---------------------------------------------------------------------------

# Registry of known provider module paths
_PROVIDER_REGISTRY: dict[str, str] = {
    "aws": "cloudrift.providers.aws.scanner",
    "azure": "cloudrift.providers.azure.scanner",
    "gcp": "cloudrift.providers.gcp.scanner",
}


class ScanEngine:
    """Orchestrates security scans across cloud providers.

    Loads provider scanners, dispatches service scans in parallel,
    applies rules, and collects findings into a consolidated ScanResult.
    """

    def __init__(self, config: dict | None = None) -> None:
        """Initialize the scan engine.

        Args:
            config: Configuration dictionary. Keys include:
                - rules_dir: Path to rules directory (default: ./rules)
                - max_workers: Max threads for parallel scanning (default: 4)
                - stealth_delay_min: Min delay between calls in stealth mode (seconds)
                - stealth_delay_max: Max delay between calls in stealth mode (seconds)
                - providers: Dict of provider-specific config overrides
        """
        self.config = config or {}
        self.rules_dir = Path(self.config.get("rules_dir", "rules"))
        self.max_workers = self.config.get("max_workers", 4)
        self.stealth_delay_min = self.config.get("stealth_delay_min", 1.0)
        self.stealth_delay_max = self.config.get("stealth_delay_max", 5.0)
        self._scanner_cache: dict[str, ProviderScanner] = {}

    def _load_provider_scanner(self, provider: str, profile: str | None = None) -> ProviderScanner:
        """Dynamically load and instantiate a provider scanner module.

        Args:
            provider: Provider name (aws, azure, gcp).
            profile: Optional authentication profile name.

        Returns:
            Instantiated provider scanner.

        Raises:
            RuntimeError: If the provider SDK is missing or the scanner
                module cannot be loaded.
        """
        provider_lower = provider.lower()

        # Check SDK availability first
        available, message = check_sdk_available(provider_lower)
        if not available:
            raise RuntimeError(f"Cannot scan {provider}: {message}")

        # Resolve module path
        module_path = _PROVIDER_REGISTRY.get(provider_lower)
        if module_path is None:
            raise RuntimeError(
                f"Unknown provider '{provider}'. "
                f"Supported: {', '.join(_PROVIDER_REGISTRY)}"
            )

        try:
            module = importlib.import_module(module_path)
        except ImportError as exc:
            raise RuntimeError(
                f"Failed to import scanner module '{module_path}': {exc}"
            ) from exc

        # Convention: each scanner module exposes a Scanner class
        scanner_class = getattr(module, "Scanner", None)
        if scanner_class is None:
            raise RuntimeError(
                f"Scanner module '{module_path}' does not define a 'Scanner' class"
            )

        # Provider-specific config
        provider_config = self.config.get("providers", {}).get(provider_lower, {})
        return scanner_class(profile=profile, config=provider_config)

    def _get_scanner(self, provider: str, profile: str | None = None) -> ProviderScanner:
        """Get or create a cached provider scanner instance.

        Args:
            provider: Provider name.
            profile: Optional auth profile.

        Returns:
            Provider scanner instance.
        """
        cache_key = f"{provider}:{profile or 'default'}"
        if cache_key not in self._scanner_cache:
            self._scanner_cache[cache_key] = self._load_provider_scanner(provider, profile)
        return self._scanner_cache[cache_key]

    def _stealth_delay(self) -> None:
        """Introduce a random delay for stealth mode scanning."""
        delay = random.uniform(self.stealth_delay_min, self.stealth_delay_max)  # noqa: S311
        logger.debug("Stealth mode: sleeping %.1fs", delay)
        time.sleep(delay)

    def _scan_single_service(
        self,
        scanner: ProviderScanner,
        service: str,
        regions: list[str],
        rule_engine: RuleEngine,
        stealth: bool,
    ) -> tuple[str, list[Finding], str | None]:
        """Scan a single service and return findings.

        Args:
            scanner: Provider scanner instance.
            service: Service name to scan.
            regions: Regions to scan.
            rule_engine: Loaded rule engine.
            stealth: Whether to add delays between API calls.

        Returns:
            Tuple of (service_name, findings_list, error_or_none).
        """
        try:
            if stealth:
                self._stealth_delay()

            findings = scanner.scan_service(
                service=service,
                regions=regions,
                rule_engine=rule_engine,
                stealth=stealth,
            )
            return service, findings, None

        except PermissionError as exc:
            error_msg = f"Permission denied scanning {service}: {exc}"
            logger.warning(error_msg)
            return service, [], error_msg

        except Exception as exc:
            error_msg = f"Error scanning {service}: {type(exc).__name__}: {exc}"
            logger.error(error_msg, exc_info=True)
            return service, [], error_msg

    def scan(
        self,
        provider: str,
        profile: str | None = None,
        regions: list[str] | None = None,
        services: list[str] | None = None,
        severity: Severity = Severity.INFO,
        stealth: bool = False,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> ScanResult:
        """Execute a full security scan against a cloud provider.

        Dispatches service scans in parallel using ThreadPoolExecutor,
        applies severity filtering, and collects results into a
        consolidated ScanResult.

        Args:
            provider: Cloud provider to scan (aws, azure, gcp).
            profile: Authentication profile name (e.g. AWS profile).
            regions: Regions to scan. If None, uses provider defaults.
            services: Services to scan. If None, scans all supported services.
            severity: Minimum severity threshold for reported findings.
            stealth: Enable stealth mode (delays between API calls).
            progress_callback: Optional callback(message, completed, total).

        Returns:
            ScanResult with all findings, errors, and metadata.
        """
        scan_id = generate_scan_id()
        start_time = datetime.now(timezone.utc)
        all_findings: list[Finding] = []
        all_errors: list[str] = []

        logger.info(
            "Starting scan %s: provider=%s, stealth=%s, min_severity=%s",
            scan_id, provider, stealth, severity.name,
        )

        # Load provider scanner
        try:
            scanner = self._get_scanner(provider, profile)
        except RuntimeError as exc:
            return ScanResult(
                scan_id=scan_id,
                provider=provider,
                account_id="unknown",
                start_time=start_time,
                end_time=datetime.now(timezone.utc),
                errors=[str(exc)],
                config=self.config,
            )

        # Resolve account identity
        try:
            account_id = scanner.get_identity(profile)
        except Exception as exc:
            return ScanResult(
                scan_id=scan_id,
                provider=provider,
                account_id="unknown",
                start_time=start_time,
                end_time=datetime.now(timezone.utc),
                errors=[f"Authentication failed: {exc}"],
                config=self.config,
            )

        # Resolve regions
        if not regions:
            try:
                regions = scanner.get_default_regions()
            except Exception as exc:
                all_errors.append(f"Failed to get default regions: {exc}")
                regions = []

        # Resolve services
        if not services:
            try:
                available_services = scanner.list_services()
                services = available_services
            except Exception as exc:
                all_errors.append(f"Failed to list services: {exc}")
                services = []

        if not services:
            return ScanResult(
                scan_id=scan_id,
                provider=provider,
                account_id=account_id,
                regions=regions,
                start_time=start_time,
                end_time=datetime.now(timezone.utc),
                errors=all_errors or ["No services available to scan"],
                config=self.config,
            )

        # Load rules
        rule_engine = RuleEngine()
        try:
            rule_engine.load_rules(self.rules_dir, provider)
        except Exception as exc:
            all_errors.append(f"Failed to load rules: {exc}")
            logger.warning("Continuing scan without rules: %s", exc)

        # Progress tracking
        progress = ScanProgress(len(services), progress_callback)

        # Dispatch parallel service scans
        resources_scanned = 0

        # In stealth mode, reduce parallelism to avoid detection
        workers = 1 if stealth else min(self.max_workers, len(services))

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(
                    self._scan_single_service,
                    scanner,
                    service,
                    regions,
                    rule_engine,
                    stealth,
                ): service
                for service in services
            }

            for future in as_completed(futures):
                service_name = futures[future]
                try:
                    svc, findings, error = future.result()
                    if error:
                        all_errors.append(error)
                    all_findings.extend(findings)
                    progress.update(f"Completed {svc}")
                except Exception as exc:
                    error_msg = f"Unexpected error in {service_name}: {exc}"
                    all_errors.append(error_msg)
                    logger.error(error_msg, exc_info=True)
                    progress.update(f"Failed {service_name}")

        # Apply severity filter
        filtered_findings = [f for f in all_findings if f.severity >= severity]

        # Sort findings: critical first, then by service
        filtered_findings.sort(key=lambda f: (-f.severity, f.service, f.title))

        end_time = datetime.now(timezone.utc)

        result = ScanResult(
            scan_id=scan_id,
            provider=provider,
            account_id=account_id,
            regions=regions,
            start_time=start_time,
            end_time=end_time,
            resources_scanned=resources_scanned,
            findings=filtered_findings,
            errors=all_errors,
            config=self.config,
        )

        logger.info(
            "Scan %s completed in %.1fs: %d findings (%d critical, %d high), %d errors",
            scan_id,
            result.duration_seconds or 0,
            len(filtered_findings),
            result.critical_count,
            result.high_count,
            len(all_errors),
        )

        return result
