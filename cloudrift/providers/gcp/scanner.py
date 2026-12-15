"""GCP scan orchestrator - dispatches to service-specific scanners."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import Finding, Severity

logger = logging.getLogger(__name__)

try:
    import google.auth
    import google.auth.credentials
    from google.auth.exceptions import DefaultCredentialsError
    HAS_GCP_AUTH = True
except ImportError:
    HAS_GCP_AUTH = False

try:
    from cloudrift.providers.gcp.iam import IAMScanner
    from cloudrift.providers.gcp.storage import StorageScanner
    from cloudrift.providers.gcp.compute import ComputeScanner
    from cloudrift.providers.gcp.gke import GKEScanner
    from cloudrift.providers.gcp.sql import SQLScanner
    from cloudrift.providers.gcp.network import NetworkScanner
    from cloudrift.providers.gcp.logging import LoggingScanner
    from cloudrift.providers.gcp.kms import KMSScanner
except ImportError as e:
    logger.debug("Some GCP scanner modules unavailable: %s", e)


# Service name -> scanner class mapping
SERVICE_SCANNER_MAP: dict[str, type] = {}


def _build_scanner_map() -> dict[str, type]:
    """Build the scanner map lazily, only including available modules."""
    mapping: dict[str, type] = {}
    scanner_classes = {
        "iam": "IAMScanner",
        "storage": "StorageScanner",
        "compute": "ComputeScanner",
        "gke": "GKEScanner",
        "sql": "SQLScanner",
        "network": "NetworkScanner",
        "logging": "LoggingScanner",
        "kms": "KMSScanner",
    }
    for service_name, class_name in scanner_classes.items():
        cls = globals().get(class_name)
        if cls is not None:
            mapping[service_name] = cls
        else:
            logger.debug("Scanner class %s not available for service %s", class_name, service_name)
    return mapping


class GCPScanner:
    """GCP security scanner orchestrator.

    Authenticates with Google Cloud and dispatches scanning to
    service-specific scanner classes (IAM, Storage, Compute, etc.).
    """

    PROVIDER = "gcp"
    SUPPORTED_SERVICES = ("iam", "storage", "compute", "gke", "sql", "network", "logging", "kms")

    def __init__(self) -> None:
        self._credentials: Any | None = None
        self._project_id: str | None = None
        self._scanner_map: dict[str, type] = {}

    def authenticate(self, profile: str | None = None) -> bool:
        """Authenticate with GCP using Application Default Credentials.

        Args:
            profile: GCP project ID to target. If None, uses the default
                     project from the environment/ADC.

        Returns:
            True if authentication succeeded.

        Raises:
            RuntimeError: If google-auth is not installed.
        """
        if not HAS_GCP_AUTH:
            raise RuntimeError(
                "Google Cloud SDK not installed. "
                "Install with: pip install google-auth google-cloud-core"
            )

        try:
            credentials, project = google.auth.default(
                scopes=["https://www.googleapis.com/auth/cloud-platform"]
            )
            self._credentials = credentials
            self._project_id = profile or project

            if not self._project_id:
                raise RuntimeError(
                    "No GCP project ID specified and none found in default credentials. "
                    "Set GOOGLE_CLOUD_PROJECT or pass project_id as profile."
                )

            self._scanner_map = _build_scanner_map()
            logger.info(
                "Authenticated to GCP project: %s (available scanners: %s)",
                self._project_id,
                list(self._scanner_map.keys()),
            )
            return True

        except DefaultCredentialsError as e:
            logger.error("GCP authentication failed: %s", e)
            raise RuntimeError(
                f"GCP authentication failed: {e}. "
                "Run 'gcloud auth application-default login' or set "
                "GOOGLE_APPLICATION_CREDENTIALS."
            ) from e

    def get_account_id(self) -> str:
        """Return the authenticated GCP project ID."""
        if not self._project_id:
            raise RuntimeError("Not authenticated. Call authenticate() first.")
        return self._project_id

    def scan(
        self,
        services: list[str] | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run security scans across specified GCP services.

        Args:
            services: List of service names to scan. If None, scans all
                      available services. Valid names: iam, storage, compute,
                      gke, sql, network, logging, kms.
            regions: List of GCP regions to scope the scan. Some services
                     (IAM, storage) are global and ignore this parameter.
            **kwargs: Additional arguments passed to individual scanners.
                      Supports 'rule_engine' for custom rule evaluation.

        Returns:
            Aggregated list of Finding objects from all scanned services.
        """
        if not self._credentials or not self._project_id:
            raise RuntimeError("Not authenticated. Call authenticate() first.")

        if not self._scanner_map:
            self._scanner_map = _build_scanner_map()

        target_services = services or list(self._scanner_map.keys())
        rule_engine = kwargs.get("rule_engine")
        findings: list[Finding] = []

        for service_name in target_services:
            scanner_cls = self._scanner_map.get(service_name)
            if scanner_cls is None:
                logger.warning(
                    "Scanner for service '%s' not available (missing SDK or unknown service). "
                    "Supported: %s",
                    service_name,
                    list(self._scanner_map.keys()),
                )
                continue

            logger.info("Scanning GCP service: %s (project: %s)", service_name, self._project_id)
            try:
                scanner = scanner_cls()
                service_findings = scanner.scan(
                    project_id=self._project_id,
                    credentials=self._credentials,
                    rule_engine=rule_engine,
                    regions=regions,
                )
                findings.extend(service_findings)
                logger.info(
                    "Service %s: found %d findings", service_name, len(service_findings)
                )
            except Exception as e:
                logger.error("Error scanning service %s: %s", service_name, e, exc_info=True)
                findings.append(
                    Finding(
                        uid=f"gcp-{service_name}-scan-error",
                        title=f"GCP {service_name} scan error",
                        description=f"Failed to scan {service_name}: {e}",
                        severity=Severity.INFO,
                        provider=self.PROVIDER,
                        service=service_name,
                        resource=None,
                        recommendation=f"Check permissions for {service_name} API access.",
                    )
                )

        logger.info(
            "GCP scan complete: %d total findings across %d services",
            len(findings),
            len(target_services),
        )
        return findings
