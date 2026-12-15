"""Azure scan orchestrator — authenticates via DefaultAzureCredential and dispatches to service scanners."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from cloudrift.core.models import Finding

try:
    from azure.identity import DefaultAzureCredential
    from azure.core.exceptions import ClientAuthenticationError

    HAS_AZURE_IDENTITY = True
except ImportError:
    HAS_AZURE_IDENTITY = False

from cloudrift.core.scanner import BaseScanner

logger = logging.getLogger(__name__)


class AzureScanner(BaseScanner):
    """Top-level Azure scanner that delegates to per-service scanners."""

    provider = "azure"

    # Lazy imports so individual SDK packages are optional.
    SERVICE_MAP: dict[str, str] = {
        "identity": "cloudrift.providers.azure.identity.IdentityScanner",
        "storage": "cloudrift.providers.azure.storage.StorageScanner",
        "compute": "cloudrift.providers.azure.compute.ComputeScanner",
        "network": "cloudrift.providers.azure.network.NetworkScanner",
        "database": "cloudrift.providers.azure.database.DatabaseScanner",
        "keyvault": "cloudrift.providers.azure.keyvault.KeyVaultScanner",
        "aks": "cloudrift.providers.azure.aks.AKSScanner",
        "monitor": "cloudrift.providers.azure.monitor.MonitorScanner",
    }

    def __init__(self) -> None:
        super().__init__()
        self._credential: Any | None = None
        self._subscription_id: str | None = None

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def authenticate(self, profile: str | None = None) -> None:
        """Authenticate to Azure.

        Parameters
        ----------
        profile:
            The Azure subscription ID to target.  When *None* the scanner
            falls back to the ``AZURE_SUBSCRIPTION_ID`` environment variable.
        """
        if not HAS_AZURE_IDENTITY:
            raise ImportError(
                "azure-identity is required for Azure scanning. "
                "Install it with: pip install azure-identity"
            )

        import os

        self._subscription_id = profile or os.environ.get("AZURE_SUBSCRIPTION_ID")
        if not self._subscription_id:
            raise ValueError(
                "Azure subscription ID is required. Pass it as the profile "
                "argument or set AZURE_SUBSCRIPTION_ID."
            )

        try:
            self._credential = DefaultAzureCredential()
            # Force a token acquisition to validate early.
            self._credential.get_token("https://management.azure.com/.default")
            logger.info("Authenticated to Azure subscription %s", self._subscription_id)
        except ClientAuthenticationError as exc:
            raise RuntimeError(
                f"Azure authentication failed: {exc.message}"
            ) from exc

    # ------------------------------------------------------------------
    # Account ID
    # ------------------------------------------------------------------

    def get_account_id(self) -> str:
        """Return the targeted Azure subscription ID."""
        if not self._subscription_id:
            raise RuntimeError("authenticate() must be called before get_account_id()")
        return self._subscription_id

    # ------------------------------------------------------------------
    # Service scanner resolution
    # ------------------------------------------------------------------

    @staticmethod
    def _import_scanner(dotted_path: str) -> type:
        """Import a scanner class from its fully-qualified dotted path."""
        module_path, class_name = dotted_path.rsplit(".", 1)
        import importlib

        module = importlib.import_module(module_path)
        return getattr(module, class_name)

    # ------------------------------------------------------------------
    # Scan dispatch
    # ------------------------------------------------------------------

    def scan(
        self,
        services: list[str] | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run selected (or all) Azure service scanners in parallel.

        Parameters
        ----------
        services:
            List of service keys (e.g. ``["identity", "storage"]``).
            ``None`` means scan everything.
        regions:
            Unused for most Azure scans (resources are subscription-wide) but
            forwarded to individual scanners for future use.
        **kwargs:
            Extra options forwarded to each scanner's ``scan()`` method.

        Returns
        -------
        list[Finding]
            Aggregated findings from all scanners.
        """
        if self._credential is None or self._subscription_id is None:
            raise RuntimeError("authenticate() must be called before scan()")

        rule_engine = kwargs.pop("rule_engine", None)
        max_workers: int = kwargs.pop("max_workers", 4)

        target_services = services or list(self.SERVICE_MAP.keys())
        findings: list[Finding] = []
        errors: dict[str, str] = {}

        def _run_scanner(service_name: str) -> tuple[str, list[Finding]]:
            dotted = self.SERVICE_MAP[service_name]
            scanner_cls = self._import_scanner(dotted)
            scanner_instance = scanner_cls()
            return service_name, scanner_instance.scan(
                credential=self._credential,
                subscription_id=self._subscription_id,
                rule_engine=rule_engine,
                regions=regions,
                **kwargs,
            )

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(_run_scanner, svc): svc
                for svc in target_services
                if svc in self.SERVICE_MAP
            }
            for future in as_completed(futures):
                svc = futures[future]
                try:
                    _, svc_findings = future.result()
                    findings.extend(svc_findings)
                    logger.info(
                        "Service %s returned %d findings", svc, len(svc_findings)
                    )
                except ImportError as exc:
                    errors[svc] = str(exc)
                    logger.warning(
                        "Skipping %s — missing SDK dependency: %s", svc, exc
                    )
                except Exception as exc:  # noqa: BLE001
                    errors[svc] = str(exc)
                    logger.error("Scanner %s failed: %s", svc, exc, exc_info=True)

        if errors:
            logger.warning("Scanner errors: %s", errors)

        return findings
