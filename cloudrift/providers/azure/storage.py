"""Azure Storage account security scanner.

Checks storage accounts, blob containers, and CORS rules for
misconfigurations using ``azure.mgmt.storage.StorageManagementClient``.
"""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

try:
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )
    from azure.mgmt.storage import StorageManagementClient
    from azure.mgmt.storage.models import (
        PublicAccess,
        StorageAccount,
    )

    HAS_STORAGE_SDK = True
except ImportError:
    HAS_STORAGE_SDK = False

logger = logging.getLogger(__name__)


class StorageScanner:
    """Azure Storage account security scanner."""

    service = "storage"

    def __init__(self) -> None:
        self._client: Any | None = None
        self._credential: Any | None = None
        self._subscription_id: str = ""
        self._findings: list[Finding] = []

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all storage checks and return findings."""
        if not HAS_STORAGE_SDK:
            raise ImportError(
                "azure-mgmt-storage is required. "
                "Install with: pip install azure-mgmt-storage"
            )

        self._credential = credential
        self._subscription_id = subscription_id
        self._findings = []
        self._client = StorageManagementClient(credential, subscription_id)

        self.scan_accounts()
        self.scan_containers()
        self.scan_cors()

        return self._findings

    # ------------------------------------------------------------------
    # Resource builder
    # ------------------------------------------------------------------

    def _resource(
        self,
        resource_id: str,
        resource_type: str,
        name: str,
        region: str = "",
    ) -> CloudResource:
        return CloudResource(
            resource_id=resource_id,
            provider="azure",
            service="storage",
            resource_type=resource_type,
            region=region,
            account_id=self._subscription_id,
            name=name,
            tags={},
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _rg_from_id(resource_id: str) -> str:
        """Extract the resource-group name from an ARM resource ID."""
        parts = resource_id.split("/")
        try:
            idx = [p.lower() for p in parts].index("resourcegroups")
            return parts[idx + 1]
        except (ValueError, IndexError):
            return ""

    # ------------------------------------------------------------------
    # Storage accounts
    # ------------------------------------------------------------------

    def scan_accounts(self) -> None:
        """List all storage accounts and check security properties."""
        logger.info("Scanning Azure Storage accounts")

        try:
            accounts = list(self._client.storage_accounts.list())
        except HttpResponseError as exc:
            logger.error("Failed to list storage accounts: %s", exc.message)
            return

        for acct in accounts:
            acct_id: str = acct.id or ""
            acct_name: str = acct.name or "unknown"
            location: str = acct.location or ""
            rg = self._rg_from_id(acct_id)

            resource = self._resource(
                resource_id=acct_id,
                resource_type="storage_account",
                name=acct_name,
                region=location,
            )

            # --- Public blob access ---
            if acct.allow_blob_public_access is True:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-storage-public-blob-{acct_name}",
                        provider="azure",
                        service="storage",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="Storage account allows public blob access",
                        description=(
                            f"Storage account '{acct_name}' in resource group "
                            f"'{rg}' has allow_blob_public_access enabled.  "
                            "Individual containers may expose data publicly."
                        ),
                        recommendation=(
                            "Set allow_blob_public_access to false unless public "
                            "read access is explicitly required."
                        ),
                        metadata={"storageAccount": acct_name, "resourceGroup": rg},
                    )
                )

            # --- HTTPS enforcement ---
            if acct.enable_https_traffic_only is not True:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-storage-no-https-{acct_name}",
                        provider="azure",
                        service="storage",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="Storage account does not enforce HTTPS",
                        description=(
                            f"Storage account '{acct_name}' allows insecure HTTP "
                            "traffic.  Data in transit can be intercepted."
                        ),
                        recommendation="Enable enable_https_traffic_only on the account.",
                        metadata={"storageAccount": acct_name},
                    )
                )

            # --- Minimum TLS version ---
            min_tls = getattr(acct, "minimum_tls_version", None)
            if min_tls and min_tls not in ("TLS1_2", "TLS1_3"):
                self._findings.append(
                    Finding(
                        finding_id=f"azure-storage-weak-tls-{acct_name}",
                        provider="azure",
                        service="storage",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="Storage account allows weak TLS versions",
                        description=(
                            f"Storage account '{acct_name}' has "
                            f"minimum_tls_version set to '{min_tls}'.  "
                            "TLS 1.0/1.1 have known vulnerabilities."
                        ),
                        recommendation=(
                            "Set minimum_tls_version to TLS1_2 or higher."
                        ),
                        metadata={
                            "storageAccount": acct_name,
                            "minimumTlsVersion": str(min_tls),
                        },
                    )
                )

            # --- Encryption ---
            encryption = acct.encryption
            if encryption is None or encryption.services is None:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-storage-no-encryption-{acct_name}",
                        provider="azure",
                        service="storage",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="Storage account encryption not configured",
                        description=(
                            f"Storage account '{acct_name}' does not have "
                            "encryption services explicitly configured."
                        ),
                        recommendation=(
                            "Enable encryption for blob, file, table, and queue "
                            "services.  Use customer-managed keys (CMK) where "
                            "compliance requires it."
                        ),
                        metadata={"storageAccount": acct_name},
                    )
                )

            # --- Network rules (default action Allow) ---
            network_rules = acct.network_rule_set
            if network_rules and network_rules.default_action == "Allow":
                self._findings.append(
                    Finding(
                        finding_id=f"azure-storage-permissive-network-{acct_name}",
                        provider="azure",
                        service="storage",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="Storage account has permissive network rules",
                        description=(
                            f"Storage account '{acct_name}' has network_rule_set "
                            "default_action set to 'Allow', permitting access "
                            "from all networks."
                        ),
                        recommendation=(
                            "Set the default action to 'Deny' and add explicit "
                            "virtual-network or IP rules for required access."
                        ),
                        metadata={"storageAccount": acct_name},
                    )
                )

            # --- Soft delete (blob service) ---
            try:
                blob_svc_props = (
                    self._client.blob_services.get_service_properties(rg, acct_name)
                )
                delete_policy = getattr(blob_svc_props, "delete_retention_policy", None)
                if delete_policy is None or not getattr(delete_policy, "enabled", False):
                    self._findings.append(
                        Finding(
                            finding_id=f"azure-storage-no-soft-delete-{acct_name}",
                            provider="azure",
                            service="storage",
                            resource=resource,
                            severity=Severity.MEDIUM,
                            title="Blob soft delete not enabled",
                            description=(
                                f"Storage account '{acct_name}' does not have "
                                "blob soft delete enabled.  Accidentally or "
                                "maliciously deleted blobs cannot be recovered."
                            ),
                            recommendation=(
                                "Enable soft delete for blobs with an appropriate "
                                "retention period (at least 7 days)."
                            ),
                            metadata={"storageAccount": acct_name},
                        )
                    )
            except (HttpResponseError, ResourceNotFoundError) as exc:
                logger.debug(
                    "Could not check soft delete for %s: %s", acct_name, exc
                )

    # ------------------------------------------------------------------
    # Containers
    # ------------------------------------------------------------------

    def scan_containers(self) -> None:
        """Check blob containers for public access."""
        logger.info("Scanning blob containers for public access")

        try:
            accounts = list(self._client.storage_accounts.list())
        except HttpResponseError:
            return

        for acct in accounts:
            acct_id: str = acct.id or ""
            acct_name: str = acct.name or "unknown"
            location: str = acct.location or ""
            rg = self._rg_from_id(acct_id)

            try:
                containers = list(
                    self._client.blob_containers.list(rg, acct_name)
                )
            except (HttpResponseError, ResourceNotFoundError):
                continue

            for container in containers:
                container_name: str = container.name or "unknown"
                public_access = container.public_access

                if public_access and public_access != PublicAccess.NONE:
                    resource = self._resource(
                        resource_id=(
                            f"{acct_id}/blobServices/default/containers/"
                            f"{container_name}"
                        ),
                        resource_type="blob_container",
                        name=f"{acct_name}/{container_name}",
                        region=location,
                    )
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-storage-public-container-"
                                f"{acct_name}-{container_name}"
                            ),
                            provider="azure",
                            service="storage",
                            resource=resource,
                            severity=Severity.CRITICAL,
                            title="Blob container with public access",
                            description=(
                                f"Container '{container_name}' in storage "
                                f"account '{acct_name}' has public access "
                                f"level '{public_access}'.  Anyone on the "
                                "internet can read data from this container."
                            ),
                            recommendation=(
                                "Set the container's public access level to "
                                "'None' unless public read access is an explicit "
                                "and documented requirement."
                            ),
                            metadata={
                                "storageAccount": acct_name,
                                "container": container_name,
                                "publicAccessLevel": str(public_access),
                            },
                        )
                    )

    # ------------------------------------------------------------------
    # CORS rules
    # ------------------------------------------------------------------

    def scan_cors(self) -> None:
        """Check blob-service CORS rules for wildcard origins/methods."""
        logger.info("Scanning Storage CORS rules")

        try:
            accounts = list(self._client.storage_accounts.list())
        except HttpResponseError:
            return

        for acct in accounts:
            acct_id: str = acct.id or ""
            acct_name: str = acct.name or "unknown"
            location: str = acct.location or ""
            rg = self._rg_from_id(acct_id)

            try:
                blob_svc_props = (
                    self._client.blob_services.get_service_properties(rg, acct_name)
                )
            except (HttpResponseError, ResourceNotFoundError):
                continue

            cors = getattr(blob_svc_props, "cors", None)
            if cors is None:
                continue

            cors_rules = getattr(cors, "cors_rules", None) or []

            for idx, rule in enumerate(cors_rules):
                allowed_origins = getattr(rule, "allowed_origins", []) or []
                allowed_methods = getattr(rule, "allowed_methods", []) or []
                allowed_headers = getattr(rule, "allowed_headers", []) or []

                is_wildcard_origin = "*" in allowed_origins
                is_wildcard_header = "*" in allowed_headers

                if is_wildcard_origin:
                    resource = self._resource(
                        resource_id=f"{acct_id}/blobServices/default/cors/{idx}",
                        resource_type="storage_cors_rule",
                        name=f"{acct_name}/cors-rule-{idx}",
                        region=location,
                    )
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-storage-wildcard-cors-{acct_name}-{idx}"
                            ),
                            provider="azure",
                            service="storage",
                            resource=resource,
                            severity=Severity.HIGH,
                            title="Wildcard CORS origin on storage account",
                            description=(
                                f"Storage account '{acct_name}' has a CORS rule "
                                "that allows requests from any origin ('*').  "
                                "This can facilitate cross-site data theft."
                            ),
                            recommendation=(
                                "Restrict allowed_origins to specific, trusted "
                                "domains instead of using a wildcard."
                            ),
                            metadata={
                                "storageAccount": acct_name,
                                "ruleIndex": idx,
                                "allowedOrigins": allowed_origins,
                                "allowedMethods": allowed_methods,
                            },
                        )
                    )

                if is_wildcard_header:
                    resource = self._resource(
                        resource_id=f"{acct_id}/blobServices/default/cors/{idx}",
                        resource_type="storage_cors_rule",
                        name=f"{acct_name}/cors-rule-{idx}",
                        region=location,
                    )
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-storage-wildcard-cors-headers-"
                                f"{acct_name}-{idx}"
                            ),
                            provider="azure",
                            service="storage",
                            resource=resource,
                            severity=Severity.MEDIUM,
                            title="Wildcard CORS headers on storage account",
                            description=(
                                f"Storage account '{acct_name}' has a CORS rule "
                                "that allows all headers ('*').  Overly permissive "
                                "headers can widen the attack surface."
                            ),
                            recommendation=(
                                "Restrict allowed_headers to only the headers "
                                "required by your application."
                            ),
                            metadata={
                                "storageAccount": acct_name,
                                "ruleIndex": idx,
                                "allowedHeaders": allowed_headers,
                            },
                        )
                    )
