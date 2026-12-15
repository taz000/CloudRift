"""Azure Key Vault security scanner.

Checks Key Vault configuration for misconfigurations including missing soft
delete and purge protection, overly permissive access policies, public network
access, expired certificates, and absent RBAC authorization.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from azure.mgmt.keyvault import KeyVaultManagementClient
except ImportError:
    KeyVaultManagementClient = None  # type: ignore[assignment,misc]

try:
    from azure.keyvault.certificates import CertificateClient
except ImportError:
    CertificateClient = None  # type: ignore[assignment,misc]

try:
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )
except ImportError:
    ClientAuthenticationError = Exception  # type: ignore[assignment,misc]
    HttpResponseError = Exception  # type: ignore[assignment,misc]
    ResourceNotFoundError = Exception  # type: ignore[assignment,misc]

# Days before expiry to flag as a warning
CERT_EXPIRY_WARNING_DAYS = 30

# Permission sets that indicate overly broad access
ALL_KEY_PERMISSIONS = {
    "get", "list", "update", "create", "import", "delete", "recover",
    "backup", "restore", "decrypt", "encrypt", "unwrapkey", "wrapkey",
    "verify", "sign", "purge", "release", "rotate", "getrotationpolicy",
    "setrotationpolicy",
}
ALL_SECRET_PERMISSIONS = {
    "get", "list", "set", "delete", "recover", "backup", "restore", "purge",
}
ALL_CERTIFICATE_PERMISSIONS = {
    "get", "list", "update", "create", "import", "delete", "recover",
    "backup", "restore", "managecontacts", "manageissuers", "getissuers",
    "listissuers", "setissuers", "deleteissuers", "purge",
}

# Minimum fraction of total permissions to flag as overpermissive
OVERPERMISSIVE_THRESHOLD = 0.8


class KeyVaultScanner:
    """Scans Azure Key Vaults for security misconfigurations."""

    def __init__(self) -> None:
        self._client: KeyVaultManagementClient | None = None
        self._credential: Any = None
        self._subscription_id: str = ""
        self._findings: list[Finding] = []
        self._vaults: list[Any] = []

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Key Vault security checks and return findings."""
        if KeyVaultManagementClient is None:
            logger.error(
                "azure-mgmt-keyvault is not installed. "
                "Install it with: pip install azure-mgmt-keyvault"
            )
            return []

        self._credential = credential
        self._subscription_id = subscription_id
        self._findings = []
        self._vaults = []

        try:
            self._client = KeyVaultManagementClient(
                credential=credential,
                subscription_id=subscription_id,
            )
        except ClientAuthenticationError:
            logger.error(
                "Failed to authenticate to Azure Key Vault management API"
            )
            return []

        self.scan_vaults()
        self.scan_access_policies()
        self.scan_certificates()

        return self._findings

    # ------------------------------------------------------------------
    # Vault-level checks
    # ------------------------------------------------------------------

    def scan_vaults(self) -> None:
        """Enumerate vaults and check configuration settings."""
        assert self._client is not None

        try:
            self._vaults = list(
                self._client.vaults.list_by_subscription()
            )
        except HttpResponseError as exc:
            logger.error("Failed to list Key Vaults: %s", exc.message)
            return

        for vault in self._vaults:
            resource_group = self._resource_group_from_id(vault.id)
            properties = vault.properties

            resource = CloudResource(
                resource_id=vault.id or "",
                resource_type="Azure::KeyVault::Vault",
                region=vault.location or "unknown",
                name=vault.name or "",
                details={
                    "vault_uri": getattr(properties, "vault_uri", "") or "",
                    "sku": getattr(
                        getattr(properties, "sku", None), "name", ""
                    )
                    or "",
                    "resource_group": resource_group,
                    "tenant_id": str(
                        getattr(properties, "tenant_id", "") or ""
                    ),
                },
            )

            # --- Soft delete ---
            soft_delete = getattr(
                properties, "enable_soft_delete", None
            )
            if soft_delete is not True:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-kv-no-soft-delete-{vault.name}",
                        title="Key Vault does not have soft delete enabled",
                        description=(
                            f"Key Vault '{vault.name}' does not have soft "
                            f"delete enabled. Without soft delete, deleted "
                            f"keys, secrets, and certificates are immediately "
                            f"and permanently lost."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Enable soft delete on the Key Vault. Note: soft "
                            "delete is now enforced on new vaults by Azure."
                        ),
                    )
                )

            # --- Purge protection ---
            purge_protection = getattr(
                properties, "enable_purge_protection", None
            )
            if purge_protection is not True:
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-kv-no-purge-protection-{vault.name}"
                        ),
                        title="Key Vault does not have purge protection enabled",
                        description=(
                            f"Key Vault '{vault.name}' does not have purge "
                            f"protection enabled. Without purge protection, "
                            f"soft-deleted items can still be permanently "
                            f"purged before the retention period expires."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Enable purge protection on the Key Vault to "
                            "prevent premature purging of deleted items."
                        ),
                    )
                )

            # --- RBAC authorization ---
            rbac = getattr(
                properties, "enable_rbac_authorization", None
            )
            if rbac is not True:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-kv-no-rbac-{vault.name}",
                        title="Key Vault does not use RBAC authorization",
                        description=(
                            f"Key Vault '{vault.name}' uses access policies "
                            f"instead of Azure RBAC for authorization. RBAC "
                            f"provides finer-grained and centralized access "
                            f"control."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Migrate the Key Vault to use Azure RBAC for the "
                            "data plane instead of vault access policies."
                        ),
                    )
                )

            # --- Network ACLs / public access ---
            network_acls = getattr(properties, "network_acls", None)
            if network_acls is not None:
                default_action = getattr(
                    network_acls, "default_action", None
                )
                if default_action and str(default_action).lower() == "allow":
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-kv-public-network-{vault.name}"
                            ),
                            title="Key Vault allows public network access",
                            description=(
                                f"Key Vault '{vault.name}' has network ACL "
                                f"default action set to 'Allow', permitting "
                                f"access from all networks."
                            ),
                            severity=Severity.HIGH,
                            resource=resource,
                            recommendation=(
                                "Set the Key Vault network ACL default action "
                                "to 'Deny' and add specific network rules or "
                                "use private endpoints."
                            ),
                        )
                    )
            else:
                # No network ACLs configured means public by default
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-kv-no-network-acls-{vault.name}"
                        ),
                        title="Key Vault has no network restrictions",
                        description=(
                            f"Key Vault '{vault.name}' has no network ACLs "
                            f"configured, allowing access from all networks "
                            f"by default."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Configure network ACLs to restrict access to "
                            "specific networks or use private endpoints."
                        ),
                    )
                )

    # ------------------------------------------------------------------
    # Access policy checks
    # ------------------------------------------------------------------

    def scan_access_policies(self) -> None:
        """Check for overly permissive access policies on each vault."""
        for vault in self._vaults:
            properties = vault.properties
            policies = getattr(properties, "access_policies", None) or []
            resource_group = self._resource_group_from_id(vault.id)

            resource = CloudResource(
                resource_id=vault.id or "",
                resource_type="Azure::KeyVault::Vault",
                region=vault.location or "unknown",
                name=vault.name or "",
                details={
                    "vault_uri": getattr(properties, "vault_uri", "") or "",
                    "resource_group": resource_group,
                },
            )

            for policy in policies:
                object_id = getattr(policy, "object_id", "unknown")
                tenant_id = str(getattr(policy, "tenant_id", ""))

                # Extract granted permissions
                perms = getattr(policy, "permissions", None)
                if perms is None:
                    continue

                key_perms = {
                    p.lower()
                    for p in (getattr(perms, "keys", None) or [])
                }
                secret_perms = {
                    p.lower()
                    for p in (getattr(perms, "secrets", None) or [])
                }
                cert_perms = {
                    p.lower()
                    for p in (getattr(perms, "certificates", None) or [])
                }

                overpermissive_areas: list[str] = []

                if ALL_KEY_PERMISSIONS and len(key_perms) >= (
                    len(ALL_KEY_PERMISSIONS) * OVERPERMISSIVE_THRESHOLD
                ):
                    overpermissive_areas.append(
                        f"keys ({len(key_perms)}/{len(ALL_KEY_PERMISSIONS)})"
                    )

                if ALL_SECRET_PERMISSIONS and len(secret_perms) >= (
                    len(ALL_SECRET_PERMISSIONS) * OVERPERMISSIVE_THRESHOLD
                ):
                    overpermissive_areas.append(
                        f"secrets ({len(secret_perms)}/{len(ALL_SECRET_PERMISSIONS)})"
                    )

                if ALL_CERTIFICATE_PERMISSIONS and len(cert_perms) >= (
                    len(ALL_CERTIFICATE_PERMISSIONS) * OVERPERMISSIVE_THRESHOLD
                ):
                    overpermissive_areas.append(
                        f"certificates ({len(cert_perms)}/{len(ALL_CERTIFICATE_PERMISSIONS)})"
                    )

                if overpermissive_areas:
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-kv-overpermissive-policy"
                                f"-{vault.name}-{object_id}"
                            ),
                            title="Key Vault has overly permissive access policy",
                            description=(
                                f"Key Vault '{vault.name}' has an access "
                                f"policy for principal '{object_id}' "
                                f"(tenant: {tenant_id}) with excessive "
                                f"permissions in: "
                                f"{', '.join(overpermissive_areas)}."
                            ),
                            severity=Severity.HIGH,
                            resource=resource,
                            recommendation=(
                                "Apply the principle of least privilege. "
                                "Remove unnecessary permissions from the "
                                "access policy or migrate to Azure RBAC."
                            ),
                        )
                    )

    # ------------------------------------------------------------------
    # Certificate checks
    # ------------------------------------------------------------------

    def scan_certificates(self) -> None:
        """Check certificates in each vault for expiry."""
        if CertificateClient is None:
            logger.warning(
                "azure-keyvault-certificates is not installed. "
                "Skipping certificate expiry checks. "
                "Install with: pip install azure-keyvault-certificates"
            )
            return

        for vault in self._vaults:
            properties = vault.properties
            vault_uri = getattr(properties, "vault_uri", None)
            if not vault_uri:
                continue

            resource = CloudResource(
                resource_id=vault.id or "",
                resource_type="Azure::KeyVault::Vault",
                region=vault.location or "unknown",
                name=vault.name or "",
                details={
                    "vault_uri": vault_uri,
                    "resource_group": self._resource_group_from_id(vault.id),
                },
            )

            try:
                cert_client = CertificateClient(
                    vault_url=vault_uri,
                    credential=self._credential,
                )
            except ClientAuthenticationError:
                logger.warning(
                    "Failed to authenticate to Key Vault '%s' for "
                    "certificate scanning",
                    vault.name,
                )
                continue

            try:
                certificates = cert_client.list_properties_of_certificates()
            except HttpResponseError as exc:
                logger.warning(
                    "Failed to list certificates in '%s': %s",
                    vault.name,
                    exc.message,
                )
                continue

            now = datetime.now(timezone.utc)

            for cert_props in certificates:
                cert_name = cert_props.name or "unknown"
                expires_on = cert_props.expires_on

                if expires_on is None:
                    continue

                # Ensure timezone-aware comparison
                if expires_on.tzinfo is None:
                    expires_on = expires_on.replace(tzinfo=timezone.utc)

                days_until_expiry = (expires_on - now).days

                if days_until_expiry < 0:
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-kv-expired-cert"
                                f"-{vault.name}-{cert_name}"
                            ),
                            title="Key Vault certificate has expired",
                            description=(
                                f"Certificate '{cert_name}' in Key Vault "
                                f"'{vault.name}' expired on "
                                f"{expires_on.strftime('%Y-%m-%d')} "
                                f"({abs(days_until_expiry)} days ago)."
                            ),
                            severity=Severity.CRITICAL,
                            resource=resource,
                            recommendation=(
                                "Renew or replace the expired certificate "
                                "immediately."
                            ),
                        )
                    )
                elif days_until_expiry <= CERT_EXPIRY_WARNING_DAYS:
                    self._findings.append(
                        Finding(
                            finding_id=(
                                f"azure-kv-expiring-cert"
                                f"-{vault.name}-{cert_name}"
                            ),
                            title="Key Vault certificate expiring soon",
                            description=(
                                f"Certificate '{cert_name}' in Key Vault "
                                f"'{vault.name}' expires on "
                                f"{expires_on.strftime('%Y-%m-%d')} "
                                f"({days_until_expiry} days remaining)."
                            ),
                            severity=Severity.MEDIUM,
                            resource=resource,
                            recommendation=(
                                "Renew the certificate before it expires. "
                                "Consider enabling auto-rotation."
                            ),
                        )
                    )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _resource_group_from_id(resource_id: str | None) -> str:
        """Extract the resource group name from an Azure resource ID."""
        if not resource_id:
            return ""
        parts = resource_id.split("/")
        try:
            idx = [p.lower() for p in parts].index("resourcegroups")
            return parts[idx + 1]
        except (ValueError, IndexError):
            return ""
