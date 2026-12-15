"""Azure SQL Database security scanner.

Checks SQL servers and databases for misconfigurations including permissive
firewall rules, missing auditing/threat detection, weak TLS, absent AAD
authentication, and unencrypted databases.
"""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from azure.mgmt.sql import SqlManagementClient
except ImportError:
    SqlManagementClient = None  # type: ignore[assignment,misc]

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


class DatabaseScanner:
    """Scans Azure SQL servers and databases for security misconfigurations."""

    # Ports / services this scanner covers
    SENSITIVE_FIREWALL_START = "0.0.0.0"
    SENSITIVE_FIREWALL_END = "255.255.255.255"
    ALLOW_ALL_AZURE_START = "0.0.0.0"
    ALLOW_ALL_AZURE_END = "0.0.0.0"

    def __init__(self) -> None:
        self._client: SqlManagementClient | None = None
        self._credential: Any = None
        self._subscription_id: str = ""
        self._findings: list[Finding] = []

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
        """Run all database security checks and return findings."""
        if SqlManagementClient is None:
            logger.error(
                "azure-mgmt-sql is not installed. "
                "Install it with: pip install azure-mgmt-sql"
            )
            return []

        self._credential = credential
        self._subscription_id = subscription_id
        self._findings = []

        try:
            self._client = SqlManagementClient(
                credential=credential,
                subscription_id=subscription_id,
            )
        except ClientAuthenticationError:
            logger.error("Failed to authenticate to Azure SQL management API")
            return []

        self.scan_sql_servers()
        self.scan_sql_databases()

        return self._findings

    # ------------------------------------------------------------------
    # SQL Server-level checks
    # ------------------------------------------------------------------

    def scan_sql_servers(self) -> None:
        """Enumerate SQL servers and check firewall, auditing, TDE, TLS, AAD."""
        assert self._client is not None

        try:
            servers = list(self._client.servers.list())
        except HttpResponseError as exc:
            logger.error("Failed to list SQL servers: %s", exc.message)
            return

        for server in servers:
            resource_group = self._resource_group_from_id(server.id)
            resource = CloudResource(
                resource_id=server.id or "",
                resource_type="Azure::Sql::Server",
                region=server.location or "unknown",
                name=server.name or "",
                details={
                    "fqdn": server.fully_qualified_domain_name or "",
                    "version": server.version or "",
                    "state": server.state or "",
                    "resource_group": resource_group,
                },
            )

            # --- Minimum TLS version ---
            tls_version = getattr(server, "minimal_tls_version", None)
            if tls_version is None or tls_version < "1.2":
                self._findings.append(
                    Finding(
                        finding_id=f"azure-sql-weak-tls-{server.name}",
                        title="SQL Server allows TLS version below 1.2",
                        description=(
                            f"SQL server '{server.name}' has minimal TLS version "
                            f"set to '{tls_version or 'None'}'. TLS 1.2 should be "
                            f"the minimum enforced version."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Set the minimum TLS version to 1.2 on the SQL server."
                        ),
                    )
                )

            # --- Public network access ---
            public_access = getattr(server, "public_network_access", None)
            if public_access and public_access.lower() == "enabled":
                self._findings.append(
                    Finding(
                        finding_id=f"azure-sql-public-endpoint-{server.name}",
                        title="SQL Server has public network access enabled",
                        description=(
                            f"SQL server '{server.name}' has public network access "
                            f"enabled. This exposes the server to the internet."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Disable public network access and use private "
                            "endpoints for connectivity."
                        ),
                    )
                )

            # --- Firewall rules ---
            self._check_firewall_rules(server.name, resource_group, resource)

            # --- Auditing ---
            self._check_auditing(server.name, resource_group, resource)

            # --- Advanced Threat Protection ---
            self._check_threat_detection(server.name, resource_group, resource)

            # --- AAD Admin ---
            self._check_aad_admin(server.name, resource_group, resource)

    def _check_firewall_rules(
        self,
        server_name: str,
        resource_group: str,
        resource: CloudResource,
    ) -> None:
        """Check SQL server firewall rules for overly permissive entries."""
        assert self._client is not None

        try:
            rules = list(
                self._client.firewall_rules.list_by_server(
                    resource_group_name=resource_group,
                    server_name=server_name,
                )
            )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to list firewall rules for %s: %s",
                server_name,
                exc.message,
            )
            return

        for rule in rules:
            start_ip = rule.start_ip_address or ""
            end_ip = rule.end_ip_address or ""

            # AllowAllAzureIps magic rule (0.0.0.0 -> 0.0.0.0)
            if (
                start_ip == self.ALLOW_ALL_AZURE_START
                and end_ip == self.ALLOW_ALL_AZURE_END
            ):
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-sql-allow-azure-ips-{server_name}-{rule.name}"
                        ),
                        title="SQL Server allows all Azure service IPs",
                        description=(
                            f"SQL server '{server_name}' has firewall rule "
                            f"'{rule.name}' that allows all Azure services to "
                            f"connect (0.0.0.0 - 0.0.0.0)."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Remove the AllowAllAzureIps rule and use virtual "
                            "network service endpoints or private endpoints."
                        ),
                    )
                )

            # Wide-open rule (0.0.0.0 -> 255.255.255.255)
            if (
                start_ip == self.SENSITIVE_FIREWALL_START
                and end_ip == self.SENSITIVE_FIREWALL_END
            ):
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-sql-allow-all-ips-{server_name}-{rule.name}"
                        ),
                        title="SQL Server firewall allows all IP addresses",
                        description=(
                            f"SQL server '{server_name}' has firewall rule "
                            f"'{rule.name}' that allows access from any IP "
                            f"({start_ip} - {end_ip})."
                        ),
                        severity=Severity.CRITICAL,
                        resource=resource,
                        recommendation=(
                            "Restrict firewall rules to known IP ranges or "
                            "use private endpoints."
                        ),
                    )
                )

    def _check_auditing(
        self,
        server_name: str,
        resource_group: str,
        resource: CloudResource,
    ) -> None:
        """Check whether SQL server blob auditing is enabled."""
        assert self._client is not None

        try:
            audit_policy = self._client.server_blob_auditing_policies.get(
                resource_group_name=resource_group,
                server_name=server_name,
            )
            state = getattr(audit_policy, "state", None)
            if state is None or str(state).lower() != "enabled":
                self._findings.append(
                    Finding(
                        finding_id=f"azure-sql-no-auditing-{server_name}",
                        title="SQL Server auditing is not enabled",
                        description=(
                            f"SQL server '{server_name}' does not have blob "
                            f"auditing enabled. Auditing tracks database events "
                            f"and writes them to an audit log."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Enable auditing on the SQL server and configure "
                            "a storage account or Log Analytics workspace."
                        ),
                    )
                )
        except ResourceNotFoundError:
            self._findings.append(
                Finding(
                    finding_id=f"azure-sql-no-auditing-{server_name}",
                    title="SQL Server auditing is not configured",
                    description=(
                        f"SQL server '{server_name}' has no auditing policy "
                        f"configured."
                    ),
                    severity=Severity.HIGH,
                    resource=resource,
                    recommendation="Enable auditing on the SQL server.",
                )
            )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to check auditing for %s: %s",
                server_name,
                exc.message,
            )

    def _check_threat_detection(
        self,
        server_name: str,
        resource_group: str,
        resource: CloudResource,
    ) -> None:
        """Check whether Advanced Threat Protection is enabled."""
        assert self._client is not None

        try:
            atp = (
                self._client.server_advanced_threat_protection_settings.get(
                    resource_group_name=resource_group,
                    server_name=server_name,
                    advanced_threat_protection_name="Default",
                )
            )
            state = getattr(atp, "state", None)
            if state is None or str(state).lower() != "enabled":
                self._findings.append(
                    Finding(
                        finding_id=f"azure-sql-no-threat-detection-{server_name}",
                        title="SQL Server Advanced Threat Protection disabled",
                        description=(
                            f"SQL server '{server_name}' does not have Advanced "
                            f"Threat Protection enabled. This feature detects "
                            f"anomalous activities indicating potential threats."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Enable Advanced Threat Protection on the SQL server."
                        ),
                    )
                )
        except ResourceNotFoundError:
            self._findings.append(
                Finding(
                    finding_id=f"azure-sql-no-threat-detection-{server_name}",
                    title="SQL Server Advanced Threat Protection not configured",
                    description=(
                        f"SQL server '{server_name}' has no Advanced Threat "
                        f"Protection policy configured."
                    ),
                    severity=Severity.HIGH,
                    resource=resource,
                    recommendation=(
                        "Enable Advanced Threat Protection on the SQL server."
                    ),
                )
            )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to check threat detection for %s: %s",
                server_name,
                exc.message,
            )

    def _check_aad_admin(
        self,
        server_name: str,
        resource_group: str,
        resource: CloudResource,
    ) -> None:
        """Check whether an Azure AD administrator is set."""
        assert self._client is not None

        try:
            admins = list(
                self._client.server_azure_ad_administrators.list_by_server(
                    resource_group_name=resource_group,
                    server_name=server_name,
                )
            )
            if not admins:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-sql-no-aad-admin-{server_name}",
                        title="SQL Server has no Azure AD administrator",
                        description=(
                            f"SQL server '{server_name}' does not have an "
                            f"Azure AD administrator configured. AAD authentication "
                            f"provides centralized identity management."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Configure an Azure AD administrator for the "
                            "SQL server."
                        ),
                    )
                )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to check AAD admin for %s: %s",
                server_name,
                exc.message,
            )

    # ------------------------------------------------------------------
    # Database-level checks
    # ------------------------------------------------------------------

    def scan_sql_databases(self) -> None:
        """Enumerate databases and check TDE and backup configuration."""
        assert self._client is not None

        try:
            servers = list(self._client.servers.list())
        except HttpResponseError as exc:
            logger.error("Failed to list SQL servers: %s", exc.message)
            return

        for server in servers:
            resource_group = self._resource_group_from_id(server.id)

            try:
                databases = list(
                    self._client.databases.list_by_server(
                        resource_group_name=resource_group,
                        server_name=server.name,
                    )
                )
            except HttpResponseError as exc:
                logger.warning(
                    "Failed to list databases for %s: %s",
                    server.name,
                    exc.message,
                )
                continue

            for db in databases:
                # Skip system databases
                if db.name == "master":
                    continue

                db_resource = CloudResource(
                    resource_id=db.id or "",
                    resource_type="Azure::Sql::Database",
                    region=db.location or server.location or "unknown",
                    name=db.name or "",
                    details={
                        "server": server.name or "",
                        "edition": str(
                            getattr(db, "edition", "")
                            or getattr(db, "sku", {})
                        ),
                        "status": db.status or "",
                        "resource_group": resource_group,
                    },
                )

                self._check_tde(
                    server.name, resource_group, db.name, db_resource
                )
                self._check_long_term_backup(
                    server.name, resource_group, db.name, db_resource
                )

    def _check_tde(
        self,
        server_name: str,
        resource_group: str,
        database_name: str,
        resource: CloudResource,
    ) -> None:
        """Check Transparent Data Encryption status."""
        assert self._client is not None

        try:
            tde_configs = list(
                self._client.transparent_data_encryptions.list_by_database(
                    resource_group_name=resource_group,
                    server_name=server_name,
                    database_name=database_name,
                )
            )
            tde_enabled = False
            for tde in tde_configs:
                if str(getattr(tde, "state", "")).lower() == "enabled":
                    tde_enabled = True
                    break

            if not tde_enabled:
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-sql-no-tde-{server_name}-{database_name}"
                        ),
                        title="SQL Database does not have TDE enabled",
                        description=(
                            f"Database '{database_name}' on server "
                            f"'{server_name}' does not have Transparent Data "
                            f"Encryption enabled. TDE encrypts data at rest."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Enable Transparent Data Encryption on the database."
                        ),
                    )
                )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to check TDE for %s/%s: %s",
                server_name,
                database_name,
                exc.message,
            )

    def _check_long_term_backup(
        self,
        server_name: str,
        resource_group: str,
        database_name: str,
        resource: CloudResource,
    ) -> None:
        """Check long-term retention backup policy."""
        assert self._client is not None

        try:
            policy = self._client.long_term_retention_policies.get(
                resource_group_name=resource_group,
                server_name=server_name,
                database_name=database_name,
                policy_name="default",
            )
            weekly = getattr(policy, "weekly_retention", None) or ""
            monthly = getattr(policy, "monthly_retention", None) or ""
            yearly = getattr(policy, "yearly_retention", None) or ""

            # PT0S or empty means not configured
            has_retention = any(
                r and r.upper() not in ("", "PT0S")
                for r in (weekly, monthly, yearly)
            )

            if not has_retention:
                self._findings.append(
                    Finding(
                        finding_id=(
                            f"azure-sql-no-ltr-{server_name}-{database_name}"
                        ),
                        title="SQL Database has no long-term backup retention",
                        description=(
                            f"Database '{database_name}' on server "
                            f"'{server_name}' has no long-term retention "
                            f"backup policy configured."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Configure a long-term retention policy with weekly, "
                            "monthly, or yearly retention."
                        ),
                    )
                )
        except ResourceNotFoundError:
            self._findings.append(
                Finding(
                    finding_id=(
                        f"azure-sql-no-ltr-{server_name}-{database_name}"
                    ),
                    title="SQL Database has no long-term backup retention",
                    description=(
                        f"Database '{database_name}' on server "
                        f"'{server_name}' has no long-term retention policy."
                    ),
                    severity=Severity.MEDIUM,
                    resource=resource,
                    recommendation=(
                        "Configure a long-term retention policy for the database."
                    ),
                )
            )
        except HttpResponseError as exc:
            logger.warning(
                "Failed to check LTR for %s/%s: %s",
                server_name,
                database_name,
                exc.message,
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
