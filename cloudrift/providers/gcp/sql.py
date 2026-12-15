"""GCP Cloud SQL security scanner - database instance configuration."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud.sql.connector import Connector as _SQLConnector  # noqa: F401
    HAS_SQL_CONNECTOR = True
except ImportError:
    HAS_SQL_CONNECTOR = False

try:
    from googleapiclient import discovery
    from googleapiclient.errors import HttpError
    HAS_DISCOVERY = True
except ImportError:
    HAS_DISCOVERY = False

try:
    from google.api_core.exceptions import (
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False

# Important database flags for security
RECOMMENDED_FLAGS = {
    "log_checkpoints": {"expected": "on", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_connections": {"expected": "on", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_disconnections": {"expected": "on", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_lock_waits": {"expected": "on", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_min_duration_statement": {"expected": "-1", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_temp_files": {"expected": "0", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "log_min_messages": {"expected": "warning", "severity": Severity.LOW, "db_type": "POSTGRES"},
    "local_infile": {"expected": "off", "severity": Severity.MEDIUM, "db_type": "MYSQL"},
    "skip_show_database": {"expected": "on", "severity": Severity.LOW, "db_type": "MYSQL"},
    "log_bin_trust_function_creators": {"expected": "off", "severity": Severity.LOW, "db_type": "MYSQL"},
    "cross_db_ownership_chaining": {"expected": "off", "severity": Severity.MEDIUM, "db_type": "SQLSERVER"},
    "contained database authentication": {"expected": "off", "severity": Severity.MEDIUM, "db_type": "SQLSERVER"},
}


class SQLScanner:
    """Scans Cloud SQL instances for security misconfigurations.

    Checks IP configuration, SSL enforcement, authorized networks,
    backup configuration, and database flags.
    """

    SERVICE = "sql"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Cloud SQL security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: List of regions to filter instances.

        Returns:
            List of Cloud SQL security findings.
        """
        if not HAS_DISCOVERY:
            logger.warning(
                "google-api-python-client not installed. "
                "Install with: pip install google-api-python-client"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_instances(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning Cloud SQL instances: %s", e)

        return findings

    def scan_instances(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan Cloud SQL instances for security issues.

        Checks:
        - Public IP enabled (ipv4_enabled)
        - SSL/TLS not enforced (require_ssl)
        - Authorized networks open to 0.0.0.0/0
        - Backup not enabled
        - Binary logging not enabled (MySQL)
        - Insecure database flags
        - No automated backup
        """
        findings: list[Finding] = []

        # Use the SQL Admin API via discovery client
        service = discovery.build(
            "sqladmin", "v1beta4", credentials=credentials, cache_discovery=False
        )

        try:
            request = service.instances().list(project=project_id)
            response = request.execute()
        except HttpError as e:
            if e.resp.status in (403, 401):
                logger.error("Permission denied listing SQL instances: %s", e)
            elif e.resp.status == 404:
                logger.error("Project %s not found for SQL: %s", project_id, e)
            else:
                logger.error("Error listing SQL instances: %s", e)
            return findings

        instances = response.get("items", [])

        for instance in instances:
            name = instance.get("name", "unknown")
            region = instance.get("region", "unknown")
            database_version = instance.get("databaseVersion", "")
            connection_name = instance.get("connectionName", "")

            # Filter by region if specified
            if regions and region not in regions:
                continue

            resource = CloudResource(
                uid=connection_name or name,
                name=name,
                resource_type="gcp/sql/instance",
                region=region,
                arn=instance.get("selfLink", f"projects/{project_id}/instances/{name}"),
                tags=dict(instance.get("settings", {}).get("userLabels", {})),
            )

            settings = instance.get("settings", {})
            ip_config = settings.get("ipConfiguration", {})

            # Determine DB type for flag checks
            db_type = "POSTGRES"
            if "MYSQL" in database_version.upper():
                db_type = "MYSQL"
            elif "SQLSERVER" in database_version.upper():
                db_type = "SQLSERVER"

            # Check public IP
            ipv4_enabled = ip_config.get("ipv4Enabled", False)
            if ipv4_enabled:
                findings.append(Finding(
                    uid=f"gcp-sql-public-ip-{name}",
                    title="Cloud SQL instance has public IP",
                    description=(
                        f"Cloud SQL instance '{name}' ({database_version}) "
                        f"in {region} has a public IPv4 address enabled. "
                        "This exposes the database to the internet."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Disable public IP and use Private IP (VPC) "
                        "connectivity or Cloud SQL Auth Proxy for secure "
                        "connections."
                    ),
                ))

            # Check SSL enforcement
            require_ssl = ip_config.get("requireSsl", False)
            if not require_ssl:
                findings.append(Finding(
                    uid=f"gcp-sql-no-ssl-{name}",
                    title="Cloud SQL instance does not require SSL",
                    description=(
                        f"Cloud SQL instance '{name}' ({database_version}) "
                        "does not enforce SSL/TLS for connections. "
                        "Database traffic may be unencrypted."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable 'Require SSL' in the instance's IP "
                        "configuration to enforce encrypted connections."
                    ),
                ))

            # Check authorized networks for 0.0.0.0/0
            authorized_networks = ip_config.get("authorizedNetworks", [])
            for network in authorized_networks:
                cidr = network.get("value", "")
                if cidr in ("0.0.0.0/0", "::/0"):
                    findings.append(Finding(
                        uid=f"gcp-sql-open-network-{name}-{cidr}",
                        title="Cloud SQL authorized network allows all IPs",
                        description=(
                            f"Cloud SQL instance '{name}' has an authorized "
                            f"network entry of '{cidr}' "
                            f"(name: '{network.get('name', 'unnamed')}'). "
                            "This allows connections from any IP address."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Remove the 0.0.0.0/0 authorized network entry. "
                            "Restrict to specific IP addresses or CIDR blocks, "
                            "or use Private IP connectivity."
                        ),
                    ))

            # Check backup configuration
            backup_config = settings.get("backupConfiguration", {})
            backup_enabled = backup_config.get("enabled", False)
            if not backup_enabled:
                findings.append(Finding(
                    uid=f"gcp-sql-no-backup-{name}",
                    title="Cloud SQL automated backup not enabled",
                    description=(
                        f"Cloud SQL instance '{name}' ({database_version}) "
                        "does not have automated backups enabled. "
                        "Data may be unrecoverable in case of failure."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable automated backups with an appropriate "
                        "retention period. Consider enabling point-in-time "
                        "recovery as well."
                    ),
                ))

            # Check binary log / point-in-time recovery for MySQL
            if db_type == "MYSQL" and backup_enabled:
                binary_log_enabled = backup_config.get("binaryLogEnabled", False)
                if not binary_log_enabled:
                    findings.append(Finding(
                        uid=f"gcp-sql-no-binlog-{name}",
                        title="MySQL binary logging not enabled",
                        description=(
                            f"Cloud SQL instance '{name}' (MySQL) does not "
                            "have binary logging enabled. Point-in-time "
                            "recovery is not available."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Enable binary logging to support point-in-time "
                            "recovery for the MySQL instance."
                        ),
                    ))

            # Check point-in-time recovery for Postgres
            if db_type == "POSTGRES" and backup_enabled:
                pitr_enabled = backup_config.get("pointInTimeRecoveryEnabled", False)
                if not pitr_enabled:
                    findings.append(Finding(
                        uid=f"gcp-sql-no-pitr-{name}",
                        title="PostgreSQL point-in-time recovery not enabled",
                        description=(
                            f"Cloud SQL instance '{name}' (PostgreSQL) does "
                            "not have point-in-time recovery enabled."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Enable point-in-time recovery for more granular "
                            "backup restoration options."
                        ),
                    ))

            # Check database flags
            database_flags = settings.get("databaseFlags", [])
            configured_flags = {
                f["name"]: f["value"]
                for f in database_flags
                if "name" in f and "value" in f
            }

            for flag_name, flag_info in RECOMMENDED_FLAGS.items():
                if flag_info["db_type"] != db_type:
                    continue

                current_value = configured_flags.get(flag_name)
                expected = flag_info["expected"]

                # Flag not set or set to wrong value
                if current_value is None or current_value != expected:
                    findings.append(Finding(
                        uid=f"gcp-sql-flag-{name}-{flag_name}",
                        title=f"Database flag '{flag_name}' not properly configured",
                        description=(
                            f"Cloud SQL instance '{name}' ({database_version}) "
                            f"has flag '{flag_name}' set to "
                            f"'{current_value or 'default'}' "
                            f"(recommended: '{expected}')."
                        ),
                        severity=flag_info["severity"],
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            f"Set the database flag '{flag_name}' to "
                            f"'{expected}' for improved security."
                        ),
                    ))

        return findings
