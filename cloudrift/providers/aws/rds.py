"""RDS security scanner — instances and snapshots."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    import boto3
    import botocore.exceptions
except ImportError:
    boto3 = None  # type: ignore[assignment]
    botocore = None  # type: ignore[assignment]

# Default ports per engine
DEFAULT_PORTS: dict[str, int] = {
    "mysql": 3306,
    "postgres": 5432,
    "mariadb": 3306,
    "oracle-ee": 1521,
    "oracle-se2": 1521,
    "sqlserver-ee": 1433,
    "sqlserver-se": 1433,
    "sqlserver-ex": 1433,
    "sqlserver-web": 1433,
    "aurora-mysql": 3306,
    "aurora-postgresql": 5432,
}


class RDSScanner:
    """Scans RDS instances and snapshots for security issues."""

    SERVICE = "rds"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("rds", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_instances())
        findings.extend(self.scan_snapshots())
        return findings

    # ------------------------------------------------------------------
    # Instances
    # ------------------------------------------------------------------

    def scan_instances(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page["DBInstances"]:
                db_id = db["DBInstanceIdentifier"]
                engine = db.get("Engine", "")
                resource = self._resource("db_instance", db_id, db_id)

                if db.get("PubliclyAccessible", False):
                    findings.append(Finding(
                        id=f"rds-public-{db_id}",
                        title=f"RDS instance '{db_id}' is publicly accessible",
                        severity=Severity.CRITICAL,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"RDS instance {db_id} (engine: {engine}) has PubliclyAccessible "
                            "set to True, allowing direct internet access."
                        ),
                        impact="Database is reachable from the internet, exposing it to brute-force and SQL injection attacks.",
                        remediation="Set PubliclyAccessible to False and use VPC security groups.",
                    ))

                if not db.get("StorageEncrypted", False):
                    findings.append(Finding(
                        id=f"rds-unencrypted-{db_id}",
                        title=f"RDS instance '{db_id}' storage is not encrypted",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"RDS instance {db_id} does not have storage encryption enabled.",
                        impact="Database data at rest is exposed if underlying storage is compromised.",
                        remediation="Enable encryption at rest (requires recreating the instance for existing ones).",
                    ))

                retention = db.get("BackupRetentionPeriod", 0)
                if retention == 0:
                    findings.append(Finding(
                        id=f"rds-no-backup-{db_id}",
                        title=f"RDS instance '{db_id}' has no automated backups",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"RDS instance {db_id} has backup retention set to 0 days.",
                        impact="No ability to restore the database after data loss or corruption.",
                        remediation="Enable automated backups with a retention period of at least 7 days.",
                    ))
                elif retention < 7:
                    findings.append(Finding(
                        id=f"rds-low-backup-retention-{db_id}",
                        title=f"RDS instance '{db_id}' has low backup retention ({retention} days)",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"RDS instance {db_id} has a backup retention of only {retention} day(s).",
                        impact="Limited recovery window may be insufficient for detecting delayed data corruption.",
                        remediation="Increase backup retention to at least 7 days.",
                    ))

                if not db.get("MultiAZ", False):
                    findings.append(Finding(
                        id=f"rds-no-multi-az-{db_id}",
                        title=f"RDS instance '{db_id}' is not configured for Multi-AZ",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"RDS instance {db_id} does not have Multi-AZ deployment, "
                            "reducing availability and disaster recovery capability."
                        ),
                        impact="Single AZ failure will cause database downtime.",
                        remediation="Enable Multi-AZ deployment for production databases.",
                    ))

                if not db.get("DeletionProtection", False):
                    findings.append(Finding(
                        id=f"rds-no-delete-protection-{db_id}",
                        title=f"RDS instance '{db_id}' does not have deletion protection enabled",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"RDS instance {db_id} can be deleted without protection.",
                        impact="Accidental or malicious deletion results in immediate data loss.",
                        remediation="Enable deletion protection for production databases.",
                    ))

                if not db.get("AutoMinorVersionUpgrade", False):
                    findings.append(Finding(
                        id=f"rds-no-auto-upgrade-{db_id}",
                        title=f"RDS instance '{db_id}' does not have auto minor version upgrade",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"RDS instance {db_id} will not automatically apply minor version "
                            "security patches."
                        ),
                        impact="Known vulnerabilities in the database engine remain unpatched.",
                        remediation="Enable AutoMinorVersionUpgrade for security patches.",
                    ))

                port = db.get("Endpoint", {}).get("Port", 0)
                default = DEFAULT_PORTS.get(engine, 0)
                if default and port == default:
                    findings.append(Finding(
                        id=f"rds-default-port-{db_id}",
                        title=f"RDS instance '{db_id}' uses the default {engine} port ({port})",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"RDS instance {db_id} is running on default port {port}. "
                            "Using a non-default port provides marginal defense-in-depth."
                        ),
                        impact="Automated scanners target default ports, increasing discoverability.",
                        remediation="Consider using a non-default port.",
                    ))

        return findings

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------

    def scan_snapshots(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("describe_db_snapshots")
        for page in paginator.paginate(SnapshotType="manual"):
            for snap in page["DBSnapshots"]:
                snap_id = snap["DBSnapshotIdentifier"]
                resource = self._resource("db_snapshot", snap_id, snap_id)

                try:
                    attrs = self._client.describe_db_snapshot_attributes(
                        DBSnapshotIdentifier=snap_id
                    )["DBSnapshotAttributesResult"]
                    for attr in attrs.get("DBSnapshotAttributes", []):
                        if attr.get("AttributeName") == "restore" and "all" in attr.get("AttributeValues", []):
                            findings.append(Finding(
                                id=f"rds-public-snapshot-{snap_id}",
                                title=f"RDS snapshot '{snap_id}' is publicly accessible",
                                severity=Severity.CRITICAL,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"RDS snapshot {snap_id} has the 'restore' attribute set to 'all', "
                                    "making it available to any AWS account."
                                ),
                                impact="Any AWS account can restore the snapshot and access its data.",
                                remediation="Remove public access from the snapshot.",
                            ))
                except botocore.exceptions.ClientError as exc:
                    logger.debug("Could not check snapshot attributes for %s: %s", snap_id, exc)

                if not snap.get("Encrypted", False):
                    findings.append(Finding(
                        id=f"rds-snapshot-unencrypted-{snap_id}",
                        title=f"RDS snapshot '{snap_id}' is not encrypted",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"RDS snapshot {snap_id} does not have encryption enabled.",
                        impact="Snapshot data is unencrypted and exposed if access controls are bypassed.",
                        remediation="Create encrypted copies of snapshots and delete unencrypted ones.",
                    ))

        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _resource(self, resource_type: str, resource_id: str, resource_name: str) -> CloudResource:
        return CloudResource(
            provider="aws",
            service=self.SERVICE,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            region=self._region,
        )
