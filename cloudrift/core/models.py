"""CloudRift data models for cloud resources, findings, and scan results."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Security finding severity levels.

    Uses IntEnum with descending values so that CRITICAL > HIGH > MEDIUM etc.
    Supports standard comparison operators for filtering by minimum severity.
    """

    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

    @classmethod
    def from_string(cls, value: str) -> Severity:
        """Parse a severity string (case-insensitive) into a Severity enum.

        Args:
            value: Severity name such as "critical", "HIGH", "Medium".

        Returns:
            Corresponding Severity enum member.

        Raises:
            ValueError: If the string does not match any severity level.
        """
        try:
            return cls[value.upper()]
        except KeyError:
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Valid values: {valid}") from None

    def __str__(self) -> str:
        return self.name


@dataclass
class CloudResource:
    """Represents a single cloud resource discovered during scanning.

    Attributes:
        provider: Cloud provider name (aws, azure, gcp).
        service: Service the resource belongs to (e.g. ec2, s3, iam).
        resource_type: Type of resource (e.g. instance, bucket, role).
        resource_id: Provider-assigned unique identifier.
        resource_name: Human-readable name or tag-based name.
        region: Region or location where the resource resides.
        tags: Key-value tags attached to the resource.
        metadata: Additional provider-specific metadata.
    """

    provider: str
    service: str
    resource_type: str
    resource_id: str
    resource_name: str
    region: str
    tags: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "provider": self.provider,
            "service": self.service,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_name": self.resource_name,
            "region": self.region,
            "tags": dict(self.tags),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CloudResource:
        """Deserialize from a dictionary."""
        return cls(
            provider=data["provider"],
            service=data["service"],
            resource_type=data["resource_type"],
            resource_id=data["resource_id"],
            resource_name=data["resource_name"],
            region=data["region"],
            tags=data.get("tags", {}),
            metadata=data.get("metadata", {}),
        )


@dataclass
class Finding:
    """A security finding associated with a cloud resource.

    Attributes:
        id: Unique identifier for this finding instance.
        title: Short human-readable title.
        severity: Finding severity level.
        provider: Cloud provider where the finding was detected.
        service: Cloud service associated with the finding.
        resource: The cloud resource this finding relates to.
        description: Detailed description of the security issue.
        impact: Explanation of the potential impact if exploited.
        remediation: Recommended steps to remediate the issue.
        evidence: Supporting evidence (config snippets, API responses, etc.).
        references: URLs to relevant documentation or CVEs.
        compliance: Compliance framework references (e.g. CIS 1.2.3, SOC2 CC6.1).
        exploitation: Description of how this finding could be exploited.
        mitre_attack: MITRE ATT&CK technique IDs (e.g. T1078, T1530).
        timestamp: When this finding was detected.
    """

    id: str
    title: str
    severity: Severity
    provider: str
    service: str
    resource: CloudResource
    description: str
    impact: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    references: list[str] = field(default_factory=list)
    compliance: list[str] = field(default_factory=list)
    exploitation: str = ""
    mitre_attack: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.name,
            "provider": self.provider,
            "service": self.service,
            "resource": self.resource.to_dict(),
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "references": list(self.references),
            "compliance": list(self.compliance),
            "exploitation": self.exploitation,
            "mitre_attack": list(self.mitre_attack),
            "timestamp": self.timestamp.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Deserialize from a dictionary."""
        return cls(
            id=data["id"],
            title=data["title"],
            severity=Severity.from_string(data["severity"]),
            provider=data["provider"],
            service=data["service"],
            resource=CloudResource.from_dict(data["resource"]),
            description=data["description"],
            impact=data["impact"],
            remediation=data["remediation"],
            evidence=data.get("evidence", {}),
            references=data.get("references", []),
            compliance=data.get("compliance", []),
            exploitation=data.get("exploitation", ""),
            mitre_attack=data.get("mitre_attack", []),
            timestamp=datetime.fromisoformat(data["timestamp"]),
        )


@dataclass
class ScanResult:
    """Consolidated result of a security scan across one or more regions/services.

    Attributes:
        scan_id: Unique scan identifier.
        provider: Cloud provider that was scanned.
        account_id: Account or project ID that was scanned.
        regions: Regions that were included in the scan.
        start_time: When the scan started.
        end_time: When the scan completed (None if still running).
        resources_scanned: Total number of resources evaluated.
        findings: Security findings discovered during the scan.
        errors: Non-fatal errors encountered during scanning.
        config: Scan configuration used for this run.
    """

    scan_id: str
    provider: str
    account_id: str
    regions: list[str] = field(default_factory=list)
    start_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    end_time: datetime | None = None
    resources_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    config: dict = field(default_factory=dict)

    @property
    def duration_seconds(self) -> float | None:
        """Return scan duration in seconds, or None if not yet completed."""
        if self.end_time is None:
            return None
        return (self.end_time - self.start_time).total_seconds()

    @property
    def findings_by_severity(self) -> dict[Severity, list[Finding]]:
        """Group findings by severity level."""
        grouped: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for finding in self.findings:
            grouped[finding.severity].append(finding)
        return grouped

    @property
    def critical_count(self) -> int:
        """Number of critical findings."""
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        """Number of high-severity findings."""
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "scan_id": self.scan_id,
            "provider": self.provider,
            "account_id": self.account_id,
            "regions": list(self.regions),
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "resources_scanned": self.resources_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
            "config": dict(self.config),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanResult:
        """Deserialize from a dictionary."""
        return cls(
            scan_id=data["scan_id"],
            provider=data["provider"],
            account_id=data["account_id"],
            regions=data.get("regions", []),
            start_time=datetime.fromisoformat(data["start_time"]),
            end_time=datetime.fromisoformat(data["end_time"]) if data.get("end_time") else None,
            resources_scanned=data.get("resources_scanned", 0),
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            errors=data.get("errors", []),
            config=data.get("config", {}),
        )
