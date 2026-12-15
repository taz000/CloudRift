"""CloudRift rule engine for loading security rules and generating findings."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


@dataclass
class Rule:
    """A security rule that defines a check to perform against cloud resources.

    Rules are typically loaded from YAML files organized by provider and service.

    Attributes:
        id: Unique rule identifier (e.g. AWS-S3-001).
        title: Short human-readable title.
        severity: Default severity for findings from this rule.
        service: Cloud service this rule applies to (e.g. s3, ec2, iam).
        resource_type: Type of resource this rule checks.
        description: Detailed description of what this rule checks.
        impact: Description of the security impact if the check fails.
        remediation: Recommended remediation steps.
        exploitation: How an attacker could exploit this misconfiguration.
        compliance: Compliance framework references (e.g. CIS 1.2.3).
        mitre_attack: MITRE ATT&CK technique IDs.
        references: URLs to relevant documentation.
        condition: Optional programmatic condition for automated checks.
    """

    id: str
    title: str
    severity: Severity
    service: str
    resource_type: str
    description: str = ""
    impact: str = ""
    remediation: str = ""
    exploitation: str = ""
    compliance: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    condition: str | dict[str, Any] | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Rule:
        """Create a Rule from a dictionary (typically parsed from YAML).

        Args:
            data: Dictionary with rule fields.

        Returns:
            Constructed Rule instance.
        """
        severity_raw = data.get("severity", "MEDIUM")
        if isinstance(severity_raw, str):
            severity = Severity.from_string(severity_raw)
        else:
            severity = Severity(severity_raw)

        return cls(
            id=data["id"],
            title=data["title"],
            severity=severity,
            service=data.get("service", ""),
            resource_type=data.get("resource_type", ""),
            description=data.get("description", ""),
            impact=data.get("impact", ""),
            remediation=data.get("remediation", ""),
            exploitation=data.get("exploitation", ""),
            compliance=data.get("compliance", []),
            mitre_attack=data.get("mitre_attack", []),
            references=data.get("references", []),
            condition=data.get("condition"),
        )


class RuleEngine:
    """Loads, indexes, and queries security rules.

    Rules are stored as YAML files organized by provider and service.
    The engine provides lookup by service, severity, and ID.
    """

    def __init__(self) -> None:
        self._rules: list[Rule] = []
        self._rules_by_id: dict[str, Rule] = {}
        self._rules_by_service: dict[str, list[Rule]] = {}

    @property
    def rules(self) -> list[Rule]:
        """All loaded rules."""
        return list(self._rules)

    @property
    def rule_count(self) -> int:
        """Number of loaded rules."""
        return len(self._rules)

    def _index_rule(self, rule: Rule) -> None:
        """Add a rule to the internal indexes."""
        if rule.id in self._rules_by_id:
            logger.warning("Duplicate rule ID '%s', overwriting previous definition", rule.id)
        self._rules.append(rule)
        self._rules_by_id[rule.id] = rule
        self._rules_by_service.setdefault(rule.service.lower(), []).append(rule)

    def load_rules(self, rules_dir: Path, provider: str) -> list[Rule]:
        """Load all rules for a provider from a directory.

        Expects YAML files in rules_dir/provider/ or rules_dir/ with
        filenames matching the provider. Each file may contain a single
        rule dict or a list of rule dicts under a 'rules' key.

        Args:
            rules_dir: Root directory containing rule YAML files.
            provider: Provider name to filter rule files (e.g. 'aws').

        Returns:
            List of loaded Rule objects.
        """
        loaded: list[Rule] = []
        provider_dir = rules_dir / provider.lower()

        if provider_dir.is_dir():
            search_dir = provider_dir
        else:
            search_dir = rules_dir

        if not search_dir.exists():
            logger.warning("Rules directory does not exist: %s", search_dir)
            return loaded

        for yaml_file in sorted(search_dir.glob("**/*.y*ml")):
            try:
                file_rules = self.load_rules_from_file(yaml_file)
                loaded.extend(file_rules)
            except Exception:
                logger.exception("Failed to load rules from %s", yaml_file)

        logger.info("Loaded %d rules for provider '%s' from %s", len(loaded), provider, search_dir)
        return loaded

    def load_rules_from_file(self, filepath: Path) -> list[Rule]:
        """Load rules from a single YAML file.

        Supports two formats:
          1. A YAML document that is a list of rule dicts.
          2. A YAML document with a top-level 'rules' key containing a list.

        Args:
            filepath: Path to the YAML rule file.

        Returns:
            List of Rule objects loaded from the file.

        Raises:
            FileNotFoundError: If the file does not exist.
            yaml.YAMLError: If the YAML is malformed.
        """
        loaded: list[Rule] = []

        with open(filepath, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if data is None:
            logger.debug("Empty rule file: %s", filepath)
            return loaded

        # Normalize to a list of rule dicts
        if isinstance(data, dict):
            if "rules" in data:
                rule_dicts = data["rules"]
            else:
                # Single rule as a dict
                rule_dicts = [data]
        elif isinstance(data, list):
            rule_dicts = data
        else:
            logger.warning("Unexpected YAML structure in %s, skipping", filepath)
            return loaded

        for rule_dict in rule_dicts:
            if not isinstance(rule_dict, dict):
                logger.warning("Skipping non-dict entry in %s", filepath)
                continue
            try:
                rule = Rule.from_dict(rule_dict)
                self._index_rule(rule)
                loaded.append(rule)
            except (KeyError, ValueError) as exc:
                logger.warning("Invalid rule in %s: %s", filepath, exc)

        return loaded

    def get_rule_by_id(self, rule_id: str) -> Rule | None:
        """Look up a rule by its unique ID.

        Args:
            rule_id: The rule identifier.

        Returns:
            The matching Rule, or None if not found.
        """
        return self._rules_by_id.get(rule_id)

    def get_rules_for_service(self, service: str) -> list[Rule]:
        """Get all rules applicable to a given cloud service.

        Args:
            service: Service name (case-insensitive, e.g. 's3', 'ec2').

        Returns:
            List of matching rules.
        """
        return list(self._rules_by_service.get(service.lower(), []))

    def get_rules_by_severity(self, min_severity: Severity) -> list[Rule]:
        """Get all rules at or above a minimum severity threshold.

        Args:
            min_severity: Minimum severity level (inclusive).

        Returns:
            List of rules meeting the severity threshold.
        """
        return [r for r in self._rules if r.severity >= min_severity]

    def create_finding(
        self,
        rule: Rule,
        resource: CloudResource,
        evidence: dict[str, Any] | None = None,
    ) -> Finding:
        """Create a Finding from a matched rule and affected resource.

        Populates the finding with metadata from the rule (severity, compliance,
        MITRE mappings, remediation, etc.) and the resource context.

        Args:
            rule: The security rule that was violated.
            resource: The cloud resource that violates the rule.
            evidence: Optional dict of supporting evidence.

        Returns:
            A fully populated Finding instance.
        """
        return Finding(
            id=f"{rule.id}-{uuid.uuid4().hex[:8]}",
            title=rule.title,
            severity=rule.severity,
            provider=resource.provider,
            service=resource.service,
            resource=resource,
            description=rule.description,
            impact=rule.impact,
            remediation=rule.remediation,
            evidence=evidence or {},
            references=list(rule.references),
            compliance=list(rule.compliance),
            exploitation=rule.exploitation,
            mitre_attack=list(rule.mitre_attack),
            timestamp=datetime.now(timezone.utc),
        )
