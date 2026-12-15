"""Tests for cloudrift.core.rules — Rule loading, filtering, and finding creation."""

from __future__ import annotations

import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from cloudrift.core.models import CloudResource, Severity
from cloudrift.core.rules import Rule, RuleEngine


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

SAMPLE_RULES_YAML = textwrap.dedent("""\
    rules:
      - id: AWS-S3-001
        title: S3 bucket allows public read access
        severity: CRITICAL
        service: s3
        resource_type: bucket
        description: >
          The S3 bucket policy or ACL allows public read access, exposing
          all objects to the internet.
        impact: >
          Sensitive data in the bucket is accessible to anyone on the internet.
        remediation: >
          Remove public read grants from the bucket ACL and policy. Use
          S3 Block Public Access settings.
        exploitation: >
          An attacker can list and download all objects using the AWS CLI
          without credentials.
        compliance:
          - CIS 2.1.1
          - SOC2 CC6.1
          - NIST 800-53 AC-3
        mitre_attack:
          - T1530
        references:
          - https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html

      - id: AWS-S3-002
        title: S3 bucket versioning disabled
        severity: MEDIUM
        service: s3
        resource_type: bucket
        description: Bucket versioning is not enabled.
        impact: Accidental or malicious deletions cannot be recovered.
        remediation: Enable versioning on the bucket.
        compliance:
          - CIS 2.1.3

      - id: AWS-IAM-001
        title: IAM user has inline policy with wildcard actions
        severity: HIGH
        service: iam
        resource_type: user
        description: >
          An IAM user has an inline policy that grants Action: "*" on any resource.
        impact: Full admin-level access through a single user.
        remediation: Replace wildcard with least-privilege actions.
        compliance:
          - CIS 1.16
        mitre_attack:
          - T1078

      - id: AWS-EC2-001
        title: Security group allows unrestricted SSH
        severity: HIGH
        service: ec2
        resource_type: security_group
        description: A security group allows inbound SSH (port 22) from 0.0.0.0/0.
        impact: Anyone on the internet can attempt SSH connections.
        remediation: Restrict SSH access to known IP ranges.
        compliance:
          - CIS 4.1.2
        mitre_attack:
          - T1133
""")

SINGLE_RULE_YAML = textwrap.dedent("""\
    id: GCP-STOR-001
    title: GCS bucket is publicly accessible
    severity: HIGH
    service: storage
    resource_type: bucket
    description: The bucket grants allUsers read access.
    impact: Objects exposed to the public internet.
    remediation: Remove allUsers binding.
""")

LIST_RULES_YAML = textwrap.dedent("""\
    - id: AZ-BLOB-001
      title: Blob container allows anonymous access
      severity: HIGH
      service: blob
      resource_type: container
      description: Anonymous access is enabled on the blob container.
      impact: Data leak.
      remediation: Disable anonymous access.

    - id: AZ-BLOB-002
      title: Blob soft delete not enabled
      severity: LOW
      service: blob
      resource_type: container
      description: Soft delete is not configured.
      impact: Deleted blobs cannot be recovered.
      remediation: Enable soft delete.
""")

INVALID_RULE_YAML = textwrap.dedent("""\
    rules:
      - title: Missing required id field
        severity: MEDIUM
        service: ec2
        resource_type: instance
""")


@pytest.fixture()
def rules_dir(tmp_path: Path) -> Path:
    """Create a temporary rules directory structure with YAML files."""
    aws_dir = tmp_path / "aws"
    aws_dir.mkdir()

    # Multi-rule file under aws/
    (aws_dir / "s3.yaml").write_text(SAMPLE_RULES_YAML)

    # Single-rule file (dict format, no 'rules' key)
    gcp_dir = tmp_path / "gcp"
    gcp_dir.mkdir()
    (gcp_dir / "storage.yaml").write_text(SINGLE_RULE_YAML)

    # List-of-dicts format (no 'rules' key)
    azure_dir = tmp_path / "azure"
    azure_dir.mkdir()
    (azure_dir / "blob.yaml").write_text(LIST_RULES_YAML)

    return tmp_path


@pytest.fixture()
def engine() -> RuleEngine:
    return RuleEngine()


def _make_resource(**overrides) -> CloudResource:
    defaults = {
        "provider": "aws",
        "service": "s3",
        "resource_type": "bucket",
        "resource_id": "arn:aws:s3:::data",
        "resource_name": "data",
        "region": "us-east-1",
    }
    defaults.update(overrides)
    return CloudResource(**defaults)


# ---------------------------------------------------------------------------
# Loading rules
# ---------------------------------------------------------------------------


class TestRuleLoading:
    """Loading rules from YAML in various formats."""

    def test_load_rules_from_provider_dir(self, engine: RuleEngine, rules_dir: Path):
        loaded = engine.load_rules(rules_dir, "aws")
        # The SAMPLE_RULES_YAML has 4 rules (s3-001, s3-002, iam-001, ec2-001)
        assert len(loaded) == 4
        assert engine.rule_count == 4

    def test_load_single_dict_format(self, engine: RuleEngine, rules_dir: Path):
        loaded = engine.load_rules(rules_dir, "gcp")
        assert len(loaded) == 1
        assert loaded[0].id == "GCP-STOR-001"

    def test_load_list_format(self, engine: RuleEngine, rules_dir: Path):
        loaded = engine.load_rules(rules_dir, "azure")
        assert len(loaded) == 2
        ids = {r.id for r in loaded}
        assert ids == {"AZ-BLOB-001", "AZ-BLOB-002"}

    def test_load_from_file_directly(self, engine: RuleEngine, rules_dir: Path):
        filepath = rules_dir / "aws" / "s3.yaml"
        loaded = engine.load_rules_from_file(filepath)
        assert len(loaded) == 4

    def test_rule_fields_populated(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        rule = engine.get_rule_by_id("AWS-S3-001")
        assert rule is not None
        assert rule.title == "S3 bucket allows public read access"
        assert rule.severity == Severity.CRITICAL
        assert rule.service == "s3"
        assert rule.resource_type == "bucket"
        assert "CIS 2.1.1" in rule.compliance
        assert "T1530" in rule.mitre_attack
        assert len(rule.references) == 1
        assert rule.description  # non-empty
        assert rule.impact
        assert rule.remediation
        assert rule.exploitation

    def test_load_nonexistent_dir(self, engine: RuleEngine, tmp_path: Path):
        loaded = engine.load_rules(tmp_path / "nonexistent", "aws")
        assert loaded == []

    def test_load_empty_yaml(self, engine: RuleEngine, tmp_path: Path):
        d = tmp_path / "aws"
        d.mkdir()
        (d / "empty.yaml").write_text("")
        loaded = engine.load_rules(tmp_path, "aws")
        assert loaded == []

    def test_invalid_rule_missing_id(self, engine: RuleEngine, tmp_path: Path):
        d = tmp_path / "aws"
        d.mkdir()
        (d / "bad.yaml").write_text(INVALID_RULE_YAML)
        loaded = engine.load_rules(tmp_path, "aws")
        # The invalid rule should be skipped
        assert loaded == []


# ---------------------------------------------------------------------------
# Filtering rules
# ---------------------------------------------------------------------------


class TestRuleFiltering:
    """Filtering rules by service and severity."""

    def test_filter_by_service(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        s3_rules = engine.get_rules_for_service("s3")
        assert len(s3_rules) == 2
        assert all(r.service == "s3" for r in s3_rules)

    def test_filter_by_service_case_insensitive(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        assert engine.get_rules_for_service("S3") == engine.get_rules_for_service("s3")

    def test_filter_by_service_not_found(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        assert engine.get_rules_for_service("lambda") == []

    def test_filter_by_severity_critical(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        critical = engine.get_rules_by_severity(Severity.CRITICAL)
        assert len(critical) == 1
        assert critical[0].id == "AWS-S3-001"

    def test_filter_by_severity_high(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        high_plus = engine.get_rules_by_severity(Severity.HIGH)
        # CRITICAL (1) + HIGH (2) = 3
        assert len(high_plus) == 3
        assert all(r.severity >= Severity.HIGH for r in high_plus)

    def test_filter_by_severity_medium(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        med_plus = engine.get_rules_by_severity(Severity.MEDIUM)
        assert len(med_plus) == 4  # all 4 rules are >= MEDIUM

    def test_filter_by_severity_info_returns_all(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        info_plus = engine.get_rules_by_severity(Severity.INFO)
        assert len(info_plus) == 4

    def test_get_rule_by_id(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        rule = engine.get_rule_by_id("AWS-IAM-001")
        assert rule is not None
        assert rule.service == "iam"
        assert rule.severity == Severity.HIGH

    def test_get_rule_by_id_not_found(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        assert engine.get_rule_by_id("NONEXISTENT") is None


# ---------------------------------------------------------------------------
# Creating findings from rules
# ---------------------------------------------------------------------------


class TestFindingCreation:
    """Creating Finding instances from matched rules."""

    def test_create_finding_from_rule(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        rule = engine.get_rule_by_id("AWS-S3-001")
        resource = _make_resource()
        evidence = {"acl": "public-read", "bucket_policy": "open"}

        finding = engine.create_finding(rule, resource, evidence)

        assert finding.id.startswith("AWS-S3-001-")
        assert finding.title == rule.title
        assert finding.severity == Severity.CRITICAL
        assert finding.provider == "aws"
        assert finding.service == "s3"
        assert finding.resource is resource
        assert finding.evidence == evidence
        assert finding.compliance == rule.compliance
        assert finding.mitre_attack == rule.mitre_attack
        assert finding.description == rule.description
        assert finding.remediation == rule.remediation
        assert finding.exploitation == rule.exploitation
        assert finding.timestamp is not None

    def test_create_finding_no_evidence(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        rule = engine.get_rule_by_id("AWS-S3-002")
        resource = _make_resource()

        finding = engine.create_finding(rule, resource)
        assert finding.evidence == {}

    def test_created_finding_serializes(self, engine: RuleEngine, rules_dir: Path):
        engine.load_rules(rules_dir, "aws")
        rule = engine.get_rule_by_id("AWS-EC2-001")
        resource = _make_resource(service="ec2", resource_type="security_group")

        finding = engine.create_finding(rule, resource, {"port": 22, "cidr": "0.0.0.0/0"})
        d = finding.to_dict()

        assert d["severity"] == "HIGH"
        assert d["service"] == "ec2"
        assert d["evidence"]["port"] == 22


# ---------------------------------------------------------------------------
# Rule validation
# ---------------------------------------------------------------------------


class TestRuleValidation:
    """Rules must have required fields to be valid."""

    def test_rule_requires_id(self):
        with pytest.raises(KeyError):
            Rule.from_dict({
                "title": "No ID",
                "severity": "HIGH",
                "service": "s3",
            })

    def test_rule_requires_title(self):
        with pytest.raises(KeyError):
            Rule.from_dict({
                "id": "TEST-001",
                "severity": "HIGH",
                "service": "s3",
            })

    def test_rule_defaults_severity_to_medium(self):
        rule = Rule.from_dict({
            "id": "TEST-002",
            "title": "No severity specified",
            "service": "s3",
        })
        assert rule.severity == Severity.MEDIUM

    def test_rule_invalid_severity_string_raises(self):
        with pytest.raises(ValueError):
            Rule.from_dict({
                "id": "TEST-003",
                "title": "Bad severity",
                "severity": "SUPER_CRITICAL",
                "service": "s3",
            })

    def test_rule_optional_fields_default_empty(self):
        rule = Rule.from_dict({
            "id": "TEST-004",
            "title": "Minimal rule",
            "service": "compute",
        })
        assert rule.description == ""
        assert rule.impact == ""
        assert rule.remediation == ""
        assert rule.exploitation == ""
        assert rule.compliance == []
        assert rule.mitre_attack == []
        assert rule.references == []
        assert rule.condition is None
