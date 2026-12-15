"""Tests for cloudrift.core.models — Severity, CloudResource, Finding, ScanResult."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cloudrift.core.models import CloudResource, Finding, ScanResult, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_resource(**overrides) -> CloudResource:
    """Factory for a minimal CloudResource with sensible defaults."""
    defaults = {
        "provider": "aws",
        "service": "s3",
        "resource_type": "bucket",
        "resource_id": "arn:aws:s3:::test-bucket",
        "resource_name": "test-bucket",
        "region": "us-east-1",
    }
    defaults.update(overrides)
    return CloudResource(**defaults)


def _make_finding(severity: Severity = Severity.HIGH, **overrides) -> Finding:
    """Factory for a minimal Finding with sensible defaults."""
    resource = overrides.pop("resource", _make_resource())
    defaults = {
        "id": "TEST-001-abc12345",
        "title": "Test finding",
        "severity": severity,
        "provider": resource.provider,
        "service": resource.service,
        "resource": resource,
        "description": "A test finding.",
        "impact": "Medium impact.",
        "remediation": "Fix the thing.",
    }
    defaults.update(overrides)
    return Finding(**defaults)


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


class TestSeverity:
    """Severity enum comparison and parsing."""

    def test_ordering_critical_is_highest(self):
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.MEDIUM > Severity.LOW
        assert Severity.LOW > Severity.INFO

    def test_ordering_full_chain(self):
        ordered = sorted(Severity, reverse=True)
        assert ordered == [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]

    def test_equality(self):
        assert Severity.HIGH == Severity.HIGH
        assert Severity.CRITICAL != Severity.LOW

    def test_from_string_case_insensitive(self):
        assert Severity.from_string("critical") == Severity.CRITICAL
        assert Severity.from_string("HIGH") == Severity.HIGH
        assert Severity.from_string("Medium") == Severity.MEDIUM
        assert Severity.from_string("low") == Severity.LOW
        assert Severity.from_string("info") == Severity.INFO

    def test_from_string_invalid_raises(self):
        with pytest.raises(ValueError, match="Invalid severity"):
            Severity.from_string("UNKNOWN")

    def test_str_representation(self):
        assert str(Severity.CRITICAL) == "CRITICAL"
        assert str(Severity.INFO) == "INFO"

    def test_int_values_descending(self):
        assert int(Severity.CRITICAL) == 5
        assert int(Severity.HIGH) == 4
        assert int(Severity.MEDIUM) == 3
        assert int(Severity.LOW) == 2
        assert int(Severity.INFO) == 1

    def test_comparison_with_integer(self):
        assert Severity.CRITICAL >= 5
        assert Severity.INFO < 3

    def test_filtering_by_minimum(self):
        """Simulate filtering findings >= HIGH severity."""
        all_severities = list(Severity)
        at_least_high = [s for s in all_severities if s >= Severity.HIGH]
        assert set(at_least_high) == {Severity.CRITICAL, Severity.HIGH}


# ---------------------------------------------------------------------------
# CloudResource
# ---------------------------------------------------------------------------


class TestCloudResource:
    """CloudResource creation and serialization."""

    def test_basic_creation(self):
        r = _make_resource()
        assert r.provider == "aws"
        assert r.service == "s3"
        assert r.resource_type == "bucket"
        assert r.resource_id == "arn:aws:s3:::test-bucket"
        assert r.resource_name == "test-bucket"
        assert r.region == "us-east-1"

    def test_default_tags_and_metadata(self):
        r = _make_resource()
        assert r.tags == {}
        assert r.metadata == {}

    def test_custom_tags_and_metadata(self):
        r = _make_resource(
            tags={"env": "prod", "team": "security"},
            metadata={"creation_date": "2024-01-01"},
        )
        assert r.tags["env"] == "prod"
        assert r.metadata["creation_date"] == "2024-01-01"

    def test_to_dict(self):
        r = _make_resource(tags={"env": "staging"})
        d = r.to_dict()
        assert d["provider"] == "aws"
        assert d["service"] == "s3"
        assert d["resource_type"] == "bucket"
        assert d["resource_id"] == "arn:aws:s3:::test-bucket"
        assert d["resource_name"] == "test-bucket"
        assert d["region"] == "us-east-1"
        assert d["tags"] == {"env": "staging"}
        assert d["metadata"] == {}

    def test_from_dict(self):
        d = {
            "provider": "gcp",
            "service": "storage",
            "resource_type": "bucket",
            "resource_id": "projects/my-proj/buckets/data",
            "resource_name": "data",
            "region": "us-central1",
            "tags": {"env": "dev"},
            "metadata": {"storage_class": "STANDARD"},
        }
        r = CloudResource.from_dict(d)
        assert r.provider == "gcp"
        assert r.tags == {"env": "dev"}
        assert r.metadata["storage_class"] == "STANDARD"

    def test_to_dict_from_dict_roundtrip(self):
        original = _make_resource(
            tags={"env": "prod"},
            metadata={"versioning": True},
        )
        restored = CloudResource.from_dict(original.to_dict())
        assert restored.provider == original.provider
        assert restored.resource_id == original.resource_id
        assert restored.tags == original.tags
        assert restored.metadata == original.metadata


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


class TestFinding:
    """Finding creation, serialization, and round-trip."""

    def test_basic_creation(self):
        f = _make_finding()
        assert f.id == "TEST-001-abc12345"
        assert f.title == "Test finding"
        assert f.severity == Severity.HIGH
        assert f.provider == "aws"
        assert f.service == "s3"
        assert isinstance(f.resource, CloudResource)

    def test_default_optional_fields(self):
        f = _make_finding()
        assert f.evidence == {}
        assert f.references == []
        assert f.compliance == []
        assert f.exploitation == ""
        assert f.mitre_attack == []
        assert isinstance(f.timestamp, datetime)

    def test_custom_fields(self):
        f = _make_finding(
            compliance=["CIS 2.1.1", "SOC2 CC6.1"],
            mitre_attack=["T1530"],
            references=["https://example.com/docs"],
            exploitation="Access bucket directly via CLI.",
            evidence={"policy": "public-read"},
        )
        assert len(f.compliance) == 2
        assert "T1530" in f.mitre_attack
        assert f.evidence["policy"] == "public-read"

    def test_to_dict(self):
        f = _make_finding(severity=Severity.CRITICAL)
        d = f.to_dict()
        assert d["severity"] == "CRITICAL"
        assert d["title"] == "Test finding"
        assert d["resource"]["provider"] == "aws"
        assert isinstance(d["timestamp"], str)

    def test_from_dict(self):
        f = _make_finding(severity=Severity.MEDIUM)
        d = f.to_dict()
        restored = Finding.from_dict(d)
        assert restored.severity == Severity.MEDIUM
        assert restored.title == f.title
        assert restored.resource.resource_id == f.resource.resource_id

    def test_to_dict_from_dict_roundtrip(self):
        original = _make_finding(
            severity=Severity.LOW,
            compliance=["CIS 1.2.3"],
            mitre_attack=["T1078"],
            evidence={"config": "permissive"},
        )
        d = original.to_dict()
        restored = Finding.from_dict(d)

        assert restored.id == original.id
        assert restored.severity == original.severity
        assert restored.compliance == original.compliance
        assert restored.mitre_attack == original.mitre_attack
        assert restored.evidence == original.evidence
        assert restored.resource.to_dict() == original.resource.to_dict()

    def test_timestamp_preserved_on_roundtrip(self):
        ts = datetime(2024, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
        f = _make_finding(timestamp=ts)
        restored = Finding.from_dict(f.to_dict())
        assert restored.timestamp == ts


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------


class TestScanResult:
    """ScanResult creation, properties, and serialization."""

    def test_basic_creation(self):
        sr = ScanResult(
            scan_id="scan-001",
            provider="aws",
            account_id="123456789012",
            regions=["us-east-1", "eu-west-1"],
        )
        assert sr.scan_id == "scan-001"
        assert sr.provider == "aws"
        assert sr.resources_scanned == 0
        assert sr.findings == []
        assert sr.errors == []

    def test_duration_seconds_none_when_running(self):
        sr = ScanResult(scan_id="s1", provider="aws", account_id="1234")
        assert sr.duration_seconds is None

    def test_duration_seconds_calculated(self):
        t0 = datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2024, 1, 1, 0, 1, 30, tzinfo=timezone.utc)
        sr = ScanResult(
            scan_id="s1",
            provider="aws",
            account_id="1234",
            start_time=t0,
            end_time=t1,
        )
        assert sr.duration_seconds == 90.0

    def test_findings_by_severity(self):
        findings = [
            _make_finding(severity=Severity.CRITICAL, id="f1"),
            _make_finding(severity=Severity.HIGH, id="f2"),
            _make_finding(severity=Severity.HIGH, id="f3"),
            _make_finding(severity=Severity.LOW, id="f4"),
        ]
        sr = ScanResult(
            scan_id="s1",
            provider="aws",
            account_id="1234",
            findings=findings,
        )
        grouped = sr.findings_by_severity
        assert len(grouped[Severity.CRITICAL]) == 1
        assert len(grouped[Severity.HIGH]) == 2
        assert len(grouped[Severity.LOW]) == 1
        assert len(grouped[Severity.MEDIUM]) == 0

    def test_critical_and_high_counts(self):
        findings = [
            _make_finding(severity=Severity.CRITICAL, id="f1"),
            _make_finding(severity=Severity.CRITICAL, id="f2"),
            _make_finding(severity=Severity.HIGH, id="f3"),
            _make_finding(severity=Severity.MEDIUM, id="f4"),
        ]
        sr = ScanResult(
            scan_id="s1",
            provider="aws",
            account_id="1234",
            findings=findings,
        )
        assert sr.critical_count == 2
        assert sr.high_count == 1

    def test_to_dict(self):
        sr = ScanResult(
            scan_id="s1",
            provider="aws",
            account_id="1234",
            regions=["us-east-1"],
            resources_scanned=42,
            findings=[_make_finding()],
            errors=["Timeout in eu-west-1"],
            config={"max_threads": 4},
        )
        d = sr.to_dict()
        assert d["scan_id"] == "s1"
        assert d["resources_scanned"] == 42
        assert len(d["findings"]) == 1
        assert d["errors"] == ["Timeout in eu-west-1"]
        assert d["config"] == {"max_threads": 4}
        assert isinstance(d["start_time"], str)

    def test_from_dict_roundtrip(self):
        t0 = datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2024, 1, 1, 0, 2, 0, tzinfo=timezone.utc)
        original = ScanResult(
            scan_id="s1",
            provider="azure",
            account_id="sub-abc",
            regions=["eastus"],
            start_time=t0,
            end_time=t1,
            resources_scanned=10,
            findings=[_make_finding(severity=Severity.MEDIUM)],
            errors=["minor"],
            config={"stealth": True},
        )
        restored = ScanResult.from_dict(original.to_dict())
        assert restored.scan_id == original.scan_id
        assert restored.provider == original.provider
        assert restored.regions == original.regions
        assert restored.start_time == t0
        assert restored.end_time == t1
        assert restored.resources_scanned == 10
        assert len(restored.findings) == 1
        assert restored.findings[0].severity == Severity.MEDIUM
        assert restored.errors == ["minor"]

    def test_severity_filtering_across_findings(self):
        """Filter findings at or above a given severity threshold."""
        findings = [
            _make_finding(severity=Severity.CRITICAL, id="f1"),
            _make_finding(severity=Severity.HIGH, id="f2"),
            _make_finding(severity=Severity.MEDIUM, id="f3"),
            _make_finding(severity=Severity.LOW, id="f4"),
            _make_finding(severity=Severity.INFO, id="f5"),
        ]
        sr = ScanResult(
            scan_id="s1",
            provider="aws",
            account_id="1234",
            findings=findings,
        )

        # Filter: at least HIGH
        at_least_high = [f for f in sr.findings if f.severity >= Severity.HIGH]
        assert len(at_least_high) == 2
        assert all(f.severity >= Severity.HIGH for f in at_least_high)

        # Filter: at least MEDIUM
        at_least_medium = [f for f in sr.findings if f.severity >= Severity.MEDIUM]
        assert len(at_least_medium) == 3

        # Filter: only CRITICAL
        only_critical = [f for f in sr.findings if f.severity == Severity.CRITICAL]
        assert len(only_critical) == 1
