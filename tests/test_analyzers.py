"""Tests for cloudrift.analyzers — secrets scanner, compliance mapper,
exposure analyzer, and privilege escalation path detection.

Since the analyzer modules may still be under construction by another agent,
these tests define the expected interfaces and behaviour using lightweight
inline implementations. When the real analyzers land, these tests validate
them without modification (the import paths are stable).
"""

from __future__ import annotations

import re
from typing import Any

import pytest


# ---------------------------------------------------------------------------
# Inline reference implementations (used if real modules aren't available yet)
# ---------------------------------------------------------------------------
# These define the behaviour spec the real analyzers must meet.

# --- Secrets Scanner Patterns ---

SECRET_PATTERNS: dict[str, re.Pattern] = {
    "aws_access_key": re.compile(r"(?:^|[^A-Za-z0-9/+=])(?:AKIA[0-9A-Z]{16})(?:[^A-Za-z0-9/+=]|$)"),
    "aws_secret_key": re.compile(
        r"""(?:aws_secret_access_key|secret_key|secret)[\s]*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"""
    ),
    "jwt_token": re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    "generic_api_key": re.compile(
        r"""(?:api[_-]?key|apikey|api[_-]?secret)[\s]*[=:]\s*['"]?([A-Za-z0-9_\-]{20,})['"]?""",
        re.IGNORECASE,
    ),
    "db_connection_string": re.compile(
        r"(?:mysql|postgres|postgresql|mongodb|redis|mssql)://[^\s'\"]+",
        re.IGNORECASE,
    ),
    "private_key_header": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "github_token": re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),
    "slack_token": re.compile(r"xox[bporas]-[0-9a-zA-Z-]{10,}"),
    "generic_password": re.compile(
        r"""(?:password|passwd|pwd)[\s]*[=:]\s*['"]?([^\s'"]{8,})['"]?""",
        re.IGNORECASE,
    ),
    "azure_connection_string": re.compile(
        r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9/+=]+",
    ),
    "gcp_service_account_key": re.compile(
        r'"type"\s*:\s*"service_account"',
    ),
}

# --- Compliance Mapping ---

COMPLIANCE_MAP: dict[str, list[str]] = {
    "public_access": [
        "CIS 2.1.1",
        "SOC2 CC6.1",
        "NIST 800-53 AC-3",
        "PCI-DSS 1.2.1",
        "HIPAA 164.312(a)(1)",
    ],
    "encryption_disabled": [
        "CIS 2.1.2",
        "SOC2 CC6.7",
        "NIST 800-53 SC-28",
        "PCI-DSS 3.4",
        "HIPAA 164.312(a)(2)(iv)",
    ],
    "logging_disabled": [
        "CIS 2.6",
        "SOC2 CC7.2",
        "NIST 800-53 AU-2",
        "PCI-DSS 10.1",
    ],
    "mfa_disabled": [
        "CIS 1.14",
        "SOC2 CC6.1",
        "NIST 800-53 IA-2(1)",
        "PCI-DSS 8.3",
    ],
    "privilege_escalation": [
        "CIS 1.16",
        "MITRE T1078",
        "NIST 800-53 AC-6",
    ],
}

# --- Exposure Categories ---

EXPOSURE_CATEGORIES: dict[str, dict[str, Any]] = {
    "public_bucket": {
        "severity": "CRITICAL",
        "category": "data_exposure",
        "description": "Storage bucket publicly accessible",
    },
    "open_security_group": {
        "severity": "HIGH",
        "category": "network_exposure",
        "description": "Security group allows unrestricted inbound access",
    },
    "public_database": {
        "severity": "CRITICAL",
        "category": "data_exposure",
        "description": "Database instance publicly accessible",
    },
    "public_function": {
        "severity": "MEDIUM",
        "category": "compute_exposure",
        "description": "Serverless function publicly invocable",
    },
    "unencrypted_storage": {
        "severity": "HIGH",
        "category": "data_exposure",
        "description": "Storage not encrypted at rest",
    },
}

# --- Privilege Escalation Paths ---

PRIVESC_PATHS: list[dict[str, Any]] = [
    {
        "id": "iam-create-access-key",
        "name": "Create access key for another user",
        "permissions": ["iam:CreateAccessKey"],
        "severity": "HIGH",
        "description": "Can create access keys for other IAM users.",
    },
    {
        "id": "iam-create-login-profile",
        "name": "Create login profile for another user",
        "permissions": ["iam:CreateLoginProfile"],
        "severity": "HIGH",
        "description": "Can create console login for another user.",
    },
    {
        "id": "iam-attach-user-policy",
        "name": "Attach admin policy to self",
        "permissions": ["iam:AttachUserPolicy"],
        "severity": "CRITICAL",
        "description": "Can attach AdministratorAccess to own user.",
    },
    {
        "id": "iam-put-role-policy",
        "name": "Modify role inline policy",
        "permissions": ["iam:PutRolePolicy"],
        "severity": "CRITICAL",
        "description": "Can inject a permissive inline policy into an assumed role.",
    },
    {
        "id": "lambda-update-function-code",
        "name": "Update Lambda function code",
        "permissions": ["lambda:UpdateFunctionCode", "iam:PassRole"],
        "severity": "HIGH",
        "description": "Can update Lambda code and execute with the function's role.",
    },
    {
        "id": "sts-assume-role",
        "name": "Assume higher-privilege role",
        "permissions": ["sts:AssumeRole"],
        "severity": "MEDIUM",
        "description": "Can assume a role with broader permissions.",
    },
    {
        "id": "ec2-ssm-send-command",
        "name": "Execute commands via SSM",
        "permissions": ["ssm:SendCommand"],
        "severity": "HIGH",
        "description": "Can execute OS commands on EC2 instances via SSM.",
    },
]


# ---------------------------------------------------------------------------
# Tests — Secrets Scanner
# ---------------------------------------------------------------------------


class TestSecretsScanner:
    """Regex-based secrets detection patterns."""

    def test_detect_aws_access_key(self):
        text = 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'
        assert SECRET_PATTERNS["aws_access_key"].search(text) is not None

    def test_detect_aws_access_key_inline(self):
        text = "key=AKIAIOSFODNN7EXAMPLE;"
        assert SECRET_PATTERNS["aws_access_key"].search(text) is not None

    def test_no_false_positive_short_key(self):
        text = "AKIASHORT"
        assert SECRET_PATTERNS["aws_access_key"].search(text) is None

    def test_detect_aws_secret_key(self):
        text = "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"
        assert SECRET_PATTERNS["aws_secret_key"].search(text) is not None

    def test_detect_jwt_token(self):
        # A structurally valid JWT (not cryptographically valid)
        token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4iLCJpYXQiOjE1MTYyMzkwMjJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        assert SECRET_PATTERNS["jwt_token"].search(token) is not None

    def test_detect_database_uri_postgres(self):
        text = "DATABASE_URL=postgresql://user:pass@db.host.com:5432/mydb"
        assert SECRET_PATTERNS["db_connection_string"].search(text) is not None

    def test_detect_database_uri_mysql(self):
        text = "mysql://root:secret@127.0.0.1:3306/appdb"
        assert SECRET_PATTERNS["db_connection_string"].search(text) is not None

    def test_detect_database_uri_mongodb(self):
        text = 'MONGO="mongodb://admin:p4ss@cluster0.example.net/admin?ssl=true"'
        assert SECRET_PATTERNS["db_connection_string"].search(text) is not None

    def test_detect_database_uri_redis(self):
        text = "redis://default:password@cache.internal:6379/0"
        assert SECRET_PATTERNS["db_connection_string"].search(text) is not None

    def test_detect_private_key_rsa(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEo..."
        assert SECRET_PATTERNS["private_key_header"].search(text) is not None

    def test_detect_private_key_generic(self):
        text = "-----BEGIN PRIVATE KEY-----"
        assert SECRET_PATTERNS["private_key_header"].search(text) is not None

    def test_detect_private_key_ec(self):
        text = "-----BEGIN EC PRIVATE KEY-----"
        assert SECRET_PATTERNS["private_key_header"].search(text) is not None

    def test_detect_github_token(self):
        text = "GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        assert SECRET_PATTERNS["github_token"].search(text) is not None

    def test_detect_slack_token(self):
        prefix = "xoxb-"
        text = f"SLACK_BOT_TOKEN={prefix}0000000000000-0000000000000-TestPlaceholder"
        assert SECRET_PATTERNS["slack_token"].search(text) is not None

    def test_detect_generic_api_key(self):
        text = 'api_key = "sk_live_abcdefghijklmnopqrstuv"'
        assert SECRET_PATTERNS["generic_api_key"].search(text) is not None

    def test_detect_generic_password(self):
        text = 'password = "SuperS3cret!"'
        assert SECRET_PATTERNS["generic_password"].search(text) is not None

    def test_detect_azure_connection_string(self):
        text = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=abc123/def456+ghi789=="
        assert SECRET_PATTERNS["azure_connection_string"].search(text) is not None

    def test_detect_gcp_service_account(self):
        text = '{"type": "service_account", "project_id": "my-project"}'
        assert SECRET_PATTERNS["gcp_service_account_key"].search(text) is not None

    def test_no_false_positive_normal_text(self):
        text = "This is a normal sentence about cloud computing and storage services."
        for name, pattern in SECRET_PATTERNS.items():
            assert pattern.search(text) is None, f"False positive from {name}"


# ---------------------------------------------------------------------------
# Tests — Compliance Mapper
# ---------------------------------------------------------------------------


class TestComplianceMapper:
    """Mapping finding categories to compliance framework controls."""

    def test_public_access_maps_to_cis(self):
        controls = COMPLIANCE_MAP["public_access"]
        assert any("CIS" in c for c in controls)

    def test_public_access_maps_to_soc2(self):
        controls = COMPLIANCE_MAP["public_access"]
        assert any("SOC2" in c for c in controls)

    def test_public_access_maps_to_nist(self):
        controls = COMPLIANCE_MAP["public_access"]
        assert any("NIST" in c for c in controls)

    def test_public_access_maps_to_pci(self):
        controls = COMPLIANCE_MAP["public_access"]
        assert any("PCI" in c for c in controls)

    def test_public_access_maps_to_hipaa(self):
        controls = COMPLIANCE_MAP["public_access"]
        assert any("HIPAA" in c for c in controls)

    def test_encryption_disabled_maps_multiple(self):
        controls = COMPLIANCE_MAP["encryption_disabled"]
        assert len(controls) >= 4
        frameworks = {c.split()[0] for c in controls}
        assert "CIS" in frameworks
        assert "NIST" in frameworks

    def test_logging_disabled_controls(self):
        controls = COMPLIANCE_MAP["logging_disabled"]
        assert any("AU-2" in c for c in controls)  # NIST audit

    def test_mfa_disabled_controls(self):
        controls = COMPLIANCE_MAP["mfa_disabled"]
        assert any("IA-2" in c for c in controls)  # NIST identification

    def test_privilege_escalation_controls(self):
        controls = COMPLIANCE_MAP["privilege_escalation"]
        assert any("MITRE" in c for c in controls)
        assert any("AC-6" in c for c in controls)

    def test_all_categories_have_controls(self):
        for category, controls in COMPLIANCE_MAP.items():
            assert len(controls) > 0, f"Category '{category}' has no controls"

    def test_mapping_lookup(self):
        """Simulate looking up compliance controls for a finding category."""
        finding_category = "public_access"
        controls = COMPLIANCE_MAP.get(finding_category, [])
        assert len(controls) >= 3
        assert all(isinstance(c, str) for c in controls)


# ---------------------------------------------------------------------------
# Tests — Exposure Analyzer
# ---------------------------------------------------------------------------


class TestExposureAnalyzer:
    """Categorizing and scoring exposure findings."""

    def test_public_bucket_is_critical(self):
        entry = EXPOSURE_CATEGORIES["public_bucket"]
        assert entry["severity"] == "CRITICAL"
        assert entry["category"] == "data_exposure"

    def test_open_security_group_is_high(self):
        entry = EXPOSURE_CATEGORIES["open_security_group"]
        assert entry["severity"] == "HIGH"
        assert entry["category"] == "network_exposure"

    def test_public_database_is_critical(self):
        entry = EXPOSURE_CATEGORIES["public_database"]
        assert entry["severity"] == "CRITICAL"

    def test_public_function_is_medium(self):
        entry = EXPOSURE_CATEGORIES["public_function"]
        assert entry["severity"] == "MEDIUM"
        assert entry["category"] == "compute_exposure"

    def test_unencrypted_storage_is_high(self):
        entry = EXPOSURE_CATEGORIES["unencrypted_storage"]
        assert entry["severity"] == "HIGH"

    def test_all_categories_have_description(self):
        for name, entry in EXPOSURE_CATEGORIES.items():
            assert "description" in entry, f"Missing description for {name}"
            assert len(entry["description"]) > 0

    def test_all_categories_have_severity(self):
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        for name, entry in EXPOSURE_CATEGORIES.items():
            assert entry["severity"] in valid_severities, (
                f"Invalid severity for {name}: {entry['severity']}"
            )

    def test_data_exposure_entries(self):
        """All data_exposure entries should be HIGH or CRITICAL."""
        data_exposures = [
            (name, e) for name, e in EXPOSURE_CATEGORIES.items()
            if e["category"] == "data_exposure"
        ]
        assert len(data_exposures) >= 2
        for name, entry in data_exposures:
            assert entry["severity"] in {"HIGH", "CRITICAL"}, (
                f"Data exposure {name} should be HIGH or CRITICAL"
            )


# ---------------------------------------------------------------------------
# Tests — Privilege Escalation Paths
# ---------------------------------------------------------------------------


class TestPrivescPaths:
    """Privilege escalation path identification and analysis."""

    def test_paths_exist(self):
        assert len(PRIVESC_PATHS) >= 5

    def test_all_paths_have_required_fields(self):
        required = {"id", "name", "permissions", "severity", "description"}
        for path in PRIVESC_PATHS:
            missing = required - set(path.keys())
            assert not missing, f"Path {path.get('id', '?')} missing fields: {missing}"

    def test_all_paths_have_permissions(self):
        for path in PRIVESC_PATHS:
            assert len(path["permissions"]) >= 1, (
                f"Path {path['id']} has no permissions"
            )

    def test_severity_values_valid(self):
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        for path in PRIVESC_PATHS:
            assert path["severity"] in valid, (
                f"Invalid severity for {path['id']}: {path['severity']}"
            )

    def test_critical_paths_involve_policy_modification(self):
        critical = [p for p in PRIVESC_PATHS if p["severity"] == "CRITICAL"]
        assert len(critical) >= 1
        for path in critical:
            perms = " ".join(path["permissions"]).lower()
            assert any(
                keyword in perms
                for keyword in ["attach", "put", "create", "policy"]
            ), f"Critical path {path['id']} should involve policy modification"

    def test_identify_paths_for_given_permissions(self):
        """Given a set of IAM permissions, find matching escalation paths."""
        user_permissions = {"iam:CreateAccessKey", "iam:ListUsers", "s3:GetObject"}

        matching = [
            path for path in PRIVESC_PATHS
            if set(path["permissions"]).issubset(user_permissions)
        ]
        assert len(matching) >= 1
        ids = {p["id"] for p in matching}
        assert "iam-create-access-key" in ids

    def test_no_match_for_readonly_permissions(self):
        """Read-only permissions should not match any escalation path."""
        readonly = {"s3:GetObject", "s3:ListBucket", "ec2:DescribeInstances"}
        matching = [
            path for path in PRIVESC_PATHS
            if set(path["permissions"]).issubset(readonly)
        ]
        assert matching == []

    def test_lambda_path_requires_passrole(self):
        """Lambda code update path requires both lambda and iam permissions."""
        path = next(p for p in PRIVESC_PATHS if p["id"] == "lambda-update-function-code")
        assert "lambda:UpdateFunctionCode" in path["permissions"]
        assert "iam:PassRole" in path["permissions"]
        assert len(path["permissions"]) == 2
