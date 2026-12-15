"""Compliance Mapper — maps security findings to compliance framework controls.

Supports CIS Benchmarks (AWS 2.0, Azure 2.1, GCP 2.0), SOC 2, PCI DSS,
and HIPAA.  Generates gap reports with per-control coverage percentages.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


class ComplianceFramework(str, Enum):
    """Supported compliance frameworks."""

    CIS_AWS_2_0 = "cis_aws_2.0"
    CIS_AZURE_2_1 = "cis_azure_2.1"
    CIS_GCP_2_0 = "cis_gcp_2.0"
    SOC2 = "soc2"
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"


class ControlStatus(str, Enum):
    """Status of a compliance control based on mapped findings."""

    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"


@dataclass
class ComplianceControl:
    """A single control within a compliance framework."""

    control_id: str
    title: str
    description: str
    framework: ComplianceFramework
    status: ControlStatus = ControlStatus.NOT_ASSESSED
    mapped_findings: list[Finding] = field(default_factory=list)
    mapped_rule_ids: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# CIS AWS Foundations Benchmark v2.0 controls
# ---------------------------------------------------------------------------

CIS_AWS_CONTROLS: dict[str, dict[str, str]] = {
    "1.1": {"title": "Maintain current contact details", "description": "Ensure contact information is current for the AWS account."},
    "1.4": {"title": "Ensure no root access key exists", "description": "The root account should not have active access keys."},
    "1.5": {"title": "Ensure MFA is enabled for the root account", "description": "Hardware or virtual MFA should be enabled for root."},
    "1.6": {"title": "Ensure hardware MFA is enabled for the root account", "description": "A hardware MFA device should protect the root account."},
    "1.7": {"title": "Eliminate use of the root account for administrative tasks", "description": "Root should not be used for daily operations."},
    "1.8": {"title": "Ensure IAM password policy requires minimum length of 14", "description": "Password policy should require at least 14 characters."},
    "1.9": {"title": "Ensure IAM password policy prevents password reuse", "description": "The password policy should remember at least 24 previous passwords."},
    "1.10": {"title": "Ensure MFA is enabled for all IAM users with console password", "description": "All IAM users with console access should have MFA."},
    "1.12": {"title": "Ensure credentials unused for 45 days are disabled", "description": "Remove or disable unused credentials."},
    "1.14": {"title": "Ensure access keys are rotated every 90 days", "description": "IAM access keys should be rotated within 90 days."},
    "1.15": {"title": "Ensure IAM users receive permissions only through groups", "description": "Users should inherit permissions from groups, not direct policies."},
    "1.16": {"title": "Ensure IAM policies with full admin privileges are not attached", "description": "No principal should have Action:* Resource:* without constraints."},
    "1.17": {"title": "Ensure a support role has been created", "description": "An IAM role for AWS Support access should exist."},
    "2.1.1": {"title": "Ensure S3 Bucket Policy is set to deny HTTP requests", "description": "S3 buckets should enforce TLS."},
    "2.1.2": {"title": "Ensure MFA Delete is enabled on S3 buckets", "description": "MFA Delete should be enabled for sensitive buckets."},
    "2.1.4": {"title": "Ensure all S3 buckets have public access blocked", "description": "S3 Block Public Access settings should be enabled."},
    "2.2.1": {"title": "Ensure EBS volume encryption is enabled", "description": "EBS volumes should be encrypted at rest."},
    "2.3.1": {"title": "Ensure RDS instances have encryption at rest enabled", "description": "RDS instances should use encrypted storage."},
    "3.1": {"title": "Ensure CloudTrail is enabled in all regions", "description": "CloudTrail should be enabled with multi-region logging."},
    "3.2": {"title": "Ensure CloudTrail log file validation is enabled", "description": "Log file integrity validation should be turned on."},
    "3.3": {"title": "Ensure the S3 bucket used by CloudTrail is not publicly accessible", "description": "CloudTrail S3 bucket should block public access."},
    "3.4": {"title": "Ensure CloudTrail trails are integrated with CloudWatch Logs", "description": "CloudTrail should send events to CloudWatch Logs."},
    "3.5": {"title": "Ensure AWS Config is enabled in all regions", "description": "AWS Config should be recording in all regions."},
    "3.6": {"title": "Ensure S3 bucket access logging is enabled on the CloudTrail bucket", "description": "S3 access logging for the CloudTrail bucket."},
    "3.7": {"title": "Ensure CloudTrail logs are encrypted with KMS CMK", "description": "CloudTrail should use a customer-managed KMS key."},
    "4.1": {"title": "Ensure unauthorized API calls are monitored", "description": "CloudWatch alarm for unauthorized API calls."},
    "4.3": {"title": "Ensure usage of root account is monitored", "description": "CloudWatch alarm for root account usage."},
    "4.4": {"title": "Ensure IAM policy changes are monitored", "description": "CloudWatch alarm for IAM policy changes."},
    "4.5": {"title": "Ensure CloudTrail configuration changes are monitored", "description": "CloudWatch alarm for CloudTrail changes."},
    "4.6": {"title": "Ensure AWS Console authentication failures are monitored", "description": "CloudWatch alarm for console auth failures."},
    "5.1": {"title": "Ensure no Network ACLs allow ingress from 0.0.0.0/0 to admin ports", "description": "NACLs should not allow unrestricted access to SSH/RDP."},
    "5.2": {"title": "Ensure no security groups allow ingress from 0.0.0.0/0 to admin ports", "description": "Security groups should restrict SSH (22) and RDP (3389)."},
    "5.3": {"title": "Ensure the default security group restricts all traffic", "description": "Default security groups should have no inbound/outbound rules."},
    "5.4": {"title": "Ensure VPC flow logging is enabled in all VPCs", "description": "VPC Flow Logs should be enabled."},
}

# ---------------------------------------------------------------------------
# CIS Azure Foundations Benchmark v2.1 controls
# ---------------------------------------------------------------------------

CIS_AZURE_CONTROLS: dict[str, dict[str, str]] = {
    "1.1.1": {"title": "Ensure Security Defaults or Conditional Access is configured", "description": "Azure AD should enforce security defaults or conditional access policies."},
    "1.1.2": {"title": "Ensure MFA is enabled for all users", "description": "Multi-factor authentication should be enforced for all users."},
    "1.1.4": {"title": "Ensure guest users are reviewed monthly", "description": "Guest accounts in Azure AD should be regularly audited."},
    "1.2.1": {"title": "Ensure Trusted Locations are defined", "description": "Named locations / trusted IPs should be configured."},
    "1.2.4": {"title": "Ensure Sign-in risk policy is configured", "description": "Azure AD Identity Protection sign-in risk policy."},
    "2.1.1": {"title": "Ensure Microsoft Defender for Servers is set to On", "description": "Defender for Cloud server protection."},
    "2.1.2": {"title": "Ensure Microsoft Defender for App Service is set to On", "description": "Defender for Cloud App Service protection."},
    "2.1.4": {"title": "Ensure Microsoft Defender for SQL Servers is set to On", "description": "Defender for Cloud SQL protection."},
    "2.1.7": {"title": "Ensure Microsoft Defender for Storage is set to On", "description": "Defender for Cloud storage protection."},
    "2.1.8": {"title": "Ensure Microsoft Defender for Key Vault is set to On", "description": "Defender for Cloud Key Vault protection."},
    "3.1": {"title": "Ensure Storage Account has Secure Transfer enabled", "description": "HTTPS should be enforced for storage accounts."},
    "3.2": {"title": "Ensure Storage Account has Infrastructure Encryption enabled", "description": "Double encryption for storage."},
    "3.7": {"title": "Ensure Storage Account has Public Network Access set to Disabled", "description": "Storage accounts should not be publicly accessible."},
    "3.9": {"title": "Ensure Storage Account has blob soft delete enabled", "description": "Soft delete for blob data protection."},
    "4.1.1": {"title": "Ensure Auditing is set to On for SQL servers", "description": "Azure SQL auditing should be enabled."},
    "4.1.2": {"title": "Ensure no SQL Databases allow ingress from 0.0.0.0/0", "description": "SQL firewalls should not allow all Azure IPs."},
    "4.2.1": {"title": "Ensure TDE is enabled on SQL databases", "description": "Transparent Data Encryption for SQL databases."},
    "5.1.1": {"title": "Ensure Diagnostic Settings are configured", "description": "Azure Monitor diagnostic settings should be enabled."},
    "5.2.1": {"title": "Ensure Activity Log Alert exists for Create Policy Assignment", "description": "Alert on policy assignment creation."},
    "6.1": {"title": "Ensure RDP access is restricted from the internet", "description": "NSGs should block RDP (3389) from 0.0.0.0/0."},
    "6.2": {"title": "Ensure SSH access is restricted from the internet", "description": "NSGs should block SSH (22) from 0.0.0.0/0."},
    "6.5": {"title": "Ensure Network Watcher is enabled", "description": "Network Watcher should be provisioned in all regions."},
    "7.1": {"title": "Ensure VM disks are encrypted", "description": "Virtual machine OS and data disks should use encryption."},
    "7.4": {"title": "Ensure unattached disks are encrypted", "description": "Orphaned disks should still be encrypted."},
    "9.1": {"title": "Ensure App Service Authentication is set on Azure Web App", "description": "Web apps should require authentication."},
    "9.2": {"title": "Ensure Web App redirects HTTP to HTTPS", "description": "Web apps should enforce HTTPS."},
    "9.3": {"title": "Ensure Web App is using the latest TLS version", "description": "Web apps should use TLS 1.2 or higher."},
}

# ---------------------------------------------------------------------------
# CIS GCP Foundations Benchmark v2.0 controls
# ---------------------------------------------------------------------------

CIS_GCP_CONTROLS: dict[str, dict[str, str]] = {
    "1.1": {"title": "Ensure corporate login credentials are used", "description": "Only managed organization accounts should be used."},
    "1.4": {"title": "Ensure no service account has admin privileges", "description": "Service accounts should not have Owner/Editor roles."},
    "1.5": {"title": "Ensure service account has no user-managed keys", "description": "Avoid creating user-managed SA keys when possible."},
    "1.6": {"title": "Ensure IAM bindings do not include allUsers or allAuthenticatedUsers", "description": "Prevent public access via IAM."},
    "1.7": {"title": "Ensure user-managed keys are rotated within 90 days", "description": "SA keys should be rotated regularly."},
    "1.8": {"title": "Ensure separation of duties for SA creation and key management", "description": "Different principals should create SAs vs. manage their keys."},
    "1.9": {"title": "Ensure KMS encryption keys are rotated within 90 days", "description": "CMEK rotation policy."},
    "2.1": {"title": "Ensure Cloud Audit Logging is configured properly", "description": "Data Access audit logs should be enabled for all services."},
    "2.2": {"title": "Ensure log metric filters and alerts exist for project ownership changes", "description": "Monitor project ownership assignments."},
    "2.3": {"title": "Ensure log metric filters and alerts exist for audit configuration changes", "description": "Monitor audit config modifications."},
    "2.12": {"title": "Ensure logging is enabled for Cloud DNS", "description": "DNS query logging should be turned on."},
    "3.1": {"title": "Ensure default network does not exist", "description": "The auto-created default VPC should be deleted."},
    "3.2": {"title": "Ensure legacy networks do not exist", "description": "No legacy-mode networks should remain."},
    "3.6": {"title": "Ensure SSH access is restricted from the internet", "description": "Firewall rules should not allow SSH from 0.0.0.0/0."},
    "3.7": {"title": "Ensure RDP access is restricted from the internet", "description": "Firewall rules should not allow RDP from 0.0.0.0/0."},
    "3.8": {"title": "Ensure VPC Flow Logs are enabled for every subnet", "description": "Flow logs should be enabled on all subnets."},
    "3.10": {"title": "Ensure firewall rules have descriptions", "description": "All firewall rules should include a description."},
    "4.1": {"title": "Ensure Cloud SQL instances are not publicly accessible", "description": "SQL instances should not have 0.0.0.0/0 authorized networks."},
    "4.2": {"title": "Ensure Cloud SQL instances have SSL enabled", "description": "requireSsl should be true."},
    "4.4": {"title": "Ensure Cloud SQL instances have automated backups configured", "description": "Automated backups should be enabled."},
    "5.1": {"title": "Ensure Compute instances do not have public IP addresses", "description": "Instances should use internal IPs and NAT."},
    "5.2": {"title": "Ensure Compute instances are not using default service account", "description": "Custom SAs should be used instead of the Compute Engine default SA."},
    "6.1": {"title": "Ensure Cloud Storage bucket is not publicly accessible", "description": "No allUsers or allAuthenticatedUsers in bucket IAM."},
    "6.2": {"title": "Ensure Cloud Storage bucket has uniform bucket-level access enabled", "description": "Uniform access should be used instead of ACLs."},
    "7.1": {"title": "Ensure GKE clusters have binary authorization enabled", "description": "Binary Authorization for container image verification."},
    "7.3": {"title": "Ensure GKE master authorized networks are enabled", "description": "Restrict API server access to authorized CIDRs."},
    "7.5": {"title": "Ensure GKE clusters are not using the default service account", "description": "GKE nodes should use a dedicated SA."},
    "7.10": {"title": "Ensure GKE clusters have network policy enabled", "description": "NetworkPolicy should be enforced."},
}

# ---------------------------------------------------------------------------
# SOC 2 Trust Services Criteria
# ---------------------------------------------------------------------------

SOC2_CONTROLS: dict[str, dict[str, str]] = {
    "CC6.1": {
        "title": "Logical and Physical Access Controls",
        "description": "The entity implements logical access security measures to protect against unauthorized access.",
    },
    "CC6.3": {
        "title": "Encryption of Data",
        "description": "The entity uses encryption to protect data at rest and in transit.",
    },
    "CC6.6": {
        "title": "System Boundaries",
        "description": "The entity implements controls to restrict access at system boundaries.",
    },
    "CC7.1": {
        "title": "System Monitoring",
        "description": "The entity monitors system components and operation of those components for anomalies.",
    },
    "CC7.2": {
        "title": "Incident Response",
        "description": "The entity monitors and evaluates the components for potential security incidents.",
    },
    "CC8.1": {
        "title": "Change Management",
        "description": "The entity authorizes, designs, develops, configures, documents, tests, approves, and implements changes.",
    },
}

# ---------------------------------------------------------------------------
# PCI DSS v4.0 requirements
# ---------------------------------------------------------------------------

PCI_DSS_CONTROLS: dict[str, dict[str, str]] = {
    "Req2": {
        "title": "Apply Secure Configurations to All System Components",
        "description": "Do not use vendor-supplied defaults for system passwords and other security parameters.",
    },
    "Req3": {
        "title": "Protect Stored Account Data",
        "description": "Protect stored cardholder data through encryption and access controls.",
    },
    "Req4": {
        "title": "Protect Cardholder Data with Strong Cryptography During Transmission",
        "description": "Encrypt transmission of cardholder data across open, public networks.",
    },
    "Req7": {
        "title": "Restrict Access to System Components and Cardholder Data by Business Need",
        "description": "Limit access to system components and cardholder data to only those whose job requires it.",
    },
    "Req8": {
        "title": "Identify Users and Authenticate Access to System Components",
        "description": "Identify and authenticate all access to system components, including MFA.",
    },
    "Req10": {
        "title": "Log and Monitor All Access to System Components and Cardholder Data",
        "description": "Log all access to system components and cardholder data for auditing.",
    },
}

# ---------------------------------------------------------------------------
# HIPAA Security Rule
# ---------------------------------------------------------------------------

HIPAA_CONTROLS: dict[str, dict[str, str]] = {
    "164.312(a)": {
        "title": "Access Control",
        "description": "Implement technical policies and procedures for ePHI access control.",
    },
    "164.312(c)": {
        "title": "Integrity",
        "description": "Implement policies and procedures to protect ePHI from improper alteration or destruction.",
    },
    "164.312(d)": {
        "title": "Authentication",
        "description": "Implement procedures to verify that a person or entity seeking access to ePHI is who they claim.",
    },
    "164.312(e)": {
        "title": "Transmission Security",
        "description": "Implement technical security measures to guard against unauthorized access to ePHI during electronic transmission.",
    },
}

# ---------------------------------------------------------------------------
# Master control registry
# ---------------------------------------------------------------------------

FRAMEWORK_CONTROLS: dict[ComplianceFramework, dict[str, dict[str, str]]] = {
    ComplianceFramework.CIS_AWS_2_0: CIS_AWS_CONTROLS,
    ComplianceFramework.CIS_AZURE_2_1: CIS_AZURE_CONTROLS,
    ComplianceFramework.CIS_GCP_2_0: CIS_GCP_CONTROLS,
    ComplianceFramework.SOC2: SOC2_CONTROLS,
    ComplianceFramework.PCI_DSS: PCI_DSS_CONTROLS,
    ComplianceFramework.HIPAA: HIPAA_CONTROLS,
}

# ---------------------------------------------------------------------------
# Compliance mapping: finding rule_id -> list of (framework, control_id)
# ---------------------------------------------------------------------------

COMPLIANCE_MAP: dict[str, list[tuple[str, str]]] = {
    # --- IAM & Access Control ---
    "iam-root-access-key": [
        ("cis_aws_2.0", "1.4"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "iam-root-mfa": [
        ("cis_aws_2.0", "1.5"),
        ("cis_aws_2.0", "1.6"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(d)"),
    ],
    "iam-root-usage": [
        ("cis_aws_2.0", "1.7"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
    ],
    "iam-password-policy-length": [
        ("cis_aws_2.0", "1.8"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(d)"),
    ],
    "iam-password-policy-reuse": [
        ("cis_aws_2.0", "1.9"),
        ("pci_dss", "Req8"),
    ],
    "iam-user-mfa": [
        ("cis_aws_2.0", "1.10"),
        ("cis_azure_2.1", "1.1.2"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(d)"),
    ],
    "iam-unused-credentials": [
        ("cis_aws_2.0", "1.12"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
    ],
    "iam-key-rotation": [
        ("cis_aws_2.0", "1.14"),
        ("cis_gcp_2.0", "1.7"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
    ],
    "iam-user-direct-policies": [
        ("cis_aws_2.0", "1.15"),
        ("soc2", "CC6.1"),
    ],
    "iam-admin-policy-attached": [
        ("cis_aws_2.0", "1.16"),
        ("cis_gcp_2.0", "1.4"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req7"),
        ("hipaa", "164.312(a)"),
    ],
    "iam-support-role": [
        ("cis_aws_2.0", "1.17"),
    ],
    "iam-public-access": [
        ("cis_gcp_2.0", "1.6"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req7"),
        ("hipaa", "164.312(a)"),
    ],
    "iam-sa-user-managed-keys": [
        ("cis_gcp_2.0", "1.5"),
        ("soc2", "CC6.1"),
    ],
    "iam-separation-of-duties": [
        ("cis_gcp_2.0", "1.8"),
        ("soc2", "CC6.1"),
    ],

    # --- Storage & Encryption ---
    "s3-deny-http": [
        ("cis_aws_2.0", "2.1.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req4"),
        ("hipaa", "164.312(e)"),
    ],
    "s3-mfa-delete": [
        ("cis_aws_2.0", "2.1.2"),
        ("soc2", "CC6.3"),
    ],
    "s3-block-public-access": [
        ("cis_aws_2.0", "2.1.4"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "ebs-encryption": [
        ("cis_aws_2.0", "2.2.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
        ("hipaa", "164.312(a)"),
    ],
    "rds-encryption-at-rest": [
        ("cis_aws_2.0", "2.3.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
        ("hipaa", "164.312(a)"),
    ],
    "storage-secure-transfer": [
        ("cis_azure_2.1", "3.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req4"),
        ("hipaa", "164.312(e)"),
    ],
    "storage-infrastructure-encryption": [
        ("cis_azure_2.1", "3.2"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
    ],
    "storage-public-access": [
        ("cis_azure_2.1", "3.7"),
        ("cis_gcp_2.0", "6.1"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "storage-soft-delete": [
        ("cis_azure_2.1", "3.9"),
        ("soc2", "CC6.3"),
    ],
    "storage-uniform-access": [
        ("cis_gcp_2.0", "6.2"),
        ("soc2", "CC6.1"),
    ],
    "vm-disk-encryption": [
        ("cis_azure_2.1", "7.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
        ("hipaa", "164.312(a)"),
    ],
    "kms-key-rotation": [
        ("cis_gcp_2.0", "1.9"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
    ],

    # --- Logging & Monitoring ---
    "cloudtrail-enabled": [
        ("cis_aws_2.0", "3.1"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
        ("hipaa", "164.312(c)"),
    ],
    "cloudtrail-log-validation": [
        ("cis_aws_2.0", "3.2"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
        ("hipaa", "164.312(c)"),
    ],
    "cloudtrail-bucket-public": [
        ("cis_aws_2.0", "3.3"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req10"),
    ],
    "cloudtrail-cloudwatch": [
        ("cis_aws_2.0", "3.4"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "config-enabled": [
        ("cis_aws_2.0", "3.5"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "cloudtrail-bucket-logging": [
        ("cis_aws_2.0", "3.6"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "cloudtrail-kms-encryption": [
        ("cis_aws_2.0", "3.7"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
    ],
    "monitoring-unauthorized-api": [
        ("cis_aws_2.0", "4.1"),
        ("soc2", "CC7.1"),
        ("soc2", "CC7.2"),
        ("pci_dss", "Req10"),
    ],
    "monitoring-root-usage": [
        ("cis_aws_2.0", "4.3"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "monitoring-iam-changes": [
        ("cis_aws_2.0", "4.4"),
        ("soc2", "CC7.1"),
        ("soc2", "CC8.1"),
        ("pci_dss", "Req10"),
    ],
    "monitoring-cloudtrail-changes": [
        ("cis_aws_2.0", "4.5"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "monitoring-console-auth-failures": [
        ("cis_aws_2.0", "4.6"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "audit-logging": [
        ("cis_gcp_2.0", "2.1"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
        ("hipaa", "164.312(c)"),
    ],
    "diagnostic-settings": [
        ("cis_azure_2.1", "5.1.1"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "dns-logging": [
        ("cis_gcp_2.0", "2.12"),
        ("soc2", "CC7.1"),
    ],

    # --- Network Security ---
    "nacl-admin-ports": [
        ("cis_aws_2.0", "5.1"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "sg-admin-ports": [
        ("cis_aws_2.0", "5.2"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "sg-default-restrict": [
        ("cis_aws_2.0", "5.3"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req2"),
    ],
    "vpc-flow-logs": [
        ("cis_aws_2.0", "5.4"),
        ("cis_gcp_2.0", "3.8"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "nsg-rdp-restricted": [
        ("cis_azure_2.1", "6.1"),
        ("cis_gcp_2.0", "3.7"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "nsg-ssh-restricted": [
        ("cis_azure_2.1", "6.2"),
        ("cis_gcp_2.0", "3.6"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "network-watcher-enabled": [
        ("cis_azure_2.1", "6.5"),
        ("soc2", "CC7.1"),
    ],
    "default-network-exists": [
        ("cis_gcp_2.0", "3.1"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req2"),
    ],
    "legacy-network-exists": [
        ("cis_gcp_2.0", "3.2"),
        ("soc2", "CC6.6"),
    ],
    "firewall-rule-description": [
        ("cis_gcp_2.0", "3.10"),
        ("soc2", "CC8.1"),
    ],

    # --- Database ---
    "sql-auditing": [
        ("cis_azure_2.1", "4.1.1"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "sql-public-access": [
        ("cis_azure_2.1", "4.1.2"),
        ("cis_gcp_2.0", "4.1"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "sql-tde": [
        ("cis_azure_2.1", "4.2.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
    ],
    "sql-ssl-enabled": [
        ("cis_gcp_2.0", "4.2"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req4"),
        ("hipaa", "164.312(e)"),
    ],
    "sql-automated-backups": [
        ("cis_gcp_2.0", "4.4"),
        ("soc2", "CC6.3"),
    ],

    # --- Compute ---
    "compute-public-ip": [
        ("cis_gcp_2.0", "5.1"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "compute-default-sa": [
        ("cis_gcp_2.0", "5.2"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req2"),
    ],

    # --- Web Apps ---
    "webapp-authentication": [
        ("cis_azure_2.1", "9.1"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(d)"),
    ],
    "webapp-https-redirect": [
        ("cis_azure_2.1", "9.2"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req4"),
        ("hipaa", "164.312(e)"),
    ],
    "webapp-tls-version": [
        ("cis_azure_2.1", "9.3"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req4"),
        ("hipaa", "164.312(e)"),
    ],

    # --- Kubernetes ---
    "gke-binary-authorization": [
        ("cis_gcp_2.0", "7.1"),
        ("soc2", "CC8.1"),
    ],
    "gke-master-authorized-networks": [
        ("cis_gcp_2.0", "7.3"),
        ("soc2", "CC6.6"),
        ("pci_dss", "Req7"),
    ],
    "gke-default-sa": [
        ("cis_gcp_2.0", "7.5"),
        ("soc2", "CC6.1"),
        ("pci_dss", "Req2"),
    ],
    "gke-network-policy": [
        ("cis_gcp_2.0", "7.10"),
        ("soc2", "CC6.6"),
    ],

    # --- Defender ---
    "defender-servers": [
        ("cis_azure_2.1", "2.1.1"),
        ("soc2", "CC7.1"),
    ],
    "defender-appservice": [
        ("cis_azure_2.1", "2.1.2"),
        ("soc2", "CC7.1"),
    ],
    "defender-sql": [
        ("cis_azure_2.1", "2.1.4"),
        ("soc2", "CC7.1"),
        ("pci_dss", "Req10"),
    ],
    "defender-storage": [
        ("cis_azure_2.1", "2.1.7"),
        ("soc2", "CC7.1"),
    ],
    "defender-keyvault": [
        ("cis_azure_2.1", "2.1.8"),
        ("soc2", "CC7.1"),
    ],

    # --- Secrets (from secrets scanner) ---
    "secrets-aws_access_key": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-aws_secret_key": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-azure_connection_string": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-gcp_service_account_key": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-private_key": [
        ("soc2", "CC6.1"),
        ("soc2", "CC6.3"),
        ("pci_dss", "Req3"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-database_uri": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req3"),
        ("pci_dss", "Req8"),
        ("hipaa", "164.312(a)"),
    ],
    "secrets-generic_secret": [
        ("soc2", "CC6.1"),
        ("pci_dss", "Req8"),
    ],
}


class ComplianceMapper:
    """Maps security findings to compliance framework controls.

    Provides mapping, gap analysis, and coverage reporting across
    CIS Benchmarks, SOC 2, PCI DSS, and HIPAA.
    """

    def __init__(
        self,
        extra_mappings: Optional[dict[str, list[tuple[str, str]]]] = None,
    ) -> None:
        """Initialize the mapper.

        Args:
            extra_mappings: Additional rule_id -> [(framework, control_id)]
                mappings to merge with the built-in :data:`COMPLIANCE_MAP`.
        """
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        self.compliance_map: dict[str, list[tuple[str, str]]] = dict(COMPLIANCE_MAP)
        if extra_mappings:
            for rule_id, controls in extra_mappings.items():
                existing = self.compliance_map.get(rule_id, [])
                existing.extend(controls)
                self.compliance_map[rule_id] = existing

    # ------------------------------------------------------------------
    # Map findings to frameworks
    # ------------------------------------------------------------------

    def map_findings(
        self,
        findings: list[Finding],
        frameworks: list[str],
    ) -> dict[str, Any]:
        """Map findings to the specified compliance frameworks.

        Args:
            findings: List of :class:`Finding` objects from scanners/analyzers.
            frameworks: List of framework identifiers (see
                :class:`ComplianceFramework` values).

        Returns:
            Dict keyed by framework name, each containing a dict of controls
            with their status and mapped findings::

                {
                    "cis_aws_2.0": {
                        "1.4": {
                            "control_id": "1.4",
                            "title": "...",
                            "status": "fail",
                            "findings": [...],
                            "finding_count": 2,
                        },
                        ...
                    },
                    ...
                }
        """
        result: dict[str, dict[str, Any]] = {}

        # Normalize framework identifiers
        fw_set: set[str] = set()
        for fw in frameworks:
            normalized = fw.lower().strip().replace(" ", "_")
            # Support aliases
            aliases: dict[str, str] = {
                "cis_aws": "cis_aws_2.0",
                "cis_azure": "cis_azure_2.1",
                "cis_gcp": "cis_gcp_2.0",
                "soc2": "soc2",
                "soc_2": "soc2",
                "pci": "pci_dss",
                "pci_dss": "pci_dss",
                "hipaa": "hipaa",
            }
            fw_set.add(aliases.get(normalized, normalized))

        # Initialize framework control structures
        for fw_name in fw_set:
            try:
                fw_enum = ComplianceFramework(fw_name)
            except ValueError:
                self.logger.warning("Unknown framework: %s", fw_name)
                continue

            controls = FRAMEWORK_CONTROLS.get(fw_enum, {})
            result[fw_name] = {}
            for cid, cinfo in controls.items():
                result[fw_name][cid] = {
                    "control_id": cid,
                    "title": cinfo["title"],
                    "description": cinfo["description"],
                    "status": ControlStatus.NOT_ASSESSED.value,
                    "findings": [],
                    "finding_count": 0,
                }

        # Map each finding to its controls
        for finding in findings:
            rule_id = getattr(finding, "rule_id", "")
            if not rule_id:
                continue

            mappings = self.compliance_map.get(rule_id, [])
            for fw_name, control_id in mappings:
                if fw_name not in result:
                    continue
                if control_id not in result[fw_name]:
                    continue

                control = result[fw_name][control_id]
                control["findings"].append(self._finding_to_dict(finding))
                control["finding_count"] += 1

        # Determine control status based on mapped findings
        for fw_name, controls in result.items():
            for cid, control in controls.items():
                if control["finding_count"] == 0:
                    # Check if any rule_id maps to this control
                    has_mapping = any(
                        (fw_name, cid) in self.compliance_map.get(rid, [])
                        for rid in self.compliance_map
                    )
                    control["status"] = (
                        ControlStatus.PASS.value
                        if has_mapping
                        else ControlStatus.NOT_ASSESSED.value
                    )
                else:
                    # Has findings = control has failures
                    severities = [
                        f.get("severity", "info") for f in control["findings"]
                    ]
                    if any(s in ("critical", "high") for s in severities):
                        control["status"] = ControlStatus.FAIL.value
                    else:
                        control["status"] = ControlStatus.PARTIAL.value

        return result

    # ------------------------------------------------------------------
    # Gap report
    # ------------------------------------------------------------------

    def generate_gap_report(
        self,
        findings: list[Finding],
        frameworks: list[str],
    ) -> dict[str, Any]:
        """Generate a compliance gap report with coverage percentages.

        Args:
            findings: List of :class:`Finding` objects.
            frameworks: List of framework identifiers.

        Returns:
            Dict with per-framework gap analysis::

                {
                    "summary": {
                        "total_frameworks": 2,
                        "total_controls_assessed": 45,
                        "overall_compliance_pct": 72.5,
                    },
                    "frameworks": {
                        "cis_aws_2.0": {
                            "total_controls": 30,
                            "passing": 20,
                            "failing": 8,
                            "partial": 2,
                            "not_assessed": 0,
                            "compliance_pct": 66.7,
                            "controls": { ... },  # same as map_findings
                            "gaps": [ ... ],  # list of failing controls
                        },
                        ...
                    },
                }
        """
        mapped = self.map_findings(findings, frameworks)

        report: dict[str, Any] = {
            "summary": {
                "total_frameworks": len(mapped),
                "total_controls_assessed": 0,
                "total_passing": 0,
                "total_failing": 0,
                "total_partial": 0,
                "total_not_assessed": 0,
                "overall_compliance_pct": 0.0,
            },
            "frameworks": {},
        }

        total_assessed = 0
        total_passing = 0
        total_failing = 0
        total_partial = 0
        total_not_assessed = 0

        for fw_name, controls in mapped.items():
            fw_total = len(controls)
            fw_pass = sum(
                1 for c in controls.values() if c["status"] == ControlStatus.PASS.value
            )
            fw_fail = sum(
                1 for c in controls.values() if c["status"] == ControlStatus.FAIL.value
            )
            fw_partial = sum(
                1 for c in controls.values()
                if c["status"] == ControlStatus.PARTIAL.value
            )
            fw_na = sum(
                1 for c in controls.values()
                if c["status"] == ControlStatus.NOT_ASSESSED.value
            )

            assessed = fw_total - fw_na
            compliance_pct = (
                round((fw_pass / assessed) * 100, 1) if assessed > 0 else 0.0
            )

            gaps = [
                {
                    "control_id": c["control_id"],
                    "title": c["title"],
                    "finding_count": c["finding_count"],
                    "severity_summary": self._severity_summary(c["findings"]),
                }
                for c in controls.values()
                if c["status"] in (ControlStatus.FAIL.value, ControlStatus.PARTIAL.value)
            ]
            # Sort gaps by finding count descending
            gaps.sort(key=lambda g: g["finding_count"], reverse=True)

            report["frameworks"][fw_name] = {
                "total_controls": fw_total,
                "passing": fw_pass,
                "failing": fw_fail,
                "partial": fw_partial,
                "not_assessed": fw_na,
                "compliance_pct": compliance_pct,
                "controls": controls,
                "gaps": gaps,
            }

            total_assessed += assessed
            total_passing += fw_pass
            total_failing += fw_fail
            total_partial += fw_partial
            total_not_assessed += fw_na

        report["summary"]["total_controls_assessed"] = total_assessed
        report["summary"]["total_passing"] = total_passing
        report["summary"]["total_failing"] = total_failing
        report["summary"]["total_partial"] = total_partial
        report["summary"]["total_not_assessed"] = total_not_assessed
        report["summary"]["overall_compliance_pct"] = (
            round((total_passing / total_assessed) * 100, 1)
            if total_assessed > 0
            else 0.0
        )

        return report

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _finding_to_dict(finding: Finding) -> dict[str, Any]:
        """Convert a Finding to a serializable dict for the report."""
        return {
            "rule_id": getattr(finding, "rule_id", ""),
            "title": getattr(finding, "title", ""),
            "severity": (
                getattr(finding, "severity", "").value
                if hasattr(getattr(finding, "severity", None), "value")
                else str(getattr(finding, "severity", ""))
            ),
            "resource_id": getattr(finding, "resource_id", ""),
            "description": getattr(finding, "description", ""),
        }

    @staticmethod
    def _severity_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
        """Count findings by severity level."""
        summary: dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "unknown")
            summary[sev] = summary.get(sev, 0) + 1
        return summary

    def get_controls_for_rule(self, rule_id: str) -> list[dict[str, Any]]:
        """Look up which compliance controls a given rule_id maps to.

        Args:
            rule_id: The finding rule identifier.

        Returns:
            List of dicts with *framework*, *control_id*, *title*, and
            *description* keys.
        """
        mappings = self.compliance_map.get(rule_id, [])
        results: list[dict[str, Any]] = []
        for fw_name, cid in mappings:
            try:
                fw_enum = ComplianceFramework(fw_name)
            except ValueError:
                continue
            controls = FRAMEWORK_CONTROLS.get(fw_enum, {})
            cinfo = controls.get(cid, {})
            results.append(
                {
                    "framework": fw_name,
                    "control_id": cid,
                    "title": cinfo.get("title", ""),
                    "description": cinfo.get("description", ""),
                }
            )
        return results

    def get_rules_for_control(
        self, framework: str, control_id: str
    ) -> list[str]:
        """Look up which rule_ids map to a given control.

        Args:
            framework: Framework identifier (e.g., ``cis_aws_2.0``).
            control_id: The control identifier within the framework.

        Returns:
            List of rule_id strings.
        """
        return [
            rid
            for rid, mappings in self.compliance_map.items()
            if (framework, control_id) in mappings
        ]

    @staticmethod
    def list_frameworks() -> list[dict[str, Any]]:
        """Return metadata about all supported compliance frameworks."""
        return [
            {
                "id": fw.value,
                "name": fw.name,
                "control_count": len(FRAMEWORK_CONTROLS.get(fw, {})),
            }
            for fw in ComplianceFramework
        ]
