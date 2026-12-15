"""GCP Cloud Storage security scanner - bucket configuration and access controls."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud import storage
    HAS_STORAGE = True
except ImportError:
    HAS_STORAGE = False

try:
    from google.api_core.exceptions import (
        Forbidden,
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False

# Public member identifiers in IAM policies
PUBLIC_MEMBERS = frozenset({
    "allUsers",
    "allAuthenticatedUsers",
})


class StorageScanner:
    """Scans GCS buckets for security misconfigurations.

    Checks for public access, encryption, versioning, logging,
    retention policies, lifecycle rules, and uniform bucket-level access.
    """

    SERVICE = "storage"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Cloud Storage security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: Ignored for storage (global bucket listing, region per bucket).

        Returns:
            List of storage-related security findings.
        """
        if not HAS_STORAGE:
            logger.warning(
                "google-cloud-storage not installed. "
                "Install with: pip install google-cloud-storage"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_buckets(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning buckets: %s", e)

        return findings

    def scan_buckets(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan all GCS buckets for security issues.

        Checks:
        - Public access via IAM bindings (allUsers/allAuthenticatedUsers)
        - Uniform bucket-level access enforcement
        - Encryption (CMEK vs Google-managed default)
        - Retention policy presence
        - Versioning enabled
        - Access logging enabled
        - Lifecycle rules configured
        """
        findings: list[Finding] = []
        client = storage.Client(project=project_id, credentials=credentials)

        try:
            buckets = list(client.list_buckets())
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing buckets: %s", e)
            return findings
        except Forbidden as e:
            logger.error("Forbidden listing buckets: %s", e)
            return findings

        for bucket in buckets:
            resource = CloudResource(
                uid=bucket.id or bucket.name,
                name=bucket.name,
                resource_type="gcp/storage/bucket",
                region=bucket.location or "unknown",
                arn=f"gs://{bucket.name}",
                tags=dict(bucket.labels) if bucket.labels else {},
            )

            # Check uniform bucket-level access
            iam_config = bucket.iam_configuration
            uniform_access_enabled = False
            if iam_config and hasattr(iam_config, "uniform_bucket_level_access_enabled"):
                uniform_access_enabled = iam_config.uniform_bucket_level_access_enabled
            elif iam_config and hasattr(iam_config, "bucket_policy_only_enabled"):
                uniform_access_enabled = iam_config.bucket_policy_only_enabled

            if not uniform_access_enabled:
                findings.append(Finding(
                    uid=f"gcp-storage-no-uniform-access-{bucket.name}",
                    title="Bucket lacks uniform bucket-level access",
                    description=(
                        f"Bucket '{bucket.name}' does not have uniform "
                        "bucket-level access enabled. This means object-level "
                        "ACLs can override bucket-level IAM policies, creating "
                        "inconsistent access control."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable uniform bucket-level access to enforce "
                        "consistent IAM-only access control. This disables "
                        "object ACLs."
                    ),
                ))

            # Check public access via IAM policy
            try:
                policy = bucket.get_iam_policy(requested_policy_version=3)
                for binding in policy.bindings:
                    for member in binding.get("members", []):
                        if member in PUBLIC_MEMBERS:
                            findings.append(Finding(
                                uid=f"gcp-storage-public-{bucket.name}-{member}",
                                title="Publicly accessible storage bucket",
                                description=(
                                    f"Bucket '{bucket.name}' has public access "
                                    f"via '{member}' with role "
                                    f"'{binding.get('role', 'unknown')}'. "
                                    "This exposes data to the internet."
                                ),
                                severity=Severity.CRITICAL,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=resource,
                                recommendation=(
                                    f"Remove '{member}' from bucket IAM policy. "
                                    "Use specific IAM principals for access control. "
                                    "Enable the organization policy constraint "
                                    "storage.publicAccessPrevention."
                                ),
                            ))
            except (PermissionDenied, Forbidden) as e:
                logger.warning(
                    "Cannot read IAM policy for bucket %s: %s", bucket.name, e
                )

            # Check encryption - CMEK vs Google-managed
            default_kms_key = bucket.default_kms_key_name
            if not default_kms_key:
                findings.append(Finding(
                    uid=f"gcp-storage-no-cmek-{bucket.name}",
                    title="Bucket not encrypted with customer-managed key",
                    description=(
                        f"Bucket '{bucket.name}' uses Google-managed "
                        "encryption instead of a Customer-Managed Encryption "
                        "Key (CMEK). CMEK provides additional control over "
                        "data encryption."
                    ),
                    severity=Severity.LOW,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Configure a Cloud KMS key as the default encryption "
                        "key for the bucket to maintain control over the "
                        "encryption lifecycle."
                    ),
                ))

            # Check retention policy
            retention_policy = bucket.retention_policy
            if not retention_policy or not getattr(retention_policy, "retention_period", None):
                # Also check via the retention_period attribute directly
                retention_period = getattr(bucket, "retention_period", None)
                if not retention_period:
                    findings.append(Finding(
                        uid=f"gcp-storage-no-retention-{bucket.name}",
                        title="Bucket has no retention policy",
                        description=(
                            f"Bucket '{bucket.name}' does not have a retention "
                            "policy configured. Without retention, objects can "
                            "be immediately deleted or overwritten."
                        ),
                        severity=Severity.LOW,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Configure a retention policy to prevent premature "
                            "deletion of objects, especially for compliance "
                            "and audit data."
                        ),
                    ))

            # Check versioning
            versioning_enabled = bucket.versioning_enabled
            if not versioning_enabled:
                findings.append(Finding(
                    uid=f"gcp-storage-no-versioning-{bucket.name}",
                    title="Bucket versioning not enabled",
                    description=(
                        f"Bucket '{bucket.name}' does not have object "
                        "versioning enabled. Without versioning, deleted or "
                        "overwritten objects cannot be recovered."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable object versioning to protect against "
                        "accidental deletion or overwriting of data."
                    ),
                ))

            # Check access logging
            if not bucket.logging:
                findings.append(Finding(
                    uid=f"gcp-storage-no-logging-{bucket.name}",
                    title="Bucket access logging not enabled",
                    description=(
                        f"Bucket '{bucket.name}' does not have access "
                        "logging configured. Access logs are critical for "
                        "security monitoring and incident response."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable access logging by setting a log bucket. "
                        "Consider using Cloud Audit Logs for comprehensive "
                        "data access logging."
                    ),
                ))

            # Check lifecycle rules
            lifecycle_rules = bucket.lifecycle_rules
            if not lifecycle_rules or len(list(lifecycle_rules)) == 0:
                findings.append(Finding(
                    uid=f"gcp-storage-no-lifecycle-{bucket.name}",
                    title="Bucket has no lifecycle rules",
                    description=(
                        f"Bucket '{bucket.name}' does not have lifecycle "
                        "management rules configured. Without lifecycle rules, "
                        "old data accumulates indefinitely."
                    ),
                    severity=Severity.LOW,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Configure lifecycle rules to automatically transition "
                        "or delete old objects, reducing storage costs and "
                        "data exposure."
                    ),
                ))

        return findings
