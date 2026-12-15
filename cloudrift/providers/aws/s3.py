"""S3 bucket security scanner."""

from __future__ import annotations

import json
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


class S3Scanner:
    """Scans S3 buckets for security misconfigurations."""

    SERVICE = "s3"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("s3", region_name=region)
        self._account_id = account_id
        self._region = region
        return self.scan_buckets()

    def scan_buckets(self) -> list[Finding]:
        findings: list[Finding] = []

        try:
            buckets = self._client.list_buckets().get("Buckets", [])
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to list S3 buckets: %s", exc)
            return findings

        for bucket in buckets:
            bucket_name = bucket["Name"]
            resource = self._resource(bucket_name)

            # Determine bucket region
            try:
                loc = self._client.get_bucket_location(Bucket=bucket_name)
                bucket_region = loc.get("LocationConstraint") or "us-east-1"
            except botocore.exceptions.ClientError:
                bucket_region = "unknown"

            resource = CloudResource(
                provider="aws",
                service=self.SERVICE,
                resource_type="bucket",
                resource_id=bucket_name,
                resource_name=bucket_name,
                region=bucket_region,
            )

            findings.extend(self._check_public_access_block(bucket_name, resource))
            findings.extend(self._check_bucket_acl(bucket_name, resource))
            findings.extend(self._check_bucket_policy(bucket_name, resource))
            findings.extend(self._check_bucket_policy_status(bucket_name, resource))
            findings.extend(self._check_encryption(bucket_name, resource))
            findings.extend(self._check_logging(bucket_name, resource))
            findings.extend(self._check_versioning(bucket_name, resource))
            findings.extend(self._check_cors(bucket_name, resource))

        return findings

    def _check_public_access_block(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            config = self._client.get_public_access_block(Bucket=bucket_name)["PublicAccessBlockConfiguration"]
            checks = {
                "BlockPublicAcls": "block new public ACLs",
                "IgnorePublicAcls": "ignore existing public ACLs",
                "BlockPublicPolicy": "block new public bucket policies",
                "RestrictPublicBuckets": "restrict public bucket access",
            }
            disabled = [desc for key, desc in checks.items() if not config.get(key, False)]
            if disabled:
                findings.append(Finding(
                    id=f"s3-public-access-block-incomplete-{bucket_name}",
                    title=f"Bucket '{bucket_name}' has incomplete public access block",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Bucket {bucket_name} does not fully block public access. "
                        f"Disabled settings: {', '.join(disabled)}."
                    ),
                    impact="Objects could be made publicly accessible through the unblocked mechanism.",
                    remediation="Enable all four public access block settings.",
                    compliance=["CIS-2.1.5"],
                ))
        except botocore.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                findings.append(Finding(
                    id=f"s3-no-public-access-block-{bucket_name}",
                    title=f"Bucket '{bucket_name}' has no public access block configuration",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=f"Bucket {bucket_name} has no public access block at all.",
                    impact="ACLs and bucket policies can expose data to the public internet.",
                    remediation="Enable S3 Block Public Access for this bucket.",
                    compliance=["CIS-2.1.5"],
                ))
        return findings

    def _check_bucket_acl(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            acl = self._client.get_bucket_acl(Bucket=bucket_name)
            public_uris = {
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            }
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if uri in public_uris:
                    perm = grant.get("Permission", "UNKNOWN")
                    is_all_users = "AllUsers" in uri
                    findings.append(Finding(
                        id=f"s3-public-acl-{bucket_name}-{perm}",
                        title=f"Bucket '{bucket_name}' grants '{perm}' to {'everyone' if is_all_users else 'authenticated AWS users'}",
                        severity=Severity.CRITICAL if is_all_users else Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Bucket {bucket_name} ACL grants {perm} to "
                            f"{'all internet users' if is_all_users else 'any authenticated AWS user'} "
                            f"via the {uri.split('/')[-1]} group."
                        ),
                        impact="Sensitive data in the bucket is exposed to unauthorized parties.",
                        remediation="Remove public ACL grants and use bucket policies with explicit principals.",
                    ))
        except botocore.exceptions.ClientError as exc:
            logger.debug("Could not get ACL for %s: %s", bucket_name, exc)
        return findings

    def _check_bucket_policy(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            policy_str = self._client.get_bucket_policy(Bucket=bucket_name)["Policy"]
            policy = json.loads(policy_str)
            for stmt in policy.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal", {})
                if principal == "*" or principal == {"AWS": "*"}:
                    condition = stmt.get("Condition", {})
                    if not condition:
                        actions = stmt.get("Action", [])
                        if isinstance(actions, str):
                            actions = [actions]
                        findings.append(Finding(
                            id=f"s3-public-policy-{bucket_name}",
                            title=f"Bucket '{bucket_name}' policy allows public access",
                            severity=Severity.CRITICAL,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Bucket {bucket_name} has a policy statement with Principal:* "
                                f"and no conditions, granting actions: {', '.join(actions)} to everyone."
                            ),
                            impact="Anyone on the internet can perform the granted actions on this bucket.",
                            remediation="Restrict the bucket policy principal to specific accounts or services.",
                            evidence={"statement": stmt},
                        ))
        except botocore.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                logger.debug("Could not get policy for %s: %s", bucket_name, exc)
        return findings

    def _check_bucket_policy_status(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            status = self._client.get_bucket_policy_status(Bucket=bucket_name)["PolicyStatus"]
            if status.get("IsPublic", False):
                findings.append(Finding(
                    id=f"s3-policy-is-public-{bucket_name}",
                    title=f"Bucket '{bucket_name}' policy is marked as public by AWS",
                    severity=Severity.CRITICAL,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=f"AWS has determined the bucket policy for {bucket_name} makes the bucket public.",
                    impact="Bucket data is accessible to the public internet.",
                    remediation="Review and restrict the bucket policy.",
                ))
        except botocore.exceptions.ClientError:
            pass
        return findings

    def _check_encryption(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            self._client.get_bucket_encryption(Bucket=bucket_name)
        except botocore.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(Finding(
                    id=f"s3-no-encryption-{bucket_name}",
                    title=f"Bucket '{bucket_name}' does not have default encryption enabled",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Bucket {bucket_name} does not have server-side encryption configured. "
                        "Data at rest is not automatically encrypted."
                    ),
                    impact="Data stored in the bucket is unencrypted and exposed if storage is compromised.",
                    remediation="Enable default SSE-S3 or SSE-KMS encryption.",
                    compliance=["CIS-2.1.1"],
                ))
        return findings

    def _check_logging(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            logging_config = self._client.get_bucket_logging(Bucket=bucket_name)
            if "LoggingEnabled" not in logging_config:
                findings.append(Finding(
                    id=f"s3-no-logging-{bucket_name}",
                    title=f"Bucket '{bucket_name}' does not have access logging enabled",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=f"Bucket {bucket_name} does not log access requests.",
                    impact="Unauthorized access or data exfiltration cannot be detected through access logs.",
                    remediation="Enable server access logging or use CloudTrail data events.",
                    compliance=["CIS-2.6"],
                ))
        except botocore.exceptions.ClientError as exc:
            logger.debug("Could not check logging for %s: %s", bucket_name, exc)
        return findings

    def _check_versioning(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            versioning = self._client.get_bucket_versioning(Bucket=bucket_name)
            status = versioning.get("Status", "Disabled")
            if status != "Enabled":
                findings.append(Finding(
                    id=f"s3-no-versioning-{bucket_name}",
                    title=f"Bucket '{bucket_name}' does not have versioning enabled",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Bucket {bucket_name} versioning status is '{status}'. "
                        "Without versioning, deleted or overwritten objects cannot be recovered."
                    ),
                    impact="Accidental or malicious deletion of objects is permanent.",
                    remediation="Enable versioning to protect against accidental deletion or overwrites.",
                ))
        except botocore.exceptions.ClientError as exc:
            logger.debug("Could not check versioning for %s: %s", bucket_name, exc)
        return findings

    def _check_cors(self, bucket_name: str, resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []
        try:
            cors = self._client.get_bucket_cors(Bucket=bucket_name)
            for rule in cors.get("CORSRules", []):
                origins = rule.get("AllowedOrigins", [])
                if "*" in origins:
                    methods = rule.get("AllowedMethods", [])
                    findings.append(Finding(
                        id=f"s3-permissive-cors-{bucket_name}",
                        title=f"Bucket '{bucket_name}' has CORS allowing all origins",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Bucket {bucket_name} CORS configuration allows requests from any "
                            f"origin (*) with methods: {', '.join(methods)}."
                        ),
                        impact="Any website can make cross-origin requests to this bucket.",
                        remediation="Restrict CORS origins to specific domains.",
                    ))
        except botocore.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchCORSConfiguration":
                logger.debug("Could not check CORS for %s: %s", bucket_name, exc)
        return findings

    def _resource(self, bucket_name: str) -> CloudResource:
        return CloudResource(
            provider="aws",
            service=self.SERVICE,
            resource_type="bucket",
            resource_id=bucket_name,
            resource_name=bucket_name,
            region=self._region,
        )
