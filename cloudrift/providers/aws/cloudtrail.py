"""CloudTrail security scanner."""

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


class CloudTrailScanner:
    """Scans CloudTrail configuration for security best practices."""

    SERVICE = "cloudtrail"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("cloudtrail", region_name=region)
        self._account_id = account_id
        self._region = region
        return self.scan_trails()

    def scan_trails(self) -> list[Finding]:
        findings: list[Finding] = []

        try:
            trails_resp = self._client.describe_trails(includeShadowTrails=False)
            trails = trails_resp.get("trailList", [])
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe CloudTrail trails: %s", exc)
            return findings

        if not trails:
            findings.append(Finding(
                id=f"cloudtrail-not-enabled-{self._region}",
                title=f"No CloudTrail trail configured in {self._region}",
                severity=Severity.CRITICAL,
                provider="aws",
                service=self.SERVICE,
                resource=self._resource("trail", "none", "none"),
                description=(
                    f"No CloudTrail trail is configured in region {self._region}. "
                    "API activity is not being logged."
                ),
                impact="All AWS API activity is unmonitored — breaches cannot be detected or investigated.",
                remediation="Create a multi-region CloudTrail trail with log file validation.",
                compliance=["CIS-3.1"],
            ))
            return findings

        for trail in trails:
            trail_name = trail.get("Name", "unknown")
            trail_arn = trail.get("TrailARN", "")
            resource = self._resource("trail", trail_name, trail_name)

            # Get trail status
            try:
                status = self._client.get_trail_status(Name=trail_arn or trail_name)
            except botocore.exceptions.ClientError as exc:
                logger.warning("Could not get trail status for %s: %s", trail_name, exc)
                status = {}

            if not status.get("IsLogging", False):
                findings.append(Finding(
                    id=f"cloudtrail-not-logging-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' is not actively logging",
                    severity=Severity.CRITICAL,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Trail {trail_name} exists but logging is currently stopped. "
                        "API calls are not being recorded."
                    ),
                    impact="Ongoing API activity is not captured — incident response is blind.",
                    remediation="Start logging on the trail.",
                    compliance=["CIS-3.1"],
                ))

            if not trail.get("IsMultiRegionTrail", False):
                findings.append(Finding(
                    id=f"cloudtrail-single-region-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' is not multi-region",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Trail {trail_name} only records API calls in its home region. "
                        "Activity in other regions will not be captured."
                    ),
                    impact="Attacker activity in unmonitored regions goes undetected.",
                    remediation="Enable multi-region logging.",
                    compliance=["CIS-3.1"],
                ))

            if not trail.get("LogFileValidationEnabled", False):
                findings.append(Finding(
                    id=f"cloudtrail-no-log-validation-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' does not have log file validation",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Trail {trail_name} does not validate log file integrity. "
                        "Tampered logs would go undetected."
                    ),
                    impact="Attackers can modify or delete logs to cover their tracks.",
                    remediation="Enable log file validation.",
                    compliance=["CIS-3.2"],
                ))

            if not trail.get("KmsKeyId"):
                findings.append(Finding(
                    id=f"cloudtrail-no-encryption-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' logs are not encrypted with KMS",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Trail {trail_name} does not use a KMS key for encryption. "
                        "Logs are encrypted with S3 SSE but not with a customer-managed key."
                    ),
                    impact="Cannot enforce fine-grained access control over log decryption.",
                    remediation="Configure a KMS CMK for CloudTrail log encryption.",
                    compliance=["CIS-3.7"],
                ))

            if status.get("LatestDeliveryError"):
                findings.append(Finding(
                    id=f"cloudtrail-delivery-error-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' has S3 delivery errors",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Trail {trail_name} failed to deliver logs to S3: "
                        f"{status['LatestDeliveryError']}"
                    ),
                    impact="Logs are being lost — activity during the gap cannot be investigated.",
                    remediation="Check the S3 bucket policy and permissions for the trail.",
                ))

            if not trail.get("S3BucketName"):
                findings.append(Finding(
                    id=f"cloudtrail-no-s3-{trail_name}",
                    title=f"CloudTrail trail '{trail_name}' has no S3 bucket configured",
                    severity=Severity.CRITICAL,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=f"Trail {trail_name} does not have an S3 delivery bucket.",
                    impact="Logs have nowhere to be stored and are effectively lost.",
                    remediation="Configure an S3 bucket for log delivery.",
                ))

        return findings

    def _resource(self, resource_type: str, resource_id: str, resource_name: str) -> CloudResource:
        return CloudResource(
            provider="aws",
            service=self.SERVICE,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            region=self._region,
        )
