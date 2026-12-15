"""GuardDuty and Security Hub scanner."""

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


class GuardDutyScanner:
    """Scans for GuardDuty and Security Hub enablement."""

    SERVICE = "guardduty"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._gd_client = session.client("guardduty", region_name=region)
        self._sh_client = session.client("securityhub", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_detectors())
        findings.extend(self.scan_securityhub())
        return findings

    # ------------------------------------------------------------------
    # GuardDuty
    # ------------------------------------------------------------------

    def scan_detectors(self) -> list[Finding]:
        findings: list[Finding] = []
        resource = self._resource("detector", f"guardduty-{self._region}", f"guardduty-{self._region}")

        try:
            detectors = self._gd_client.list_detectors()["DetectorIds"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to list GuardDuty detectors: %s", exc)
            return findings

        if not detectors:
            findings.append(Finding(
                id=f"guardduty-not-enabled-{self._region}",
                title=f"GuardDuty is not enabled in {self._region}",
                severity=Severity.HIGH,
                provider="aws",
                service="guardduty",
                resource=resource,
                description=(
                    f"Amazon GuardDuty is not enabled in {self._region}. "
                    "GuardDuty provides intelligent threat detection by analyzing "
                    "CloudTrail, VPC Flow Logs, and DNS logs."
                ),
                impact="Threats such as compromised instances, reconnaissance, and data exfiltration go undetected.",
                remediation="Enable GuardDuty in all regions.",
                compliance=["CIS-4.15"],
            ))
            return findings

        for detector_id in detectors:
            try:
                detector = self._gd_client.get_detector(DetectorId=detector_id)
                status = detector.get("Status", "")
                det_resource = self._resource("detector", detector_id, detector_id)

                if status != "ENABLED":
                    findings.append(Finding(
                        id=f"guardduty-disabled-{detector_id}",
                        title=f"GuardDuty detector '{detector_id}' is not active",
                        severity=Severity.HIGH,
                        provider="aws",
                        service="guardduty",
                        resource=det_resource,
                        description=(
                            f"GuardDuty detector {detector_id} in {self._region} has status "
                            f"'{status}' instead of ENABLED."
                        ),
                        impact="Threat detection is suspended — active attacks will not trigger alerts.",
                        remediation="Re-enable the GuardDuty detector.",
                    ))

                data_sources = detector.get("DataSources", {})
                s3_logs = data_sources.get("S3Logs", {})
                if s3_logs.get("Status") != "ENABLED":
                    findings.append(Finding(
                        id=f"guardduty-no-s3-protection-{detector_id}",
                        title=f"GuardDuty detector '{detector_id}' does not have S3 protection enabled",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service="guardduty",
                        resource=det_resource,
                        description=(
                            f"GuardDuty detector {detector_id} does not monitor S3 data events "
                            "for suspicious access patterns."
                        ),
                        impact="Anomalous S3 access patterns (e.g. data exfiltration) will not be detected.",
                        remediation="Enable S3 protection in GuardDuty.",
                    ))

            except botocore.exceptions.ClientError as exc:
                logger.warning("Could not get detector %s: %s", detector_id, exc)

        return findings

    # ------------------------------------------------------------------
    # Security Hub
    # ------------------------------------------------------------------

    def scan_securityhub(self) -> list[Finding]:
        findings: list[Finding] = []
        resource = self._resource("hub", f"securityhub-{self._region}", f"securityhub-{self._region}")

        try:
            hub = self._sh_client.describe_hub()
            hub_arn = hub.get("HubArn", "")

            try:
                standards = self._sh_client.get_enabled_standards()
                enabled = standards.get("StandardsSubscriptions", [])
                if not enabled:
                    findings.append(Finding(
                        id=f"securityhub-no-standards-{self._region}",
                        title=f"Security Hub in {self._region} has no security standards enabled",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service="securityhub",
                        resource=resource,
                        description=(
                            f"Security Hub is enabled in {self._region} but no compliance "
                            "standards (CIS, PCI DSS, etc.) are active."
                        ),
                        impact="No automated compliance checks are running against your resources.",
                        remediation="Enable the AWS Foundational Security Best Practices or CIS standard.",
                    ))
            except botocore.exceptions.ClientError:
                pass

        except botocore.exceptions.ClientError as exc:
            error_code = exc.response["Error"]["Code"]
            if error_code in ("InvalidAccessException", "ResourceNotFoundException"):
                findings.append(Finding(
                    id=f"securityhub-not-enabled-{self._region}",
                    title=f"Security Hub is not enabled in {self._region}",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service="securityhub",
                    resource=resource,
                    description=(
                        f"AWS Security Hub is not enabled in {self._region}. "
                        "Security Hub aggregates security findings from multiple AWS "
                        "services and third-party tools."
                    ),
                    impact="No centralized view of security findings across AWS services.",
                    remediation="Enable Security Hub and subscribe to the AWS Foundational Security Best Practices standard.",
                ))
            else:
                logger.error("Error checking Security Hub: %s", exc)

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
