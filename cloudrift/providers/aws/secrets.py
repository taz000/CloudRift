"""Secrets Manager and SSM Parameter Store scanner."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    import boto3
    import botocore.exceptions
except ImportError:
    boto3 = None  # type: ignore[assignment]
    botocore = None  # type: ignore[assignment]


class SecretsScanner:
    """Scans Secrets Manager and SSM Parameter Store for security issues."""

    SERVICE = "secrets"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._sm_client = session.client("secretsmanager", region_name=region)
        self._ssm_client = session.client("ssm", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_secrets_manager())
        findings.extend(self.scan_ssm_parameters())
        return findings

    # ------------------------------------------------------------------
    # Secrets Manager
    # ------------------------------------------------------------------

    def scan_secrets_manager(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._sm_client.get_paginator("list_secrets")
        for page in paginator.paginate():
            for secret in page.get("SecretList", []):
                secret_name = secret["Name"]
                resource = CloudResource(
                    provider="aws",
                    service="secretsmanager",
                    resource_type="secret",
                    resource_id=secret_name,
                    resource_name=secret_name,
                    region=self._region,
                )

                if not secret.get("RotationEnabled", False):
                    findings.append(Finding(
                        id=f"secrets-no-rotation-{secret_name}",
                        title=f"Secret '{secret_name}' does not have automatic rotation enabled",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service="secretsmanager",
                        resource=resource,
                        description=(
                            f"Secret {secret_name} in Secrets Manager does not have "
                            "automatic rotation configured. Long-lived secrets increase "
                            "the blast radius of a compromise."
                        ),
                        impact="A leaked secret remains valid indefinitely without manual intervention.",
                        remediation="Enable automatic rotation with a Lambda rotation function.",
                    ))

                last_rotated = secret.get("LastRotatedDate")
                last_changed = secret.get("LastChangedDate")
                reference_date = last_rotated or last_changed
                if reference_date:
                    age_days = (datetime.now(timezone.utc) - reference_date).days
                    if age_days > 90:
                        findings.append(Finding(
                            id=f"secrets-stale-{secret_name}",
                            title=f"Secret '{secret_name}' has not been rotated in {age_days} days",
                            severity=Severity.MEDIUM,
                            provider="aws",
                            service="secretsmanager",
                            resource=resource,
                            description=(
                                f"Secret {secret_name} was last rotated/changed {age_days} days ago. "
                                "Secrets should be rotated regularly to limit exposure."
                            ),
                            impact="Long-lived credentials have a larger window of exposure if compromised.",
                            remediation="Rotate the secret and enable automatic rotation.",
                        ))

        return findings

    # ------------------------------------------------------------------
    # SSM Parameter Store
    # ------------------------------------------------------------------

    def scan_ssm_parameters(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._ssm_client.get_paginator("describe_parameters")

        secret_keywords = {
            "password", "passwd", "secret", "key", "token",
            "credential", "api_key", "apikey", "auth",
        }

        for page in paginator.paginate():
            for param in page.get("Parameters", []):
                param_name = param["Name"]
                param_type = param.get("Type", "")
                resource = CloudResource(
                    provider="aws",
                    service="ssm",
                    resource_type="parameter",
                    resource_id=param_name,
                    resource_name=param_name,
                    region=self._region,
                )

                if param_type == "String":
                    name_lower = param_name.lower()
                    for keyword in secret_keywords:
                        if keyword in name_lower:
                            findings.append(Finding(
                                id=f"ssm-plaintext-secret-{param_name}",
                                title=f"SSM parameter '{param_name}' stores a likely secret as plaintext String",
                                severity=Severity.HIGH,
                                provider="aws",
                                service="ssm",
                                resource=resource,
                                description=(
                                    f"Parameter {param_name} has type 'String' (plaintext) but "
                                    f"its name contains '{keyword}', suggesting it holds a secret. "
                                    "Plaintext parameters are visible in the console and API."
                                ),
                                impact="Secret value is stored and transmitted in cleartext.",
                                remediation="Change the parameter type to SecureString for encryption at rest.",
                            ))
                            break

                if param_type == "StringList":
                    name_lower = param_name.lower()
                    for keyword in secret_keywords:
                        if keyword in name_lower:
                            findings.append(Finding(
                                id=f"ssm-plaintext-list-secret-{param_name}",
                                title=f"SSM parameter '{param_name}' (StringList) may contain secrets",
                                severity=Severity.MEDIUM,
                                provider="aws",
                                service="ssm",
                                resource=resource,
                                description=(
                                    f"Parameter {param_name} has type 'StringList' and its name "
                                    f"contains '{keyword}'. StringList cannot be encrypted; "
                                    "consider splitting into individual SecureString parameters."
                                ),
                                impact="Multiple secret values stored in unencryptable list format.",
                                remediation="Use individual SecureString parameters for secret values.",
                            ))
                            break

        return findings
