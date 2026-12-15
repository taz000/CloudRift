"""KMS key security scanner."""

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


class KMSScanner:
    """Scans KMS keys for security misconfigurations."""

    SERVICE = "kms"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("kms", region_name=region)
        self._account_id = account_id
        self._region = region
        return self.scan_keys()

    def scan_keys(self) -> list[Finding]:
        findings: list[Finding] = []

        paginator = self._client.get_paginator("list_keys")
        for page in paginator.paginate():
            for key_entry in page["Keys"]:
                key_id = key_entry["KeyId"]

                try:
                    key_metadata = self._client.describe_key(KeyId=key_id)["KeyMetadata"]
                except botocore.exceptions.ClientError as exc:
                    logger.debug("Could not describe key %s: %s", key_id, exc)
                    continue

                # Skip AWS-managed keys
                key_manager = key_metadata.get("KeyManager", "")
                if key_manager == "AWS":
                    continue

                key_state = key_metadata.get("KeyState", "")
                key_spec = key_metadata.get("KeySpec", "SYMMETRIC_DEFAULT")
                description = key_metadata.get("Description", "")
                resource = CloudResource(
                    provider="aws",
                    service=self.SERVICE,
                    resource_type="key",
                    resource_id=key_id,
                    resource_name=description or key_id,
                    region=self._region,
                    metadata={"key_state": key_state},
                )

                # --- Key rotation ---
                if key_spec == "SYMMETRIC_DEFAULT" and key_state == "Enabled":
                    try:
                        rotation = self._client.get_key_rotation_status(KeyId=key_id)
                        if not rotation.get("KeyRotationEnabled", False):
                            findings.append(Finding(
                                id=f"kms-no-rotation-{key_id}",
                                title=f"KMS key '{key_id}' does not have automatic rotation enabled",
                                severity=Severity.MEDIUM,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Customer-managed KMS key {key_id} "
                                    f"({description or 'no description'}) does not have automatic "
                                    "key rotation enabled. Rotating keys limits the amount of data "
                                    "encrypted under a single key version."
                                ),
                                impact="All data encrypted over the key's lifetime uses the same key material.",
                                remediation="Enable automatic key rotation.",
                                compliance=["CIS-3.8"],
                            ))
                    except botocore.exceptions.ClientError as exc:
                        logger.debug("Could not check rotation for %s: %s", key_id, exc)

                # --- Disabled / PendingDeletion keys ---
                if key_state in ("Disabled", "PendingDeletion"):
                    findings.append(Finding(
                        id=f"kms-key-{key_state.lower()}-{key_id}",
                        title=f"KMS key '{key_id}' is in state '{key_state}'",
                        severity=Severity.MEDIUM if key_state == "Disabled" else Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"KMS key {key_id} ({description or 'no description'}) is currently "
                            f"{key_state}. Resources encrypted with this key may become "
                            "inaccessible if the key is deleted."
                        ),
                        impact="Encrypted data may become permanently inaccessible if the key is lost.",
                        remediation=(
                            "Verify no active resources depend on this key before deletion. "
                            "Re-enable or cancel deletion if needed."
                        ),
                    ))

                # --- Key policy analysis ---
                try:
                    policy_resp = self._client.get_key_policy(KeyId=key_id, PolicyName="default")
                    policy = json.loads(policy_resp["Policy"])
                    self._check_key_policy(key_id, description, policy, resource, findings)
                except botocore.exceptions.ClientError as exc:
                    logger.debug("Could not get key policy for %s: %s", key_id, exc)

        return findings

    def _check_key_policy(
        self,
        key_id: str,
        description: str,
        policy: dict,
        resource: CloudResource,
        findings: list[Finding],
    ) -> None:
        """Analyze the key policy for overly permissive grants."""
        for stmt in policy.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue

            principal = stmt.get("Principal", {})
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            is_wildcard = principal == "*" or principal == {"AWS": "*"}
            if is_wildcard:
                conditions = stmt.get("Condition", {})
                if not conditions:
                    findings.append(Finding(
                        id=f"kms-wildcard-policy-{key_id}",
                        title=f"KMS key '{key_id}' policy allows access from any principal",
                        severity=Severity.CRITICAL,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"KMS key {key_id} ({description or 'no description'}) has a policy "
                            "statement that grants access to Principal:* without conditions."
                        ),
                        impact="Any AWS principal can use or manage this encryption key.",
                        remediation="Restrict the key policy to specific IAM principals or add conditions.",
                    ))

            if "kms:*" in actions:
                aws_principals = []
                if isinstance(principal, dict):
                    p = principal.get("AWS", [])
                    aws_principals = [p] if isinstance(p, str) else p
                elif isinstance(principal, str):
                    aws_principals = [principal]

                is_root_only = all(
                    p.endswith(":root") or p == f"arn:aws:iam::{self._account_id}:root"
                    for p in aws_principals
                )
                if not is_root_only:
                    findings.append(Finding(
                        id=f"kms-full-access-policy-{key_id}",
                        title=f"KMS key '{key_id}' policy grants kms:* to non-root principals",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"KMS key {key_id} ({description or 'no description'}) grants "
                            "full KMS permissions (kms:*) to principals beyond the account root."
                        ),
                        impact="Non-root principals can perform any KMS operation including key deletion scheduling.",
                        remediation="Scope KMS permissions to specific actions needed by each principal.",
                    ))

            if isinstance(principal, dict):
                aws_principals = principal.get("AWS", [])
                if isinstance(aws_principals, str):
                    aws_principals = [aws_principals]
                for p in aws_principals:
                    account = self._extract_account(p)
                    if account and account != self._account_id and account != "*":
                        findings.append(Finding(
                            id=f"kms-cross-account-{key_id}-{account}",
                            title=f"KMS key '{key_id}' grants access to external account {account}",
                            severity=Severity.MEDIUM,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"KMS key {key_id} policy allows access from account {account}. "
                                "Verify this cross-account access is intentional."
                            ),
                            impact="External account can use the key to encrypt/decrypt data.",
                            remediation="Verify cross-account KMS access is required and add conditions.",
                        ))

    @staticmethod
    def _extract_account(principal: str) -> str:
        """Extract account ID from an ARN or bare account number."""
        if principal.startswith("arn:aws"):
            parts = principal.split(":")
            if len(parts) >= 5:
                return parts[4]
        if principal.isdigit() and len(principal) == 12:
            return principal
        return ""
