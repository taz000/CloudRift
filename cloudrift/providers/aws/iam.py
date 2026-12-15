"""IAM security scanner — users, roles, policies, password policy, root account."""

from __future__ import annotations

import json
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


class IAMScanner:
    """Scans AWS IAM for security misconfigurations."""

    SERVICE = "iam"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all IAM checks and return aggregated findings."""
        self._client = session.client("iam", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_users())
        findings.extend(self.scan_password_policy())
        findings.extend(self.scan_roles())
        findings.extend(self.scan_policies())
        findings.extend(self.scan_access_keys())
        findings.extend(self.check_root_account())
        return findings

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def scan_users(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                user_arn = user["Arn"]
                resource = self._resource("user", username, username)

                # MFA check
                mfa_devices = self._client.list_mfa_devices(UserName=username)["MFADevices"]
                if not mfa_devices:
                    findings.append(Finding(
                        id=f"iam-user-no-mfa-{username}",
                        title=f"IAM user '{username}' has no MFA device",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"User {username} does not have any MFA device configured. "
                            "MFA adds an extra layer of protection against unauthorized access."
                        ),
                        impact="Compromised credentials allow full account access without a second factor.",
                        remediation="Enable MFA for the user via the IAM console or CLI.",
                        compliance=["CIS-1.10", "CIS-1.14"],
                    ))

                # Access key age
                access_keys = self._client.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in access_keys:
                    key_id = key["AccessKeyId"]
                    created = key["CreateDate"]
                    age_days = (datetime.now(timezone.utc) - created).days
                    if age_days > 90:
                        findings.append(Finding(
                            id=f"iam-access-key-old-{key_id}",
                            title=f"Access key '{key_id}' for user '{username}' is {age_days} days old",
                            severity=Severity.MEDIUM,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Access key {key_id} was created {age_days} days ago. "
                                "Keys older than 90 days should be rotated."
                            ),
                            impact="Long-lived keys have a larger window of exposure if leaked.",
                            remediation="Rotate the access key and update applications using it.",
                            compliance=["CIS-1.14"],
                        ))

                    # Inactive key check
                    if key["Status"] == "Inactive":
                        findings.append(Finding(
                            id=f"iam-access-key-inactive-{key_id}",
                            title=f"Inactive access key '{key_id}' exists for user '{username}'",
                            severity=Severity.LOW,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Access key {key_id} is inactive but still exists. "
                                "Inactive keys should be deleted."
                            ),
                            impact="Inactive keys can be re-enabled if an attacker gains IAM access.",
                            remediation="Delete the inactive access key.",
                        ))

                # Console access — check for login profile
                try:
                    self._client.get_login_profile(UserName=username)
                    has_console = True
                except botocore.exceptions.ClientError as exc:
                    if exc.response["Error"]["Code"] == "NoSuchEntity":
                        has_console = False
                    else:
                        raise

                if has_console and not mfa_devices:
                    findings.append(Finding(
                        id=f"iam-console-no-mfa-{username}",
                        title=f"User '{username}' has console access without MFA",
                        severity=Severity.CRITICAL,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"User {username} can log into the AWS console but has no MFA "
                            "device configured. This is a significant security risk."
                        ),
                        impact="Password compromise grants full console access without a second factor.",
                        remediation="Enable MFA before allowing console access.",
                        compliance=["CIS-1.10"],
                    ))

                # Attached policies — check for inline
                inline_policies = self._client.list_user_policies(UserName=username)["PolicyNames"]
                if inline_policies:
                    findings.append(Finding(
                        id=f"iam-user-inline-policy-{username}",
                        title=f"User '{username}' has {len(inline_policies)} inline policies",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"User {username} has inline policies: {', '.join(inline_policies)}. "
                            "Inline policies are harder to audit and manage than managed policies."
                        ),
                        impact="Difficult to audit and may drift from intended permissions.",
                        remediation="Convert inline policies to managed policies.",
                    ))

                # Attached managed policies — check for admin
                attached = self._client.list_attached_user_policies(UserName=username)["AttachedPolicies"]
                for pol in attached:
                    if pol["PolicyArn"] == "arn:aws:iam::aws:policy/AdministratorAccess":
                        findings.append(Finding(
                            id=f"iam-user-admin-{username}",
                            title=f"User '{username}' has AdministratorAccess policy attached",
                            severity=Severity.HIGH,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"User {username} has the AdministratorAccess managed policy "
                                "directly attached, granting full access to all AWS services."
                            ),
                            impact="Credential compromise gives an attacker unrestricted AWS access.",
                            remediation=(
                                "Follow least-privilege principles. Use specific policies "
                                "or groups instead of attaching admin access directly."
                            ),
                            compliance=["CIS-1.16"],
                        ))

        return findings

    # ------------------------------------------------------------------
    # Password Policy
    # ------------------------------------------------------------------

    def scan_password_policy(self) -> list[Finding]:
        findings: list[Finding] = []
        resource = self._resource("account", self._account_id, self._account_id)

        try:
            policy = self._client.get_account_password_policy()["PasswordPolicy"]
        except botocore.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                findings.append(Finding(
                    id="iam-no-password-policy",
                    title="No custom IAM password policy is configured",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description="The account uses the default password policy which may not meet security requirements.",
                    impact="Weak passwords can be brute-forced or guessed more easily.",
                    remediation="Configure a custom password policy with strong requirements.",
                    compliance=["CIS-1.5", "CIS-1.6", "CIS-1.7", "CIS-1.8", "CIS-1.9"],
                ))
                return findings
            raise

        if policy.get("MinimumPasswordLength", 0) < 14:
            findings.append(Finding(
                id="iam-password-policy-min-length",
                title=f"Password minimum length is {policy.get('MinimumPasswordLength', 0)} (should be >= 14)",
                severity=Severity.MEDIUM,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="The minimum password length is below recommended thresholds.",
                impact="Shorter passwords are more vulnerable to brute-force attacks.",
                remediation="Set the minimum password length to at least 14 characters.",
                compliance=["CIS-1.8"],
            ))

        if not policy.get("RequireUppercaseCharacters", False):
            findings.append(Finding(
                id="iam-password-policy-no-uppercase",
                title="Password policy does not require uppercase characters",
                severity=Severity.LOW,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Passwords are not required to contain uppercase letters.",
                impact="Reduced password complexity makes brute-force attacks faster.",
                remediation="Enable the uppercase character requirement.",
                compliance=["CIS-1.5"],
            ))

        if not policy.get("RequireLowercaseCharacters", False):
            findings.append(Finding(
                id="iam-password-policy-no-lowercase",
                title="Password policy does not require lowercase characters",
                severity=Severity.LOW,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Passwords are not required to contain lowercase letters.",
                impact="Reduced password complexity makes brute-force attacks faster.",
                remediation="Enable the lowercase character requirement.",
                compliance=["CIS-1.6"],
            ))

        if not policy.get("RequireSymbols", False):
            findings.append(Finding(
                id="iam-password-policy-no-symbols",
                title="Password policy does not require symbols",
                severity=Severity.LOW,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Passwords are not required to contain special characters.",
                impact="Reduced password complexity makes brute-force attacks faster.",
                remediation="Enable the symbol character requirement.",
                compliance=["CIS-1.7"],
            ))

        if not policy.get("RequireNumbers", False):
            findings.append(Finding(
                id="iam-password-policy-no-numbers",
                title="Password policy does not require numbers",
                severity=Severity.LOW,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Passwords are not required to contain numeric characters.",
                impact="Reduced password complexity makes brute-force attacks faster.",
                remediation="Enable the number character requirement.",
            ))

        if not policy.get("MaxPasswordAge", 0):
            findings.append(Finding(
                id="iam-password-policy-no-expiry",
                title="Password policy does not enforce password expiration",
                severity=Severity.MEDIUM,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Passwords never expire, which may allow long-term compromise to go undetected.",
                impact="A compromised password remains valid indefinitely.",
                remediation="Set a maximum password age (e.g. 90 days).",
                compliance=["CIS-1.9"],
            ))

        if policy.get("PasswordReusePrevention", 0) < 24:
            findings.append(Finding(
                id="iam-password-policy-reuse",
                title=f"Password reuse prevention is set to {policy.get('PasswordReusePrevention', 0)} (should be >= 24)",
                severity=Severity.LOW,
                provider="aws",
                service=self.SERVICE,
                resource=resource,
                description="Users can reuse recent passwords, reducing the effectiveness of rotation.",
                impact="Password rotation is less effective when old passwords can be reused.",
                remediation="Set password reuse prevention to at least 24.",
                compliance=["CIS-1.9"],
            ))

        return findings

    # ------------------------------------------------------------------
    # Roles
    # ------------------------------------------------------------------

    def scan_roles(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page["Roles"]:
                role_name = role["RoleName"]
                role_arn = role["Arn"]
                resource = self._resource("role", role_name, role_name)

                trust_policy = role.get("AssumeRolePolicyDocument", {})
                if isinstance(trust_policy, str):
                    trust_policy = json.loads(trust_policy)

                for stmt in trust_policy.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue

                    principal = stmt.get("Principal", {})
                    # Check for wildcard principal
                    if principal == "*" or principal == {"AWS": "*"}:
                        conditions = stmt.get("Condition", {})
                        if not conditions:
                            findings.append(Finding(
                                id=f"iam-role-wildcard-trust-{role_name}",
                                title=f"Role '{role_name}' allows assumption by any AWS principal",
                                severity=Severity.CRITICAL,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Role {role_name} has a trust policy with a wildcard principal "
                                    "and no restricting conditions, allowing any AWS account to assume it."
                                ),
                                impact="Any AWS account can assume this role and gain its permissions.",
                                remediation=(
                                    "Restrict the trust policy to specific accounts, services, "
                                    "or add conditions (e.g. aws:PrincipalOrgID)."
                                ),
                            ))

                    # Check for cross-account trust
                    if isinstance(principal, dict):
                        aws_principals = principal.get("AWS", [])
                        if isinstance(aws_principals, str):
                            aws_principals = [aws_principals]
                        for p in aws_principals:
                            if p == "*":
                                continue
                            account = self._extract_account_from_principal(p)
                            if account and account != self._account_id:
                                findings.append(Finding(
                                    id=f"iam-role-cross-account-{role_name}-{account}",
                                    title=f"Role '{role_name}' trusts external account {account}",
                                    severity=Severity.MEDIUM,
                                    provider="aws",
                                    service=self.SERVICE,
                                    resource=resource,
                                    description=(
                                        f"Role {role_name} allows assumption by account {account}. "
                                        "Ensure this cross-account trust is intentional and necessary."
                                    ),
                                    impact="External accounts can assume this role and access your resources.",
                                    remediation="Verify the cross-account trust is required and add conditions if possible.",
                                ))

        return findings

    # ------------------------------------------------------------------
    # Policies (customer-managed)
    # ------------------------------------------------------------------

    def scan_policies(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local", OnlyAttached=False):
            for policy in page["Policies"]:
                policy_name = policy["PolicyName"]
                policy_arn = policy["Arn"]
                version_id = policy["DefaultVersionId"]
                resource = self._resource("policy", policy_name, policy_name)

                try:
                    version = self._client.get_policy_version(
                        PolicyArn=policy_arn, VersionId=version_id
                    )["PolicyVersion"]
                    document = version["Document"]
                    if isinstance(document, str):
                        document = json.loads(document)
                except botocore.exceptions.ClientError:
                    continue

                for stmt in document.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    resources = stmt.get("Resource", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]

                    # Full admin — Action: *, Resource: *
                    if "*" in actions and "*" in resources:
                        findings.append(Finding(
                            id=f"iam-policy-admin-{policy_name}",
                            title=f"Policy '{policy_name}' grants full administrative access",
                            severity=Severity.CRITICAL,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Customer-managed policy {policy_name} allows Action:* on Resource:*, "
                                "effectively granting unrestricted access to all AWS services."
                            ),
                            impact="Any principal with this policy has full control of the AWS account.",
                            remediation="Follow least-privilege: scope actions and resources.",
                            compliance=["CIS-1.16"],
                        ))

                    # Wildcard actions (e.g., s3:*)
                    for action in actions:
                        if action != "*" and action.endswith(":*"):
                            svc_prefix = action.split(":")[0]
                            findings.append(Finding(
                                id=f"iam-policy-wildcard-action-{policy_name}-{svc_prefix}",
                                title=f"Policy '{policy_name}' uses wildcard actions for {svc_prefix}",
                                severity=Severity.MEDIUM,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Policy {policy_name} grants all actions ({action}) for service "
                                    f"{svc_prefix}. This may grant more permissions than intended."
                                ),
                                impact=f"Grants all {svc_prefix} permissions, including destructive operations.",
                                remediation=f"Replace {action} with specific required actions.",
                            ))

        return findings

    # ------------------------------------------------------------------
    # Access Keys (global scan for old / unused keys)
    # ------------------------------------------------------------------

    def scan_access_keys(self) -> list[Finding]:
        """Scan all users for access keys that have never been used."""
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                keys = self._client.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in keys:
                    key_id = key["AccessKeyId"]
                    try:
                        last_used = self._client.get_access_key_last_used(AccessKeyId=key_id)
                        last_used_info = last_used["AccessKeyLastUsed"]
                        if "LastUsedDate" not in last_used_info:
                            resource = self._resource("access_key", key_id, key_id)
                            findings.append(Finding(
                                id=f"iam-access-key-unused-{key_id}",
                                title=f"Access key '{key_id}' for user '{username}' has never been used",
                                severity=Severity.MEDIUM,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Access key {key_id} has never been used since creation. "
                                    "Unused keys increase attack surface."
                                ),
                                impact="Unused credentials expand the attack surface without providing value.",
                                remediation="Delete unused access keys.",
                                compliance=["CIS-1.12"],
                            ))
                    except botocore.exceptions.ClientError:
                        continue
        return findings

    # ------------------------------------------------------------------
    # Root Account
    # ------------------------------------------------------------------

    def check_root_account(self) -> list[Finding]:
        """Check root account for access keys and MFA."""
        findings: list[Finding] = []
        resource = self._resource("root_account", "root", "root")

        try:
            summary = self._client.get_account_summary()["SummaryMap"]

            if summary.get("AccountAccessKeysPresent", 0) > 0:
                findings.append(Finding(
                    id="iam-root-access-keys",
                    title="Root account has active access keys",
                    severity=Severity.CRITICAL,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        "The root account has one or more access keys. Root access keys "
                        "provide unrestricted access and should never exist."
                    ),
                    impact="Root access keys grant unrestricted access to the entire AWS account.",
                    remediation="Delete all root account access keys immediately.",
                    compliance=["CIS-1.4"],
                ))

            if summary.get("AccountMFAEnabled", 0) == 0:
                findings.append(Finding(
                    id="iam-root-no-mfa",
                    title="Root account does not have MFA enabled",
                    severity=Severity.CRITICAL,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        "The root account does not have MFA configured. "
                        "The root account has unrestricted access to all resources."
                    ),
                    impact="Root account compromise without MFA gives complete control of the AWS account.",
                    remediation="Enable hardware MFA on the root account.",
                    compliance=["CIS-1.5"],
                ))
        except botocore.exceptions.ClientError as exc:
            logger.warning("Could not check root account: %s", exc)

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
            region="global",
        )

    @staticmethod
    def _extract_account_from_principal(principal: str) -> str:
        """Extract the account ID from an ARN or bare account ID."""
        if principal.startswith("arn:aws"):
            parts = principal.split(":")
            if len(parts) >= 5:
                return parts[4]
        if principal.isdigit() and len(principal) == 12:
            return principal
        return ""
