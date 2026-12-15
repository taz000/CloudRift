"""Lambda function security scanner."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    import boto3
    import botocore.exceptions
except ImportError:
    boto3 = None  # type: ignore[assignment]
    botocore = None  # type: ignore[assignment]

# Patterns that may indicate secrets in environment variables
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Key", re.compile(r"[A-Za-z0-9/+=]{40}")),
    ("Password", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+")),
    ("Private Key", re.compile(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----")),
    ("Generic Secret", re.compile(r"(?i)(secret|token|api[_-]?key)\s*[:=]\s*\S{8,}")),
]

# Secret-like environment variable names
SECRET_ENV_NAMES: set[str] = {
    "PASSWORD", "PASSWD", "SECRET", "SECRET_KEY", "API_KEY", "APIKEY",
    "API_SECRET", "ACCESS_TOKEN", "AUTH_TOKEN", "PRIVATE_KEY",
    "DB_PASSWORD", "DATABASE_PASSWORD", "MYSQL_PASSWORD",
    "POSTGRES_PASSWORD", "REDIS_PASSWORD", "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID", "STRIPE_SECRET_KEY", "SENDGRID_API_KEY",
}

# Outdated runtimes — anything end-of-life
OUTDATED_RUNTIMES: set[str] = {
    "python2.7", "python3.6", "python3.7",
    "nodejs10.x", "nodejs12.x", "nodejs14.x",
    "dotnetcore2.1", "dotnetcore3.1",
    "ruby2.5", "ruby2.7",
    "java8", "go1.x",
}


class LambdaScanScanner:
    """Scans Lambda functions and layers for security issues."""

    SERVICE = "lambda"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("lambda", region_name=region)
        self._iam_client = session.client("iam", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_functions())
        findings.extend(self.scan_layers())
        return findings

    # ------------------------------------------------------------------
    # Functions
    # ------------------------------------------------------------------

    def scan_functions(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_functions")
        for page in paginator.paginate():
            for fn in page["Functions"]:
                fn_name = fn["FunctionName"]
                fn_arn = fn["FunctionArn"]
                resource = self._resource("function", fn_name, fn_name)

                # --- Environment variable secrets ---
                env_vars = fn.get("Environment", {}).get("Variables", {})
                for var_name, var_value in env_vars.items():
                    if var_name.upper() in SECRET_ENV_NAMES:
                        findings.append(Finding(
                            id=f"lambda-secret-env-name-{fn_name}-{var_name}",
                            title=f"Lambda '{fn_name}' has suspicious env var '{var_name}'",
                            severity=Severity.HIGH,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Lambda function {fn_name} has an environment variable named "
                                f"'{var_name}' which likely contains a secret. Environment variables "
                                "are visible in the Lambda console and API."
                            ),
                            impact="Secrets in env vars are visible to anyone with Lambda:GetFunction permission.",
                            remediation="Use AWS Secrets Manager or SSM Parameter Store (SecureString) instead.",
                        ))
                        continue

                    for pattern_name, pattern in SECRET_PATTERNS:
                        if pattern.search(var_value):
                            findings.append(Finding(
                                id=f"lambda-secret-env-value-{fn_name}-{var_name}",
                                title=f"Lambda '{fn_name}' env var '{var_name}' may contain a {pattern_name}",
                                severity=Severity.CRITICAL,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Lambda function {fn_name} environment variable '{var_name}' "
                                    f"matches a {pattern_name} pattern."
                                ),
                                impact="Hardcoded credentials can be extracted by anyone with Lambda read access.",
                                remediation="Move the secret to Secrets Manager or SSM SecureString.",
                            ))
                            break

                # --- Function URL config ---
                try:
                    url_config = self._client.get_function_url_config(FunctionName=fn_name)
                    auth_type = url_config.get("AuthType", "")
                    if auth_type == "NONE":
                        findings.append(Finding(
                            id=f"lambda-public-url-{fn_name}",
                            title=f"Lambda '{fn_name}' has a public function URL (no auth)",
                            severity=Severity.HIGH,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Lambda function {fn_name} has a function URL with AuthType NONE, "
                                f"making it callable by anyone: {url_config.get('FunctionUrl', '')}"
                            ),
                            impact="Anyone on the internet can invoke the function without authentication.",
                            remediation="Set AuthType to AWS_IAM or add a resource-based policy.",
                        ))
                except botocore.exceptions.ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        logger.debug("Error checking function URL for %s: %s", fn_name, exc)

                # --- IAM role overprivilege ---
                role_arn = fn.get("Role", "")
                if role_arn:
                    self._check_role_privilege(fn_name, role_arn, resource, findings)

                # --- VPC config ---
                vpc_config = fn.get("VpcConfig", {})
                subnet_ids = vpc_config.get("SubnetIds", [])
                if not subnet_ids:
                    findings.append(Finding(
                        id=f"lambda-no-vpc-{fn_name}",
                        title=f"Lambda '{fn_name}' is not deployed in a VPC",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Lambda function {fn_name} runs outside a VPC, potentially "
                            "having direct internet access and no network-level controls."
                        ),
                        impact="Function has unrestricted outbound network access and cannot reach VPC-only resources.",
                        remediation="Deploy the function in a VPC if it accesses private resources.",
                    ))

                # --- Outdated runtime ---
                runtime = fn.get("Runtime", "")
                if runtime in OUTDATED_RUNTIMES:
                    findings.append(Finding(
                        id=f"lambda-outdated-runtime-{fn_name}",
                        title=f"Lambda '{fn_name}' uses an outdated runtime ({runtime})",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Lambda function {fn_name} uses runtime {runtime} which is "
                            "end-of-life and no longer receives security patches."
                        ),
                        impact="Known vulnerabilities in the runtime will not be patched.",
                        remediation="Upgrade to a supported runtime version.",
                    ))

        return findings

    def _check_role_privilege(
        self,
        fn_name: str,
        role_arn: str,
        resource: CloudResource,
        findings: list[Finding],
    ) -> None:
        """Inspect the Lambda execution role for overly broad permissions."""
        role_name = role_arn.split("/")[-1]
        try:
            attached = self._iam_client.list_attached_role_policies(RoleName=role_name)
            for pol in attached.get("AttachedPolicies", []):
                if pol["PolicyArn"] == "arn:aws:iam::aws:policy/AdministratorAccess":
                    findings.append(Finding(
                        id=f"lambda-admin-role-{fn_name}",
                        title=f"Lambda '{fn_name}' execution role has AdministratorAccess",
                        severity=Severity.CRITICAL,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Lambda function {fn_name} uses role {role_name} which has "
                            "AdministratorAccess, granting full AWS access."
                        ),
                        impact="Compromised function can perform any action in the AWS account.",
                        remediation="Apply least-privilege: grant only the permissions the function needs.",
                    ))

            inline_policies = self._iam_client.list_role_policies(RoleName=role_name)
            for pol_name in inline_policies.get("PolicyNames", []):
                pol_doc = self._iam_client.get_role_policy(
                    RoleName=role_name, PolicyName=pol_name
                )["PolicyDocument"]
                if isinstance(pol_doc, str):
                    pol_doc = json.loads(pol_doc)

                for stmt in pol_doc.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    resources = stmt.get("Resource", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]

                    if "*" in actions and "*" in resources:
                        findings.append(Finding(
                            id=f"lambda-wildcard-role-{fn_name}-{pol_name}",
                            title=f"Lambda '{fn_name}' role has inline policy '{pol_name}' with Action:*/Resource:*",
                            severity=Severity.CRITICAL,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Lambda function {fn_name} role {role_name} has an inline policy "
                                f"'{pol_name}' granting full access."
                            ),
                            impact="Compromised function can perform any action in the AWS account.",
                            remediation="Scope the inline policy to required actions and resources.",
                        ))

        except botocore.exceptions.ClientError as exc:
            logger.debug("Could not inspect role %s: %s", role_name, exc)

    # ------------------------------------------------------------------
    # Layers
    # ------------------------------------------------------------------

    def scan_layers(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("list_layers")
        for page in paginator.paginate():
            for layer in page["Layers"]:
                layer_name = layer["LayerName"]
                layer_arn = layer["LatestMatchingVersion"]["LayerVersionArn"]
                version = layer["LatestMatchingVersion"]["Version"]
                resource = self._resource("layer", layer_name, layer_name)

                try:
                    policy_resp = self._client.get_layer_version_policy(
                        LayerName=layer_name, VersionNumber=version
                    )
                    policy = json.loads(policy_resp.get("Policy", "{}"))
                    for stmt in policy.get("Statement", []):
                        principal = stmt.get("Principal", "")
                        if principal == "*":
                            findings.append(Finding(
                                id=f"lambda-public-layer-{layer_name}-v{version}",
                                title=f"Lambda layer '{layer_name}' v{version} is publicly accessible",
                                severity=Severity.HIGH,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Lambda layer {layer_name} version {version} has a "
                                    "policy that allows access from any AWS account."
                                ),
                                impact="Any AWS account can use or inspect this layer, potentially extracting proprietary code.",
                                remediation="Restrict layer permissions to specific accounts.",
                            ))
                except botocore.exceptions.ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        logger.debug("Error checking layer policy for %s: %s", layer_name, exc)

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
