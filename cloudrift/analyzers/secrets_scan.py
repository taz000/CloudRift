"""Secrets Scanner — detects exposed credentials and sensitive data in cloud configurations.

Scans provider-specific configuration stores (Lambda env vars, EC2 user data,
App Service configs, Cloud Function env vars, etc.) for leaked secrets using
regex patterns and contextual analysis.
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


class SecretType(str, Enum):
    """Classification of a detected secret."""

    AWS_ACCESS_KEY = "aws_access_key"
    AWS_SECRET_KEY = "aws_secret_key"
    AZURE_CONNECTION_STRING = "azure_connection_string"
    GCP_SERVICE_ACCOUNT_KEY = "gcp_service_account_key"
    JWT_TOKEN = "jwt_token"
    DATABASE_URI = "database_uri"
    SLACK_TOKEN = "slack_token"
    GITHUB_TOKEN = "github_token"
    GENERIC_SECRET = "generic_secret"
    PRIVATE_KEY = "private_key"
    GENERIC_API_KEY = "generic_api_key"
    BEARER_TOKEN = "bearer_token"


@dataclass
class SecretPattern:
    """A regex pattern used to detect a secret type."""

    name: str
    secret_type: SecretType
    pattern: re.Pattern[str]
    severity: Severity
    description: str
    # Minimum entropy threshold to reduce false positives (0 = disabled)
    min_entropy: float = 0.0


# ---------------------------------------------------------------------------
# Secret detection patterns
# ---------------------------------------------------------------------------

SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="AWS Access Key ID",
        secret_type=SecretType.AWS_ACCESS_KEY,
        pattern=re.compile(r"(?<![A-Za-z0-9/+=])AKIA[0-9A-Z]{16}(?![A-Za-z0-9/+=])"),
        severity=Severity.CRITICAL,
        description="AWS IAM access key ID — grants programmatic access to AWS APIs",
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        secret_type=SecretType.AWS_SECRET_KEY,
        pattern=re.compile(r"(?<![A-Za-z0-9/+=])[0-9a-zA-Z/+]{40}(?![A-Za-z0-9/+=])"),
        severity=Severity.CRITICAL,
        description="Potential AWS secret access key (40-char base64)",
        min_entropy=4.0,  # High entropy requirement to reduce false positives
    ),
    SecretPattern(
        name="Azure Storage Connection String",
        secret_type=SecretType.AZURE_CONNECTION_STRING,
        pattern=re.compile(
            r"(?i)(?:DefaultEndpointsProtocol|AccountName|AccountKey|EndpointSuffix)"
            r"=[A-Za-z0-9+/=;]+"
        ),
        severity=Severity.CRITICAL,
        description="Azure Storage connection string with account key",
    ),
    SecretPattern(
        name="Azure SQL Connection String",
        secret_type=SecretType.AZURE_CONNECTION_STRING,
        pattern=re.compile(
            r"(?i)Server=tcp:[\w.-]+\.database\.windows\.net.*?Password=[^;\"'\s]+"
        ),
        severity=Severity.CRITICAL,
        description="Azure SQL connection string with embedded password",
    ),
    SecretPattern(
        name="GCP Service Account JSON Key",
        secret_type=SecretType.GCP_SERVICE_ACCOUNT_KEY,
        pattern=re.compile(
            r'"type"\s*:\s*"service_account"'
        ),
        severity=Severity.CRITICAL,
        description="GCP service account JSON key file content",
    ),
    SecretPattern(
        name="JWT Token",
        secret_type=SecretType.JWT_TOKEN,
        pattern=re.compile(
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
        ),
        severity=Severity.HIGH,
        description="JSON Web Token — may contain session or identity claims",
    ),
    SecretPattern(
        name="Database URI (MySQL)",
        secret_type=SecretType.DATABASE_URI,
        pattern=re.compile(
            r"mysql://[^\s\"'`]+:[^\s\"'`]+@[^\s\"'`]+"
        ),
        severity=Severity.CRITICAL,
        description="MySQL connection URI with credentials",
    ),
    SecretPattern(
        name="Database URI (PostgreSQL)",
        secret_type=SecretType.DATABASE_URI,
        pattern=re.compile(
            r"postgres(?:ql)?://[^\s\"'`]+:[^\s\"'`]+@[^\s\"'`]+"
        ),
        severity=Severity.CRITICAL,
        description="PostgreSQL connection URI with credentials",
    ),
    SecretPattern(
        name="Database URI (MongoDB)",
        secret_type=SecretType.DATABASE_URI,
        pattern=re.compile(
            r"mongodb(?:\+srv)?://[^\s\"'`]+:[^\s\"'`]+@[^\s\"'`]+"
        ),
        severity=Severity.CRITICAL,
        description="MongoDB connection URI with credentials",
    ),
    SecretPattern(
        name="Slack Token",
        secret_type=SecretType.SLACK_TOKEN,
        pattern=re.compile(r"xox[bprs]-[0-9A-Za-z\-]+"),
        severity=Severity.HIGH,
        description="Slack bot, user, or app token",
    ),
    SecretPattern(
        name="GitHub Personal Access Token",
        secret_type=SecretType.GITHUB_TOKEN,
        pattern=re.compile(r"gh[ps]_[A-Za-z0-9]{36}"),
        severity=Severity.HIGH,
        description="GitHub personal access token or fine-grained PAT",
    ),
    SecretPattern(
        name="GitHub Classic Token",
        secret_type=SecretType.GITHUB_TOKEN,
        pattern=re.compile(r"github_pat_[A-Za-z0-9_]{82}"),
        severity=Severity.HIGH,
        description="GitHub fine-grained personal access token",
    ),
    SecretPattern(
        name="Generic Password Assignment",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=re.compile(
            r"(?i)(?:password|passwd|pwd)\s*[=:]\s*[\"']?[^\s\"']{8,}[\"']?"
        ),
        severity=Severity.HIGH,
        description="Password value in configuration",
        min_entropy=2.5,
    ),
    SecretPattern(
        name="Generic Secret Assignment",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=re.compile(
            r"(?i)(?:secret|api_?key|access_?key|auth_?token|private_?key)"
            r"\s*[=:]\s*[\"']?[A-Za-z0-9+/=_\-]{16,}[\"']?"
        ),
        severity=Severity.HIGH,
        description="Secret or API key value in configuration",
        min_entropy=3.0,
    ),
    SecretPattern(
        name="Generic Token Assignment",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=re.compile(
            r"(?i)(?:token|bearer)\s*[=:]\s*[\"']?[A-Za-z0-9+/=_\-]{20,}[\"']?"
        ),
        severity=Severity.HIGH,
        description="Token value in configuration",
        min_entropy=3.0,
    ),
    SecretPattern(
        name="RSA Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="RSA private key in PEM format",
    ),
    SecretPattern(
        name="EC Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=re.compile(r"-----BEGIN EC PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="Elliptic curve private key in PEM format",
    ),
    SecretPattern(
        name="DSA Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=re.compile(r"-----BEGIN DSA PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="DSA private key in PEM format",
    ),
    SecretPattern(
        name="OpenSSH Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="OpenSSH private key",
    ),
    SecretPattern(
        name="Generic Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=re.compile(r"-----BEGIN PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="PKCS#8 private key in PEM format",
    ),
]


def _mask_secret(value: str, visible_chars: int = 6) -> str:
    """Mask a secret value, showing only the first few characters."""
    if len(value) <= visible_chars:
        return "*" * len(value)
    return value[:visible_chars] + "*" * (len(value) - visible_chars)


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    import math

    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


class SecretsScanner:
    """Scans cloud provider configuration stores for exposed secrets.

    Supports AWS, Azure, and GCP.  Checks Lambda env vars, EC2 user data,
    ECS task definitions, SSM parameters, App Service configs, Cloud Function
    env vars, and more.
    """

    def __init__(
        self,
        extra_patterns: Optional[list[SecretPattern]] = None,
        entropy_threshold: float = 0.0,
    ) -> None:
        """Initialize the scanner.

        Args:
            extra_patterns: Additional :class:`SecretPattern` objects to use
                alongside the built-in set.
            entropy_threshold: Global minimum Shannon entropy for a match
                to be reported.  Set to ``0`` to rely only on per-pattern
                thresholds.
        """
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        self.patterns = list(SECRET_PATTERNS)
        if extra_patterns:
            self.patterns.extend(extra_patterns)
        self.entropy_threshold = entropy_threshold

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def scan(
        self,
        provider: str,
        session: Any,
        deep: bool = False,
    ) -> list[Finding]:
        """Scan a cloud provider for exposed secrets.

        Args:
            provider: One of ``aws``, ``azure``, ``gcp``.
            session: Provider-specific session or credential.
                - AWS: ``boto3.Session``
                - Azure: ``(credential, subscription_id)`` tuple
                - GCP: ``(project_id, google.auth.credentials.Credentials)`` tuple
            deep: When *True*, scan additional sources (SSM parameters,
                Key Vault access patterns, Secret Manager, etc.).

        Returns:
            List of :class:`Finding` objects, one per detected secret.
        """
        provider = provider.lower().strip()
        if provider == "aws":
            return self._scan_aws(session, deep=deep)
        elif provider == "azure":
            credential, subscription_id = session
            return self._scan_azure(credential, subscription_id, deep=deep)
        elif provider == "gcp":
            project_id, credentials = session
            return self._scan_gcp(project_id, credentials, deep=deep)
        else:
            raise ValueError(f"Unsupported provider: {provider!r}. Use aws, azure, or gcp.")

    # ------------------------------------------------------------------
    # Pattern matching
    # ------------------------------------------------------------------

    def _scan_text(
        self,
        text: str,
        source_label: str,
        resource_id: str,
        provider: str,
    ) -> list[Finding]:
        """Scan a text blob for secret patterns.

        Args:
            text: The text to scan.
            source_label: Human-readable label for where the text came from
                (e.g., "Lambda env var MY_SECRET").
            resource_id: The cloud resource ID associated with this text.
            provider: The cloud provider name.

        Returns:
            List of :class:`Finding` objects for each detected secret.
        """
        findings: list[Finding] = []
        for sp in self.patterns:
            for match in sp.pattern.finditer(text):
                matched_text = match.group(0)

                # Entropy check
                if sp.min_entropy > 0:
                    entropy = _shannon_entropy(matched_text)
                    if entropy < sp.min_entropy:
                        continue
                if self.entropy_threshold > 0:
                    entropy = _shannon_entropy(matched_text)
                    if entropy < self.entropy_threshold:
                        continue

                masked = _mask_secret(matched_text)
                finding = Finding(
                    rule_id=f"secrets-{sp.secret_type.value}",
                    title=f"Exposed {sp.name}",
                    description=(
                        f"{sp.description}. Found in {source_label}."
                    ),
                    severity=sp.severity,
                    provider=provider,
                    resource_id=resource_id,
                    evidence=f"Detected pattern: {masked}",
                    remediation=self._remediation_for(sp.secret_type),
                )
                findings.append(finding)
        return findings

    @staticmethod
    def _remediation_for(secret_type: SecretType) -> str:
        """Return remediation advice for a secret type."""
        remediations: dict[SecretType, str] = {
            SecretType.AWS_ACCESS_KEY: (
                "Rotate the AWS access key immediately via IAM console. "
                "Move to IAM roles or temporary credentials (STS) instead of long-lived keys."
            ),
            SecretType.AWS_SECRET_KEY: (
                "Rotate the associated access key pair. Use IAM roles, "
                "instance profiles, or Secrets Manager for credential storage."
            ),
            SecretType.AZURE_CONNECTION_STRING: (
                "Regenerate the storage account key or SQL password. "
                "Use Azure Key Vault references or managed identities."
            ),
            SecretType.GCP_SERVICE_ACCOUNT_KEY: (
                "Delete the service account key and use Workload Identity "
                "Federation or attached service accounts instead."
            ),
            SecretType.JWT_TOKEN: (
                "Revoke the JWT and rotate the signing key if compromised. "
                "Ensure tokens are short-lived and stored securely."
            ),
            SecretType.DATABASE_URI: (
                "Rotate the database password. Store connection strings in "
                "a secrets manager, not in environment variables or config."
            ),
            SecretType.SLACK_TOKEN: (
                "Revoke the Slack token and generate a new one. "
                "Store tokens in a secrets manager."
            ),
            SecretType.GITHUB_TOKEN: (
                "Revoke the GitHub token and create a new fine-grained PAT "
                "with minimal scopes. Use GitHub Apps where possible."
            ),
            SecretType.GENERIC_SECRET: (
                "Rotate the credential and move it to a secrets management "
                "service (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager)."
            ),
            SecretType.PRIVATE_KEY: (
                "Revoke the key pair and generate a new one. Never store "
                "private keys in environment variables or cloud configs."
            ),
            SecretType.GENERIC_API_KEY: (
                "Rotate the API key and restrict its permissions/scope. "
                "Store it in a secrets manager."
            ),
            SecretType.BEARER_TOKEN: (
                "Revoke the token and re-issue. Use short-lived tokens "
                "and store them in a secure vault."
            ),
        }
        return remediations.get(
            secret_type,
            "Rotate the credential immediately and move to a secrets management solution.",
        )

    # ------------------------------------------------------------------
    # AWS scanning
    # ------------------------------------------------------------------

    def _scan_aws(self, session: Any, deep: bool = False) -> list[Finding]:
        """Scan AWS configuration sources for secrets."""
        findings: list[Finding] = []

        # --- Lambda environment variables ---
        try:
            lam = session.client("lambda")
            paginator = lam.get_paginator("list_functions")
            for page in paginator.paginate():
                for fn in page.get("Functions", []):
                    fn_name = fn["FunctionName"]
                    fn_arn = fn["FunctionArn"]
                    env_vars = fn.get("Environment", {}).get("Variables", {})
                    for key, value in env_vars.items():
                        findings.extend(
                            self._scan_text(
                                value,
                                source_label=f"Lambda function '{fn_name}' env var '{key}'",
                                resource_id=fn_arn,
                                provider="aws",
                            )
                        )
        except Exception as exc:
            self.logger.warning("Lambda env var scan failed: %s", exc)

        # --- EC2 user data ---
        try:
            ec2 = session.client("ec2")
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                for res in page.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        inst_id = inst["InstanceId"]
                        try:
                            user_data_resp = ec2.describe_instance_attribute(
                                InstanceId=inst_id, Attribute="userData"
                            )
                            ud = user_data_resp.get("UserData", {}).get("Value", "")
                            if ud:
                                try:
                                    decoded = base64.b64decode(ud).decode("utf-8", errors="replace")
                                except Exception:
                                    decoded = ud
                                findings.extend(
                                    self._scan_text(
                                        decoded,
                                        source_label=f"EC2 instance '{inst_id}' user data",
                                        resource_id=inst_id,
                                        provider="aws",
                                    )
                                )
                        except Exception:
                            pass
        except Exception as exc:
            self.logger.warning("EC2 user data scan failed: %s", exc)

        # --- ECS task definitions ---
        try:
            ecs = session.client("ecs")
            td_arns = ecs.list_task_definitions(status="ACTIVE").get(
                "taskDefinitionArns", []
            )
            for td_arn in td_arns:
                try:
                    td = ecs.describe_task_definition(taskDefinition=td_arn).get(
                        "taskDefinition", {}
                    )
                    for container in td.get("containerDefinitions", []):
                        container_name = container.get("name", "unknown")
                        for env in container.get("environment", []):
                            findings.extend(
                                self._scan_text(
                                    env.get("value", ""),
                                    source_label=(
                                        f"ECS task def '{td.get('family', 'unknown')}' "
                                        f"container '{container_name}' env '{env.get('name', '')}'"
                                    ),
                                    resource_id=td_arn,
                                    provider="aws",
                                )
                            )
                except Exception:
                    pass
        except Exception as exc:
            self.logger.warning("ECS task definition scan failed: %s", exc)

        # --- CloudFormation parameters ---
        try:
            cfn = session.client("cloudformation")
            paginator = cfn.get_paginator("describe_stacks")
            for page in paginator.paginate():
                for stack in page.get("Stacks", []):
                    stack_name = stack.get("StackName", "unknown")
                    stack_id = stack.get("StackId", stack_name)
                    for param in stack.get("Parameters", []):
                        # Skip NoEcho parameters (they're masked anyway)
                        pval = param.get("ParameterValue", "")
                        pkey = param.get("ParameterKey", "")
                        if pval and pval != "****":
                            findings.extend(
                                self._scan_text(
                                    pval,
                                    source_label=f"CloudFormation stack '{stack_name}' parameter '{pkey}'",
                                    resource_id=stack_id,
                                    provider="aws",
                                )
                            )
        except Exception as exc:
            self.logger.warning("CloudFormation parameter scan failed: %s", exc)

        # --- Deep: SSM parameters ---
        if deep:
            try:
                ssm = session.client("ssm")
                paginator = ssm.get_paginator("describe_parameters")
                for page in paginator.paginate():
                    for param_meta in page.get("Parameters", []):
                        param_name = param_meta["Name"]
                        param_type = param_meta.get("Type", "")
                        # Only scan String and StringList, not SecureString
                        # (SecureString requires KMS and is intended for secrets)
                        if param_type in ("String", "StringList"):
                            try:
                                param = ssm.get_parameter(Name=param_name)
                                pval = param.get("Parameter", {}).get("Value", "")
                                findings.extend(
                                    self._scan_text(
                                        pval,
                                        source_label=f"SSM parameter '{param_name}' (type: {param_type})",
                                        resource_id=param_name,
                                        provider="aws",
                                    )
                                )
                            except Exception:
                                pass
            except Exception as exc:
                self.logger.warning("SSM parameter scan failed: %s", exc)

        return findings

    # ------------------------------------------------------------------
    # Azure scanning
    # ------------------------------------------------------------------

    def _scan_azure(
        self,
        credential: Any,
        subscription_id: str,
        deep: bool = False,
    ) -> list[Finding]:
        """Scan Azure configuration sources for secrets."""
        findings: list[Finding] = []

        try:
            from azure.mgmt.web import WebSiteManagementClient

            # --- App Service / Function App configuration ---
            try:
                web_client = WebSiteManagementClient(credential, subscription_id)
                for app in web_client.web_apps.list():
                    app_name = app.name
                    rg_name = app.resource_group if hasattr(app, "resource_group") else (
                        app.id.split("/")[4] if app.id else "unknown"
                    )

                    # App settings
                    try:
                        settings = web_client.web_apps.list_application_settings(
                            rg_name, app_name
                        )
                        for key, value in (settings.properties or {}).items():
                            findings.extend(
                                self._scan_text(
                                    value,
                                    source_label=f"App Service '{app_name}' setting '{key}'",
                                    resource_id=app.id or app_name,
                                    provider="azure",
                                )
                            )
                    except Exception:
                        pass

                    # Connection strings
                    try:
                        conn_strings = web_client.web_apps.list_connection_strings(
                            rg_name, app_name
                        )
                        for key, conn in (conn_strings.properties or {}).items():
                            value = getattr(conn, "value", "")
                            if value:
                                findings.extend(
                                    self._scan_text(
                                        value,
                                        source_label=f"App Service '{app_name}' connection string '{key}'",
                                        resource_id=app.id or app_name,
                                        provider="azure",
                                    )
                                )
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("Azure App Service config scan failed: %s", exc)

        except ImportError:
            self.logger.error("Azure SDK not installed — pip install azure-mgmt-web")

        # --- ARM template parameters (via Resource Graph or deployments) ---
        try:
            from azure.mgmt.resource import ResourceManagementClient

            try:
                resource_client = ResourceManagementClient(credential, subscription_id)
                for rg in resource_client.resource_groups.list():
                    rg_name = rg.name
                    try:
                        deployments = resource_client.deployments.list_by_resource_group(rg_name)
                        for dep in deployments:
                            dep_name = dep.name
                            try:
                                dep_detail = resource_client.deployments.get(rg_name, dep_name)
                                params = getattr(dep_detail.properties, "parameters", {}) or {}
                                for pkey, pval_obj in params.items():
                                    pval = pval_obj.get("value", "") if isinstance(pval_obj, dict) else str(pval_obj)
                                    if isinstance(pval, str) and pval:
                                        findings.extend(
                                            self._scan_text(
                                                pval,
                                                source_label=f"ARM deployment '{dep_name}' in RG '{rg_name}' parameter '{pkey}'",
                                                resource_id=dep.id or dep_name,
                                                provider="azure",
                                            )
                                        )
                            except Exception:
                                pass
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("Azure ARM deployment scan failed: %s", exc)

        except ImportError:
            self.logger.debug("azure-mgmt-resource not installed, skipping ARM template scan")

        # --- Deep: Key Vault access patterns ---
        if deep:
            try:
                from azure.mgmt.keyvault import KeyVaultManagementClient

                kv_client = KeyVaultManagementClient(credential, subscription_id)
                for vault in kv_client.vaults.list():
                    vault_name = vault.name
                    vault_id = vault.id or vault_name
                    rg_name = vault_id.split("/")[4] if vault_id and "/" in vault_id else ""
                    if not rg_name:
                        continue

                    try:
                        vault_detail = kv_client.vaults.get(rg_name, vault_name)
                        access_policies = getattr(
                            vault_detail.properties, "access_policies", []
                        ) or []

                        # Flag vaults with overly broad access
                        for policy in access_policies:
                            secret_perms = getattr(
                                getattr(policy, "permissions", None), "secrets", []
                            ) or []
                            if "all" in [p.lower() for p in secret_perms]:
                                findings.append(
                                    Finding(
                                        rule_id="secrets-keyvault-broad-access",
                                        title=f"Key Vault '{vault_name}' has 'all' secret permissions",
                                        description=(
                                            f"Object ID {getattr(policy, 'object_id', 'N/A')} "
                                            f"has 'all' permissions on secrets in Key Vault '{vault_name}'. "
                                            "This grants get, list, set, delete, backup, restore, recover, and purge."
                                        ),
                                        severity=Severity.HIGH,
                                        provider="azure",
                                        resource_id=vault_id,
                                        evidence=f"Secret permissions: {secret_perms}",
                                        remediation=(
                                            "Apply least privilege — grant only the specific "
                                            "secret permissions needed (e.g., get, list)."
                                        ),
                                    )
                                )
                    except Exception:
                        pass
            except ImportError:
                self.logger.debug("azure-mgmt-keyvault not installed, skipping Key Vault scan")
            except Exception as exc:
                self.logger.warning("Azure Key Vault access scan failed: %s", exc)

        return findings

    # ------------------------------------------------------------------
    # GCP scanning
    # ------------------------------------------------------------------

    def _scan_gcp(
        self,
        project_id: str,
        credentials: Any,
        deep: bool = False,
    ) -> list[Finding]:
        """Scan GCP configuration sources for secrets."""
        findings: list[Finding] = []

        try:
            from googleapiclient.discovery import build as gcp_build

            # --- Cloud Function environment variables ---
            try:
                functions_svc = gcp_build("cloudfunctions", "v1", credentials=credentials)
                funcs = functions_svc.projects().locations().functions().list(
                    parent=f"projects/{project_id}/locations/-"
                ).execute()

                for fn in funcs.get("functions", []):
                    fn_name = fn.get("name", "unknown")
                    short_name = fn_name.split("/")[-1] if "/" in fn_name else fn_name
                    env_vars = fn.get("environmentVariables", {})
                    for key, value in env_vars.items():
                        findings.extend(
                            self._scan_text(
                                value,
                                source_label=f"Cloud Function '{short_name}' env var '{key}'",
                                resource_id=fn_name,
                                provider="gcp",
                            )
                        )

                    # Also check build env vars
                    build_env = fn.get("buildEnvironmentVariables", {})
                    for key, value in build_env.items():
                        findings.extend(
                            self._scan_text(
                                value,
                                source_label=f"Cloud Function '{short_name}' build env var '{key}'",
                                resource_id=fn_name,
                                provider="gcp",
                            )
                        )
            except Exception as exc:
                self.logger.warning("GCP Cloud Functions env scan failed: %s", exc)

            # --- Compute instance metadata (startup scripts) ---
            try:
                compute = gcp_build("compute", "v1", credentials=credentials)
                result = compute.instances().aggregatedList(project=project_id).execute()
                for zone, instances_scoped in result.get("items", {}).items():
                    for inst in instances_scoped.get("instances", []):
                        inst_name = inst["name"]
                        inst_self_link = inst.get("selfLink", inst_name)
                        metadata_items = inst.get("metadata", {}).get("items", [])
                        for item in metadata_items:
                            key = item.get("key", "")
                            value = item.get("value", "")
                            if value and key in (
                                "startup-script",
                                "shutdown-script",
                                "user-data",
                                "windows-startup-script-ps1",
                            ):
                                findings.extend(
                                    self._scan_text(
                                        value,
                                        source_label=f"Compute instance '{inst_name}' metadata '{key}'",
                                        resource_id=inst_self_link,
                                        provider="gcp",
                                    )
                                )
                            # Scan all custom metadata for secrets
                            elif value and not key.startswith("gce-"):
                                findings.extend(
                                    self._scan_text(
                                        value,
                                        source_label=f"Compute instance '{inst_name}' metadata '{key}'",
                                        resource_id=inst_self_link,
                                        provider="gcp",
                                    )
                                )
            except Exception as exc:
                self.logger.warning("GCP Compute metadata scan failed: %s", exc)

            # --- GKE pod environment variables ---
            try:
                container = gcp_build("container", "v1", credentials=credentials)
                clusters_resp = container.projects().locations().clusters().list(
                    parent=f"projects/{project_id}/locations/-"
                ).execute()
                for cluster in clusters_resp.get("clusters", []):
                    cluster_name = cluster["name"]
                    # Check node pool configs for env vars in node metadata
                    for pool in cluster.get("nodePools", []):
                        pool_name = pool.get("name", "unknown")
                        config = pool.get("config", {})
                        metadata = config.get("metadata", {})
                        for key, value in metadata.items():
                            if value:
                                findings.extend(
                                    self._scan_text(
                                        value,
                                        source_label=(
                                            f"GKE cluster '{cluster_name}' "
                                            f"node pool '{pool_name}' metadata '{key}'"
                                        ),
                                        resource_id=cluster.get("selfLink", cluster_name),
                                        provider="gcp",
                                    )
                                )
            except Exception as exc:
                self.logger.warning("GKE pod env scan failed: %s", exc)

            # --- Deep: Secret Manager access patterns ---
            if deep:
                try:
                    sm = gcp_build("secretmanager", "v1", credentials=credentials)
                    secrets_resp = sm.projects().secrets().list(
                        parent=f"projects/{project_id}"
                    ).execute()

                    for secret in secrets_resp.get("secrets", []):
                        secret_name = secret["name"]
                        short_name = secret_name.split("/")[-1]

                        # Check IAM policy for overly broad access
                        try:
                            policy = sm.projects().secrets().getIamPolicy(
                                resource=secret_name
                            ).execute()
                            for binding in policy.get("bindings", []):
                                role = binding.get("role", "")
                                members = binding.get("members", [])
                                if "allUsers" in members or "allAuthenticatedUsers" in members:
                                    findings.append(
                                        Finding(
                                            rule_id="secrets-secretmanager-public-access",
                                            title=f"Secret '{short_name}' is publicly accessible",
                                            description=(
                                                f"Secret Manager secret '{short_name}' grants "
                                                f"'{role}' to {'allUsers' if 'allUsers' in members else 'allAuthenticatedUsers'}."
                                            ),
                                            severity=Severity.CRITICAL,
                                            provider="gcp",
                                            resource_id=secret_name,
                                            evidence=f"Role: {role}, Members: {members}",
                                            remediation=(
                                                "Remove allUsers/allAuthenticatedUsers from the "
                                                "secret's IAM policy. Grant access only to specific "
                                                "service accounts."
                                            ),
                                        )
                                    )
                        except Exception:
                            pass
                except Exception as exc:
                    self.logger.warning("GCP Secret Manager scan failed: %s", exc)

        except ImportError:
            self.logger.error("Google Cloud SDK not installed — pip install google-api-python-client google-auth")

        return findings

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def scan_text_blob(
        self,
        text: str,
        source_label: str = "text blob",
        resource_id: str = "manual",
        provider: str = "unknown",
    ) -> list[Finding]:
        """Scan an arbitrary text string for secrets.

        Useful for ad-hoc scanning of configuration files, scripts, or
        other text content outside of cloud API sources.

        Args:
            text: Text content to scan.
            source_label: Description of the text source.
            resource_id: Resource identifier to associate findings with.
            provider: Cloud provider name.

        Returns:
            List of :class:`Finding` objects.
        """
        return self._scan_text(text, source_label, resource_id, provider)
