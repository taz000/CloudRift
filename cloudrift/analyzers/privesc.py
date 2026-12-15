"""IAM Privilege Escalation Path Finder — multi-cloud privilege escalation analysis.

Enumerates escalation paths across AWS, Azure, and GCP by analyzing IAM policies,
role trust relationships, and service-level permissions to identify chains that
lead to elevated access.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


class EscalationRisk(str, Enum):
    """Risk level for an escalation path."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class EscalationPath:
    """A single privilege escalation path."""

    steps: list[str]
    risk: str
    impact: str
    exploitation: str
    provider: str
    source_principal: str = ""
    target_principal: str = ""
    required_permissions: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# AWS escalation path definitions
# ---------------------------------------------------------------------------

AWS_ESCALATION_PATHS: list[dict[str, Any]] = [
    {
        "name": "CreatePolicy_AttachUserPolicy",
        "permissions": ["iam:CreatePolicy", "iam:AttachUserPolicy"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Full IAM admin — attacker creates an AdministratorAccess-equivalent policy and attaches it to their own user",
        "exploitation": (
            "1. iam:CreatePolicy with Action:* Resource:*\n"
            "2. iam:AttachUserPolicy targeting own user ARN\n"
            "3. Attacker now has full AWS account access"
        ),
    },
    {
        "name": "PassRole_Lambda_Invoke",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Code execution as any passable IAM role — attacker deploys Lambda with a privileged role and invokes it",
        "exploitation": (
            "1. iam:PassRole a high-privilege role to Lambda\n"
            "2. lambda:CreateFunction with inline code that calls IAM/STS\n"
            "3. lambda:InvokeFunction to execute as the role\n"
            "4. Retrieve credentials from function response"
        ),
    },
    {
        "name": "PassRole_EC2_RunInstances",
        "permissions": ["iam:PassRole", "ec2:RunInstances"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Instance as privileged role — attacker launches EC2 with an instance profile and pivots via IMDS",
        "exploitation": (
            "1. iam:PassRole a privileged instance profile\n"
            "2. ec2:RunInstances with the profile + user-data reverse shell\n"
            "3. Curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>\n"
            "4. Exfiltrate temporary credentials"
        ),
    },
    {
        "name": "AssumeRole_Chain",
        "permissions": ["sts:AssumeRole"],
        "risk": EscalationRisk.HIGH,
        "impact": "Chained role assumption — attacker follows trust relationships: role A → B → C → admin",
        "exploitation": (
            "1. sts:AssumeRole to first role in chain\n"
            "2. Use returned credentials to assume next role\n"
            "3. Repeat until reaching a role with admin-level permissions\n"
            "4. Each hop may cross accounts"
        ),
    },
    {
        "name": "CreateLoginProfile",
        "permissions": ["iam:CreateLoginProfile"],
        "risk": EscalationRisk.HIGH,
        "impact": "Console access to any IAM user — attacker sets a password for a user that lacks one",
        "exploitation": (
            "1. iam:CreateLoginProfile for target user\n"
            "2. Set a known password\n"
            "3. Log in to AWS Console as the target user"
        ),
    },
    {
        "name": "CreateAccessKey",
        "permissions": ["iam:CreateAccessKey"],
        "risk": EscalationRisk.HIGH,
        "impact": "API access to any IAM user — attacker generates access keys for a privileged user",
        "exploitation": (
            "1. iam:CreateAccessKey for target privileged user\n"
            "2. Use returned AccessKeyId + SecretAccessKey\n"
            "3. Full programmatic access as the target user"
        ),
    },
    {
        "name": "UpdateLoginProfile",
        "permissions": ["iam:UpdateLoginProfile"],
        "risk": EscalationRisk.HIGH,
        "impact": "Password reset for any user — attacker overwrites existing console password",
        "exploitation": (
            "1. iam:UpdateLoginProfile for target user\n"
            "2. Set new password (no old password required)\n"
            "3. Log in to AWS Console as the target user"
        ),
    },
    {
        "name": "PutUserPolicy",
        "permissions": ["iam:PutUserPolicy"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Self-escalation — attacker writes an inline admin policy directly onto their own user",
        "exploitation": (
            "1. iam:PutUserPolicy on own user\n"
            "2. Inline policy with Action:* Resource:*\n"
            "3. Immediate admin access"
        ),
    },
    {
        "name": "PutRolePolicy",
        "permissions": ["iam:PutRolePolicy"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Role escalation — attacker writes an inline admin policy onto an assumable role",
        "exploitation": (
            "1. iam:PutRolePolicy on assumable role\n"
            "2. Inline policy with Action:* Resource:*\n"
            "3. sts:AssumeRole to get admin credentials"
        ),
    },
    {
        "name": "AddUserToGroup",
        "permissions": ["iam:AddUserToGroup"],
        "risk": EscalationRisk.HIGH,
        "impact": "Group privilege inheritance — attacker adds self to an admin group",
        "exploitation": (
            "1. Enumerate groups with admin-level policies\n"
            "2. iam:AddUserToGroup adding own user to admin group\n"
            "3. Inherit all group policies"
        ),
    },
    {
        "name": "Glue_CreateDevEndpoint_PassRole",
        "permissions": ["glue:CreateDevEndpoint", "iam:PassRole"],
        "risk": EscalationRisk.HIGH,
        "impact": "Code execution as Glue service role — attacker creates a development endpoint with a privileged role",
        "exploitation": (
            "1. iam:PassRole a privileged role to Glue\n"
            "2. glue:CreateDevEndpoint with SSH public key\n"
            "3. SSH into endpoint and access role credentials via IMDS\n"
            "4. Operate as the Glue service role"
        ),
    },
    {
        "name": "Lambda_UpdateFunctionCode",
        "permissions": ["lambda:UpdateFunctionCode"],
        "risk": EscalationRisk.HIGH,
        "impact": "Code injection into existing Lambda — attacker replaces function code to exfiltrate role credentials",
        "exploitation": (
            "1. Identify Lambda with a privileged execution role\n"
            "2. lambda:UpdateFunctionCode with malicious handler\n"
            "3. Trigger function (or wait for existing trigger)\n"
            "4. Exfiltrate role credentials from execution environment"
        ),
    },
    {
        "name": "EC2_RunInstances_PassRole_ReverseShell",
        "permissions": ["ec2:RunInstances", "iam:PassRole"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Reverse shell with privileged instance profile — combines PassRole + RunInstances + user-data shell",
        "exploitation": (
            "1. iam:PassRole a privileged instance profile\n"
            "2. ec2:RunInstances with UserData containing reverse shell\n"
            "3. Instance connects back to attacker C2\n"
            "4. Attacker accesses IMDS for role credentials"
        ),
    },
    {
        "name": "CreatePolicyVersion",
        "permissions": ["iam:CreatePolicyVersion"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Policy rewrite — attacker creates a new version of an existing managed policy with admin perms",
        "exploitation": (
            "1. iam:CreatePolicyVersion on existing managed policy\n"
            "2. New version with Action:* Resource:*\n"
            "3. Set as default version (--set-as-default)\n"
            "4. All principals using this policy gain admin"
        ),
    },
    {
        "name": "SetDefaultPolicyVersion",
        "permissions": ["iam:SetDefaultPolicyVersion"],
        "risk": EscalationRisk.HIGH,
        "impact": "Policy version switch — attacker activates an older, more permissive policy version",
        "exploitation": (
            "1. List policy versions for a managed policy\n"
            "2. Identify an older version with more permissions\n"
            "3. iam:SetDefaultPolicyVersion to activate it\n"
            "4. All attached principals inherit the permissive version"
        ),
    },
    {
        "name": "AttachGroupPolicy",
        "permissions": ["iam:AttachGroupPolicy"],
        "risk": EscalationRisk.HIGH,
        "impact": "Group escalation — attacker attaches admin policy to a group they belong to",
        "exploitation": (
            "1. Identify group membership\n"
            "2. iam:AttachGroupPolicy with AdministratorAccess ARN\n"
            "3. All group members inherit admin access"
        ),
    },
    {
        "name": "Lambda_CreateEventSourceMapping",
        "permissions": ["lambda:CreateEventSourceMapping", "lambda:CreateFunction"],
        "risk": EscalationRisk.HIGH,
        "impact": "Triggered code execution — attacker creates function + event trigger to execute as Lambda role",
        "exploitation": (
            "1. lambda:CreateFunction with malicious code\n"
            "2. lambda:CreateEventSourceMapping (SQS, DynamoDB, Kinesis)\n"
            "3. Send event to trigger source\n"
            "4. Function executes with its IAM role"
        ),
    },
    {
        "name": "CloudFormation_CreateStack_PassRole",
        "permissions": ["cloudformation:CreateStack", "iam:PassRole"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Infrastructure-as-code escalation — attacker deploys a stack that creates admin resources",
        "exploitation": (
            "1. iam:PassRole a privileged CFN service role\n"
            "2. cloudformation:CreateStack with template creating admin user/role\n"
            "3. Stack provisions resources as the service role\n"
            "4. Attacker uses newly created admin resources"
        ),
    },
    {
        "name": "DataPipeline_CreatePipeline_PassRole",
        "permissions": ["datapipeline:CreatePipeline", "iam:PassRole"],
        "risk": EscalationRisk.HIGH,
        "impact": "Pipeline code execution — attacker creates a pipeline that runs commands as a privileged role",
        "exploitation": (
            "1. iam:PassRole a privileged role to Data Pipeline\n"
            "2. datapipeline:CreatePipeline with ShellCommandActivity\n"
            "3. Pipeline executes arbitrary commands as the role\n"
            "4. Exfiltrate credentials or modify resources"
        ),
    },
    {
        "name": "Glue_UpdateDevEndpoint",
        "permissions": ["glue:UpdateDevEndpoint"],
        "risk": EscalationRisk.MEDIUM,
        "impact": "Endpoint hijack — attacker replaces SSH key on existing Glue dev endpoint to access its role",
        "exploitation": (
            "1. Identify existing Glue dev endpoint with privileged role\n"
            "2. glue:UpdateDevEndpoint to replace SSH public key\n"
            "3. SSH into endpoint\n"
            "4. Access role credentials via IMDS"
        ),
    },
    {
        "name": "SageMaker_CreateNotebookInstance_PassRole",
        "permissions": ["sagemaker:CreateNotebookInstance", "iam:PassRole"],
        "risk": EscalationRisk.HIGH,
        "impact": "Notebook code execution — attacker creates SageMaker notebook with a privileged role",
        "exploitation": (
            "1. iam:PassRole a privileged role to SageMaker\n"
            "2. sagemaker:CreateNotebookInstance with lifecycle config\n"
            "3. Access Jupyter notebook via presigned URL\n"
            "4. Execute code as the SageMaker execution role"
        ),
    },
]

# ---------------------------------------------------------------------------
# Azure escalation path definitions
# ---------------------------------------------------------------------------

AZURE_ESCALATION_PATHS: list[dict[str, Any]] = [
    {
        "name": "GlobalAdmin_RoleAssignment",
        "permissions": ["Microsoft.Authorization/roleAssignments/write"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Global Admin role assignment — attacker grants self Global Administrator in Azure AD",
        "exploitation": (
            "1. Access Azure AD with roleAssignments/write\n"
            "2. Assign Global Administrator role to attacker principal\n"
            "3. Full control over Azure AD tenant and all subscriptions"
        ),
    },
    {
        "name": "AppAdmin_SPSecret",
        "permissions": ["microsoft.directory/applications/credentials/update"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "App registration secret theft — attacker adds credentials to a privileged app registration and authenticates as its service principal",
        "exploitation": (
            "1. Identify app registration with privileged API permissions\n"
            "2. Add new client secret or certificate\n"
            "3. Authenticate as the service principal\n"
            "4. Inherit all application permissions (app roles)"
        ),
    },
    {
        "name": "ManagedIdentity_VM",
        "permissions": ["Microsoft.Compute/virtualMachines/read"],
        "risk": EscalationRisk.HIGH,
        "impact": "Managed Identity abuse — attacker accesses a VM with a privileged system/user-assigned managed identity",
        "exploitation": (
            "1. Identify VMs with privileged managed identities\n"
            "2. Access VM via SSH/RDP or command execution\n"
            "3. Curl IMDS: http://169.254.169.254/metadata/identity/oauth2/token\n"
            "4. Use token to access Azure resources as the managed identity"
        ),
    },
    {
        "name": "KeyVault_SecretRetrieval",
        "permissions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action"],
        "risk": EscalationRisk.HIGH,
        "impact": "Key Vault secret retrieval — attacker reads secrets, certificates, and keys from accessible vaults",
        "exploitation": (
            "1. Enumerate Key Vaults with access policies permitting reads\n"
            "2. List and retrieve secrets (connection strings, API keys)\n"
            "3. List and retrieve certificates (including private keys)\n"
            "4. Use retrieved credentials to pivot to other services"
        ),
    },
    {
        "name": "Contributor_VMPasswordReset",
        "permissions": ["Microsoft.Compute/virtualMachines/write"],
        "risk": EscalationRisk.HIGH,
        "impact": "VM password reset — Contributor resets admin password on a VM to gain OS-level access",
        "exploitation": (
            "1. Contributor role on a resource group with VMs\n"
            "2. Use VMAccessAgent extension to reset admin password\n"
            "3. RDP/SSH into VM with new credentials\n"
            "4. Access managed identity tokens and local secrets"
        ),
    },
    {
        "name": "AutomationAccount_RunAs",
        "permissions": ["Microsoft.Automation/automationAccounts/read"],
        "risk": EscalationRisk.HIGH,
        "impact": "Automation Account credential theft — attacker extracts RunAs account certificates or stored credentials",
        "exploitation": (
            "1. Access Automation Account with read/write\n"
            "2. Create or modify runbook to dump RunAs certificate\n"
            "3. Export certificate and authenticate as the RunAs SP\n"
            "4. RunAs SP typically has Contributor on subscription"
        ),
    },
    {
        "name": "LogicApp_ManagedIdentityToken",
        "permissions": ["Microsoft.Logic/workflows/write"],
        "risk": EscalationRisk.HIGH,
        "impact": "Logic App identity token theft — attacker modifies workflow to exfiltrate managed identity tokens",
        "exploitation": (
            "1. Create/modify Logic App with system-assigned managed identity\n"
            "2. Add HTTP action requesting IMDS token endpoint\n"
            "3. Exfiltrate token to attacker-controlled endpoint\n"
            "4. Use token for Azure API calls as the managed identity"
        ),
    },
    {
        "name": "CustomRole_RoleAssignmentWrite",
        "permissions": ["Microsoft.Authorization/roleAssignments/write"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Custom role with roleAssignments/write — equivalent to User Access Administrator, can grant any role",
        "exploitation": (
            "1. Identify custom role with Microsoft.Authorization/roleAssignments/write\n"
            "2. Create role assignment granting Owner or Contributor\n"
            "3. Assign to attacker principal at subscription scope\n"
            "4. Full control over all resources in subscription"
        ),
    },
]

# ---------------------------------------------------------------------------
# GCP escalation path definitions
# ---------------------------------------------------------------------------

GCP_ESCALATION_PATHS: list[dict[str, Any]] = [
    {
        "name": "SA_KeyCreate",
        "permissions": ["iam.serviceAccountKeys.create"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Service account impersonation — attacker creates a key for any SA and authenticates as it",
        "exploitation": (
            "1. Identify service accounts with privileged roles\n"
            "2. iam.serviceAccountKeys.create for target SA\n"
            "3. Download JSON key file\n"
            "4. Authenticate as the service account with gcloud/API"
        ),
    },
    {
        "name": "SA_ActAs_ComputeCreate",
        "permissions": ["iam.serviceAccounts.actAs", "compute.instances.create"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Instance as service account — attacker creates a Compute instance running as a privileged SA",
        "exploitation": (
            "1. iam.serviceAccounts.actAs on a privileged SA\n"
            "2. compute.instances.create with --service-account flag\n"
            "3. SSH into instance\n"
            "4. Access SA credentials via metadata server"
        ),
    },
    {
        "name": "SA_GetAccessToken",
        "permissions": ["iam.serviceAccounts.getAccessToken"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Direct token generation — attacker generates an access token for any SA without a key file",
        "exploitation": (
            "1. iam.serviceAccounts.getAccessToken on target SA\n"
            "2. Receive OAuth2 access token\n"
            "3. Use token directly in API calls\n"
            "4. Token valid for 1 hour, can be refreshed"
        ),
    },
    {
        "name": "SetIamPolicy_Project",
        "permissions": ["resourcemanager.projects.setIamPolicy"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Project IAM takeover — attacker grants self Owner role on the entire project",
        "exploitation": (
            "1. resourcemanager.projects.getIamPolicy to read current bindings\n"
            "2. Add attacker principal as roles/owner\n"
            "3. resourcemanager.projects.setIamPolicy with modified bindings\n"
            "4. Full control over all project resources"
        ),
    },
    {
        "name": "DeploymentManager_Deploy",
        "permissions": ["deploymentmanager.deployments.create"],
        "risk": EscalationRisk.HIGH,
        "impact": "Deployment Manager escalation — deployments run as the project's Google APIs service account",
        "exploitation": (
            "1. deploymentmanager.deployments.create\n"
            "2. YAML template creating IAM bindings or resources\n"
            "3. Deployment executes as <project-number>@cloudservices.gserviceaccount.com\n"
            "4. This SA typically has Editor on the project"
        ),
    },
    {
        "name": "CloudFunctions_Create_ActAs",
        "permissions": ["cloudfunctions.functions.create", "iam.serviceAccounts.actAs"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Function code execution as SA — attacker deploys Cloud Function running as a privileged SA",
        "exploitation": (
            "1. iam.serviceAccounts.actAs on privileged SA\n"
            "2. cloudfunctions.functions.create with --service-account\n"
            "3. Function code accesses SA credentials via metadata\n"
            "4. Trigger function via HTTP or Pub/Sub"
        ),
    },
    {
        "name": "CloudScheduler_CreateJob",
        "permissions": ["cloudscheduler.jobs.create"],
        "risk": EscalationRisk.HIGH,
        "impact": "Scheduled command as SA — attacker creates a cron job that invokes APIs as an OAuth SA",
        "exploitation": (
            "1. cloudscheduler.jobs.create with HTTP target\n"
            "2. Set oauthToken or oidcToken with SA email\n"
            "3. Job runs on schedule, calling target endpoint\n"
            "4. Target receives authenticated request as the SA"
        ),
    },
    {
        "name": "Compute_SetMetadata_SSHKey",
        "permissions": ["compute.instances.setMetadata"],
        "risk": EscalationRisk.HIGH,
        "impact": "SSH key injection — attacker adds their SSH key to instance metadata for direct access",
        "exploitation": (
            "1. compute.instances.setMetadata on target instance\n"
            "2. Add SSH public key to ssh-keys metadata\n"
            "3. SSH into instance as the specified user\n"
            "4. Access instance SA credentials via metadata server"
        ),
    },
    {
        "name": "CloudRun_Create_ActAs",
        "permissions": ["run.services.create", "iam.serviceAccounts.actAs"],
        "risk": EscalationRisk.HIGH,
        "impact": "Cloud Run service as SA — attacker deploys a container running as a privileged SA",
        "exploitation": (
            "1. iam.serviceAccounts.actAs on privileged SA\n"
            "2. run.services.create with --service-account\n"
            "3. Container accesses SA token via metadata server\n"
            "4. Invoke service to trigger credential retrieval"
        ),
    },
    {
        "name": "OrgPolicy_Set",
        "permissions": ["orgpolicy.policy.set"],
        "risk": EscalationRisk.CRITICAL,
        "impact": "Org policy override — attacker disables org-level constraints (e.g., domain restriction, SA key creation)",
        "exploitation": (
            "1. orgpolicy.policy.set at project or org level\n"
            "2. Disable constraints/iam.disableServiceAccountKeyCreation\n"
            "3. Disable constraints/iam.allowedPolicyMemberDomains\n"
            "4. Freely create SA keys and add external members"
        ),
    },
]


class PrivescAnalyzer:
    """Multi-cloud IAM privilege escalation path finder.

    Enumerates escalation vectors across AWS, Azure, and GCP by analyzing
    effective permissions and trust relationships.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def analyze(
        self,
        provider: str,
        session: Any,
        target_user: Optional[str] = None,
        deep: bool = False,
    ) -> list[dict[str, Any]]:
        """Run privilege escalation analysis for the given cloud provider.

        Args:
            provider: One of ``aws``, ``azure``, ``gcp``.
            session: Provider-specific session or credential object.
                - AWS: ``boto3.Session``
                - Azure: ``azure.identity`` credential + subscription_id tuple
                - GCP: ``(project_id, google.auth.credentials.Credentials)`` tuple
            target_user: Optional principal ARN/UPN/email to focus on.
                If *None*, analyze the caller's own permissions.
            deep: When *True*, perform additional enumeration such as
                role-chaining and cross-account analysis.

        Returns:
            List of escalation path dicts, each containing *steps*, *risk*,
            *impact*, and *exploitation* keys.
        """
        provider = provider.lower().strip()
        if provider == "aws":
            return self.find_aws_paths(session, target=target_user, deep=deep)
        elif provider == "azure":
            credential, subscription_id = session
            return self.find_azure_paths(
                credential, subscription_id, target=target_user, deep=deep
            )
        elif provider == "gcp":
            project_id, credentials = session
            return self.find_gcp_paths(
                project_id, credentials, target=target_user, deep=deep
            )
        else:
            raise ValueError(f"Unsupported provider: {provider!r}. Use aws, azure, or gcp.")

    # ------------------------------------------------------------------
    # AWS
    # ------------------------------------------------------------------

    def find_aws_paths(
        self,
        session: Any,
        target: Optional[str] = None,
        deep: bool = False,
    ) -> list[dict[str, Any]]:
        """Enumerate privilege escalation paths in an AWS account.

        Args:
            session: A ``boto3.Session`` with at least IAM read permissions.
            target: Optional IAM user/role ARN.  If *None*, uses the caller
                identity returned by ``sts:GetCallerIdentity``.
            deep: Perform role-chaining analysis and cross-account trust
                enumeration when *True*.

        Returns:
            List of escalation path dicts.
        """
        paths: list[dict[str, Any]] = []
        try:
            iam = session.client("iam")
            sts = session.client("sts")

            # Resolve caller identity
            caller = sts.get_caller_identity()
            caller_arn = target or caller["Arn"]
            self.logger.info("Analyzing AWS escalation paths for %s", caller_arn)

            # Collect effective permissions for the target principal
            effective_actions = self._get_aws_effective_actions(iam, caller_arn)

            # Check each escalation path
            for path_def in AWS_ESCALATION_PATHS:
                required = set(path_def["permissions"])
                # Match wildcard permissions (e.g., iam:* covers iam:CreatePolicy)
                if self._aws_actions_satisfied(required, effective_actions):
                    paths.append(
                        {
                            "name": path_def["name"],
                            "steps": [
                                f"Principal {caller_arn} has: {', '.join(sorted(required))}",
                                *path_def["exploitation"].split("\n"),
                            ],
                            "risk": path_def["risk"].value,
                            "impact": path_def["impact"],
                            "exploitation": path_def["exploitation"],
                            "provider": "aws",
                            "required_permissions": list(required),
                        }
                    )

            # Deep analysis: role chaining
            if deep:
                chain_paths = self._aws_role_chain_analysis(iam, sts, caller_arn)
                paths.extend(chain_paths)

        except Exception as exc:
            self.logger.error("AWS escalation analysis failed: %s", exc)
            paths.append(
                {
                    "name": "AnalysisError",
                    "steps": [f"Error during analysis: {exc}"],
                    "risk": "unknown",
                    "impact": "Analysis incomplete — review manually",
                    "exploitation": "N/A",
                    "provider": "aws",
                    "required_permissions": [],
                }
            )

        return paths

    def _get_aws_effective_actions(self, iam: Any, principal_arn: str) -> set[str]:
        """Collect the effective IAM actions for a principal.

        Merges inline policies, attached managed policies, and group policies
        for IAM users.  For roles, merges inline and attached policies.
        """
        actions: set[str] = set()

        # Determine principal type from ARN
        # arn:aws:iam::123456789012:user/username
        # arn:aws:iam::123456789012:role/rolename
        arn_parts = principal_arn.split(":")
        if len(arn_parts) < 6:
            return actions

        resource = arn_parts[5]  # e.g., "user/myuser" or "role/myrole"

        try:
            if resource.startswith("user/"):
                username = resource.split("/", 1)[1]
                actions.update(self._get_aws_user_actions(iam, username))
            elif resource.startswith("role/"):
                rolename = resource.split("/", 1)[1]
                actions.update(self._get_aws_role_actions(iam, rolename))
            elif resource.startswith("assumed-role/"):
                # Assumed role session — extract the role name
                rolename = resource.split("/")[1]
                actions.update(self._get_aws_role_actions(iam, rolename))
        except Exception as exc:
            self.logger.warning("Could not enumerate actions for %s: %s", principal_arn, exc)

        return actions

    def _get_aws_user_actions(self, iam: Any, username: str) -> set[str]:
        """Extract all allowed actions from an IAM user's policies."""
        actions: set[str] = set()

        # Inline policies
        try:
            inline_policies = iam.list_user_policies(UserName=username)
            for policy_name in inline_policies.get("PolicyNames", []):
                policy = iam.get_user_policy(UserName=username, PolicyName=policy_name)
                actions.update(self._extract_actions_from_policy_doc(policy["PolicyDocument"]))
        except Exception as exc:
            self.logger.debug("Could not list inline policies for user %s: %s", username, exc)

        # Attached managed policies
        try:
            attached = iam.list_attached_user_policies(UserName=username)
            for pol in attached.get("AttachedPolicies", []):
                actions.update(self._get_aws_managed_policy_actions(iam, pol["PolicyArn"]))
        except Exception as exc:
            self.logger.debug("Could not list attached policies for user %s: %s", username, exc)

        # Group policies
        try:
            groups = iam.list_groups_for_user(UserName=username)
            for group in groups.get("Groups", []):
                group_name = group["GroupName"]
                # Group inline policies
                try:
                    gp = iam.list_group_policies(GroupName=group_name)
                    for pn in gp.get("PolicyNames", []):
                        gpol = iam.get_group_policy(GroupName=group_name, PolicyName=pn)
                        actions.update(self._extract_actions_from_policy_doc(gpol["PolicyDocument"]))
                except Exception:
                    pass
                # Group attached policies
                try:
                    gap = iam.list_attached_group_policies(GroupName=group_name)
                    for pol in gap.get("AttachedPolicies", []):
                        actions.update(self._get_aws_managed_policy_actions(iam, pol["PolicyArn"]))
                except Exception:
                    pass
        except Exception as exc:
            self.logger.debug("Could not list groups for user %s: %s", username, exc)

        return actions

    def _get_aws_role_actions(self, iam: Any, rolename: str) -> set[str]:
        """Extract all allowed actions from an IAM role's policies."""
        actions: set[str] = set()

        # Inline policies
        try:
            inline = iam.list_role_policies(RoleName=rolename)
            for policy_name in inline.get("PolicyNames", []):
                policy = iam.get_role_policy(RoleName=rolename, PolicyName=policy_name)
                actions.update(self._extract_actions_from_policy_doc(policy["PolicyDocument"]))
        except Exception as exc:
            self.logger.debug("Could not list inline policies for role %s: %s", rolename, exc)

        # Attached managed policies
        try:
            attached = iam.list_attached_role_policies(RoleName=rolename)
            for pol in attached.get("AttachedPolicies", []):
                actions.update(self._get_aws_managed_policy_actions(iam, pol["PolicyArn"]))
        except Exception as exc:
            self.logger.debug("Could not list attached policies for role %s: %s", rolename, exc)

        return actions

    def _get_aws_managed_policy_actions(self, iam: Any, policy_arn: str) -> set[str]:
        """Get actions from a managed policy's default version."""
        actions: set[str] = set()
        try:
            policy = iam.get_policy(PolicyArn=policy_arn)
            version_id = policy["Policy"]["DefaultVersionId"]
            version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
            actions.update(
                self._extract_actions_from_policy_doc(version["PolicyVersion"]["Document"])
            )
        except Exception as exc:
            self.logger.debug("Could not read managed policy %s: %s", policy_arn, exc)
        return actions

    @staticmethod
    def _extract_actions_from_policy_doc(doc: dict[str, Any]) -> set[str]:
        """Extract Action strings from an IAM policy document."""
        actions: set[str] = set()
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            stmt_actions = stmt.get("Action", [])
            if isinstance(stmt_actions, str):
                stmt_actions = [stmt_actions]
            actions.update(stmt_actions)
        return actions

    @staticmethod
    def _aws_actions_satisfied(required: set[str], effective: set[str]) -> bool:
        """Check whether *required* actions are covered by *effective* actions.

        Handles wildcards such as ``iam:*`` and ``*``.
        """
        if "*" in effective:
            return True
        for req in required:
            # Direct match
            if req in effective:
                continue
            # Service wildcard match (e.g., iam:* satisfies iam:CreatePolicy)
            service = req.split(":")[0]
            if f"{service}:*" in effective:
                continue
            return False
        return True

    def _aws_role_chain_analysis(
        self, iam: Any, sts: Any, caller_arn: str
    ) -> list[dict[str, Any]]:
        """Enumerate role assumption chains (deep mode).

        Walks trust policies to find paths from the caller to progressively
        more privileged roles.
        """
        chains: list[dict[str, Any]] = []
        try:
            paginator = iam.get_paginator("list_roles")
            all_roles: list[dict[str, Any]] = []
            for page in paginator.paginate():
                all_roles.extend(page["Roles"])

            # Build adjacency: who can assume whom
            assumable: dict[str, list[str]] = {}  # principal -> [role ARNs]
            for role in all_roles:
                trust_doc = role.get("AssumeRolePolicyDocument", {})
                statements = trust_doc.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                for stmt in statements:
                    if stmt.get("Effect") != "Allow":
                        continue
                    principals = stmt.get("Principal", {})
                    if isinstance(principals, str):
                        principals = {"AWS": [principals]}
                    aws_principals = principals.get("AWS", [])
                    if isinstance(aws_principals, str):
                        aws_principals = [aws_principals]
                    service_principals = principals.get("Service", [])
                    if isinstance(service_principals, str):
                        service_principals = [service_principals]
                    for p in aws_principals:
                        assumable.setdefault(p, []).append(role["Arn"])

            # BFS from caller
            visited: set[str] = set()
            queue: list[tuple[str, list[str]]] = [(caller_arn, [caller_arn])]
            while queue:
                current, path = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)

                # Check direct principal and account-level wildcards
                targets: list[str] = []
                targets.extend(assumable.get(current, []))
                # Account-level trust: arn:aws:iam::123456789012:root
                account_id = current.split(":")[4] if len(current.split(":")) > 4 else ""
                if account_id:
                    root_arn = f"arn:aws:iam::{account_id}:root"
                    targets.extend(assumable.get(root_arn, []))

                for target_role_arn in targets:
                    if target_role_arn in visited:
                        continue
                    new_path = path + [target_role_arn]
                    # Check if target role has admin-level policies
                    role_name = target_role_arn.split("/")[-1]
                    role_actions = self._get_aws_role_actions(iam, role_name)
                    if "*" in role_actions or "iam:*" in role_actions:
                        chains.append(
                            {
                                "name": "AssumeRole_Chain_Admin",
                                "steps": [
                                    f"Chain: {' → '.join(new_path)}",
                                    f"Terminal role {role_name} has admin-level permissions",
                                ],
                                "risk": EscalationRisk.CRITICAL.value,
                                "impact": (
                                    f"Role chain to admin — {len(new_path) - 1} hop(s) "
                                    f"from {caller_arn} to {target_role_arn}"
                                ),
                                "exploitation": (
                                    "1. " + "\n1. ".join(
                                        f"sts:AssumeRole → {r}" for r in new_path[1:]
                                    )
                                ),
                                "provider": "aws",
                                "required_permissions": ["sts:AssumeRole"],
                            }
                        )
                    queue.append((target_role_arn, new_path))
        except Exception as exc:
            self.logger.warning("Role chain analysis failed: %s", exc)

        return chains

    # ------------------------------------------------------------------
    # Azure
    # ------------------------------------------------------------------

    def find_azure_paths(
        self,
        credential: Any,
        subscription_id: str,
        target: Optional[str] = None,
        deep: bool = False,
    ) -> list[dict[str, Any]]:
        """Enumerate privilege escalation paths in an Azure subscription.

        Args:
            credential: An ``azure.identity`` credential object (e.g.,
                ``DefaultAzureCredential``).
            subscription_id: Azure subscription ID to analyze.
            target: Optional user principal name or object ID.
            deep: Perform additional app registration and managed identity
                enumeration when *True*.

        Returns:
            List of escalation path dicts.
        """
        paths: list[dict[str, Any]] = []
        try:
            from azure.mgmt.authorization import AuthorizationManagementClient
            from azure.mgmt.compute import ComputeManagementClient

            auth_client = AuthorizationManagementClient(credential, subscription_id)

            # Get role assignments for the target or all
            role_assignments = list(
                auth_client.role_assignments.list_for_subscription()
            )

            # Build set of effective permissions per principal
            principal_permissions: dict[str, set[str]] = {}
            for ra in role_assignments:
                pid = ra.principal_id
                try:
                    role_def = auth_client.role_definitions.get_by_id(ra.role_definition_id)
                    for perm in role_def.permissions:
                        for action in perm.actions:
                            principal_permissions.setdefault(pid, set()).add(action)
                except Exception:
                    pass

            # Filter to target principal if specified
            principals_to_check = (
                {target: principal_permissions.get(target, set())}
                if target and target in principal_permissions
                else principal_permissions
            )

            for pid, perms in principals_to_check.items():
                for path_def in AZURE_ESCALATION_PATHS:
                    required = set(path_def["permissions"])
                    if self._azure_permissions_satisfied(required, perms):
                        paths.append(
                            {
                                "name": path_def["name"],
                                "steps": [
                                    f"Principal {pid} has: {', '.join(sorted(required))}",
                                    *path_def["exploitation"].split("\n"),
                                ],
                                "risk": path_def["risk"].value,
                                "impact": path_def["impact"],
                                "exploitation": path_def["exploitation"],
                                "provider": "azure",
                                "required_permissions": list(required),
                            }
                        )

            # Deep analysis: check for VMs with managed identities
            if deep:
                try:
                    compute_client = ComputeManagementClient(credential, subscription_id)
                    for vm in compute_client.virtual_machines.list_all():
                        identity = getattr(vm, "identity", None)
                        if identity and identity.type in (
                            "SystemAssigned",
                            "SystemAssigned, UserAssigned",
                            "UserAssigned",
                        ):
                            paths.append(
                                {
                                    "name": "ManagedIdentity_VM_Deep",
                                    "steps": [
                                        f"VM {vm.name} has {identity.type} managed identity",
                                        f"Principal ID: {getattr(identity, 'principal_id', 'N/A')}",
                                        "Access VM to retrieve MI tokens via IMDS",
                                    ],
                                    "risk": EscalationRisk.HIGH.value,
                                    "impact": f"VM {vm.name} with managed identity may provide escalation path",
                                    "exploitation": (
                                        f"1. Access VM {vm.name}\n"
                                        "2. Query IMDS token endpoint\n"
                                        "3. Use MI token for Azure API calls"
                                    ),
                                    "provider": "azure",
                                    "required_permissions": [],
                                }
                            )
                except Exception as exc:
                    self.logger.warning("Azure deep VM analysis failed: %s", exc)

        except ImportError:
            self.logger.error("Azure SDK not installed — pip install azure-mgmt-authorization azure-mgmt-compute")
            paths.append(
                {
                    "name": "MissingDependency",
                    "steps": ["Azure SDK packages not installed"],
                    "risk": "unknown",
                    "impact": "Cannot perform Azure analysis without SDK",
                    "exploitation": "N/A",
                    "provider": "azure",
                    "required_permissions": [],
                }
            )
        except Exception as exc:
            self.logger.error("Azure escalation analysis failed: %s", exc)
            paths.append(
                {
                    "name": "AnalysisError",
                    "steps": [f"Error during analysis: {exc}"],
                    "risk": "unknown",
                    "impact": "Analysis incomplete — review manually",
                    "exploitation": "N/A",
                    "provider": "azure",
                    "required_permissions": [],
                }
            )

        return paths

    @staticmethod
    def _azure_permissions_satisfied(required: set[str], effective: set[str]) -> bool:
        """Check if Azure actions are satisfied, with wildcard support."""
        if "*" in effective:
            return True
        for req in required:
            if req in effective:
                continue
            # Check namespace wildcard: Microsoft.Authorization/*
            parts = req.rsplit("/", 1)
            if len(parts) == 2 and f"{parts[0]}/*" in effective:
                continue
            # Check provider wildcard: Microsoft.Authorization/*/write
            if any(
                e.endswith("/*") and req.startswith(e[:-1])
                for e in effective
            ):
                continue
            return False
        return True

    # ------------------------------------------------------------------
    # GCP
    # ------------------------------------------------------------------

    def find_gcp_paths(
        self,
        project_id: str,
        credentials: Any,
        target: Optional[str] = None,
        deep: bool = False,
    ) -> list[dict[str, Any]]:
        """Enumerate privilege escalation paths in a GCP project.

        Args:
            project_id: GCP project ID to analyze.
            credentials: A ``google.auth.credentials.Credentials`` object.
            target: Optional member email (user: or serviceAccount: prefix).
            deep: Perform additional service account and cross-project
                analysis when *True*.

        Returns:
            List of escalation path dicts.
        """
        paths: list[dict[str, Any]] = []
        try:
            from googleapiclient.discovery import build as gcp_build

            crm_service = gcp_build("cloudresourcemanager", "v1", credentials=credentials)
            iam_service = gcp_build("iam", "v1", credentials=credentials)

            # Get project IAM policy
            policy = crm_service.projects().getIamPolicy(
                resource=project_id, body={}
            ).execute()

            # Build member -> permissions map
            # First resolve roles to permissions
            member_permissions: dict[str, set[str]] = {}
            role_cache: dict[str, set[str]] = {}

            for binding in policy.get("bindings", []):
                role_name = binding["role"]
                members = binding.get("members", [])

                if role_name not in role_cache:
                    role_cache[role_name] = self._gcp_resolve_role_permissions(
                        iam_service, role_name
                    )

                perms = role_cache[role_name]
                for member in members:
                    member_permissions.setdefault(member, set()).update(perms)

            # Filter to target
            members_to_check = (
                {target: member_permissions.get(target, set())}
                if target and target in member_permissions
                else member_permissions
            )

            for member, perms in members_to_check.items():
                for path_def in GCP_ESCALATION_PATHS:
                    required = set(path_def["permissions"])
                    if required.issubset(perms):
                        paths.append(
                            {
                                "name": path_def["name"],
                                "steps": [
                                    f"Member {member} has: {', '.join(sorted(required))}",
                                    *path_def["exploitation"].split("\n"),
                                ],
                                "risk": path_def["risk"].value,
                                "impact": path_def["impact"],
                                "exploitation": path_def["exploitation"],
                                "provider": "gcp",
                                "required_permissions": list(required),
                            }
                        )

            # Deep analysis: enumerate service accounts and their keys
            if deep:
                try:
                    sa_list = (
                        iam_service.projects()
                        .serviceAccounts()
                        .list(name=f"projects/{project_id}")
                        .execute()
                    )
                    for sa in sa_list.get("accounts", []):
                        sa_email = sa["email"]
                        # Check for user-managed keys (potential credential leak)
                        try:
                            keys = (
                                iam_service.projects()
                                .serviceAccounts()
                                .keys()
                                .list(
                                    name=f"projects/{project_id}/serviceAccounts/{sa_email}",
                                    keyTypes=["USER_MANAGED"],
                                )
                                .execute()
                            )
                            user_keys = keys.get("keys", [])
                            if user_keys:
                                paths.append(
                                    {
                                        "name": "SA_ExistingUserKeys",
                                        "steps": [
                                            f"Service account {sa_email} has {len(user_keys)} user-managed key(s)",
                                            "Keys may be leaked or stored insecurely",
                                        ],
                                        "risk": EscalationRisk.MEDIUM.value,
                                        "impact": f"SA {sa_email} has downloadable keys — potential credential exposure",
                                        "exploitation": (
                                            f"1. Locate leaked key for {sa_email}\n"
                                            "2. Authenticate using the JSON key file\n"
                                            "3. Operate as the service account"
                                        ),
                                        "provider": "gcp",
                                        "required_permissions": [],
                                    }
                                )
                        except Exception:
                            pass
                except Exception as exc:
                    self.logger.warning("GCP deep SA analysis failed: %s", exc)

        except ImportError:
            self.logger.error("Google Cloud SDK not installed — pip install google-api-python-client google-auth")
            paths.append(
                {
                    "name": "MissingDependency",
                    "steps": ["Google Cloud SDK packages not installed"],
                    "risk": "unknown",
                    "impact": "Cannot perform GCP analysis without SDK",
                    "exploitation": "N/A",
                    "provider": "gcp",
                    "required_permissions": [],
                }
            )
        except Exception as exc:
            self.logger.error("GCP escalation analysis failed: %s", exc)
            paths.append(
                {
                    "name": "AnalysisError",
                    "steps": [f"Error during analysis: {exc}"],
                    "risk": "unknown",
                    "impact": "Analysis incomplete — review manually",
                    "exploitation": "N/A",
                    "provider": "gcp",
                    "required_permissions": [],
                }
            )

        return paths

    @staticmethod
    def _gcp_resolve_role_permissions(iam_service: Any, role_name: str) -> set[str]:
        """Resolve a GCP IAM role to its constituent permissions."""
        perms: set[str] = set()
        try:
            if role_name.startswith("roles/"):
                role = iam_service.roles().get(name=role_name).execute()
            elif role_name.startswith("projects/"):
                role = iam_service.projects().roles().get(name=role_name).execute()
            elif role_name.startswith("organizations/"):
                role = iam_service.organizations().roles().get(name=role_name).execute()
            else:
                return perms
            perms.update(role.get("includedPermissions", []))
        except Exception:
            pass
        return perms
