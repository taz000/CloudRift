"""Lateral Movement Analyzer — identifies cross-boundary movement opportunities.

Discovers trust relationships, peering configurations, and shared resources
that enable lateral movement between accounts, subscriptions, projects,
and VPCs/VNets.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


class MovementMechanism(str, Enum):
    """The mechanism enabling lateral movement."""

    ROLE_TRUST = "role_trust"
    VPC_PEERING = "vpc_peering"
    SHARED_RESOURCE = "shared_resource"
    CROSS_ACCOUNT_ACCESS = "cross_account_access"
    CROSS_SUBSCRIPTION = "cross_subscription"
    CROSS_PROJECT = "cross_project"
    SERVICE_PRINCIPAL = "service_principal"
    SHARED_SECRET = "shared_secret"
    TRANSIT_GATEWAY = "transit_gateway"
    PRIVATE_LINK = "private_link"


class MovementRisk(str, Enum):
    """Risk level for a lateral movement opportunity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class LateralMovementOpportunity:
    """A single lateral movement path between cloud boundaries."""

    source: str
    target: str
    mechanism: MovementMechanism
    risk: MovementRisk
    exploitation: str
    provider: str
    details: dict[str, Any] = field(default_factory=dict)


class LateralMovementAnalyzer:
    """Discovers lateral movement opportunities across cloud boundaries.

    Analyzes trust relationships, network peering, and shared resources
    to map paths an attacker could use to move between accounts,
    subscriptions, projects, and network segments.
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
    ) -> list[dict[str, Any]]:
        """Run lateral movement analysis for the given cloud provider.

        Args:
            provider: One of ``aws``, ``azure``, ``gcp``.
            session: Provider-specific session or credential object.
                - AWS: ``boto3.Session``
                - Azure: ``(credential, subscription_id)`` tuple
                - GCP: ``(project_id, google.auth.credentials.Credentials)`` tuple

        Returns:
            List of lateral movement opportunity dicts with *source*, *target*,
            *mechanism*, *risk*, and *exploitation* keys.
        """
        provider = provider.lower().strip()
        if provider == "aws":
            return self._analyze_aws(session)
        elif provider == "azure":
            credential, subscription_id = session
            return self._analyze_azure(credential, subscription_id)
        elif provider == "gcp":
            project_id, credentials = session
            return self._analyze_gcp(project_id, credentials)
        else:
            raise ValueError(f"Unsupported provider: {provider!r}. Use aws, azure, or gcp.")

    # ------------------------------------------------------------------
    # AWS lateral movement
    # ------------------------------------------------------------------

    def _analyze_aws(self, session: Any) -> list[dict[str, Any]]:
        """Enumerate lateral movement opportunities in an AWS account.

        Checks:
        - Cross-account role trust policies
        - VPC peering connections
        - RAM shared resources
        - Transit gateway attachments
        """
        opportunities: list[dict[str, Any]] = []

        sts = session.client("sts")
        try:
            caller = sts.get_caller_identity()
            current_account = caller["Account"]
        except Exception as exc:
            self.logger.error("Cannot determine AWS account: %s", exc)
            return opportunities

        self.logger.info("Analyzing AWS lateral movement for account %s", current_account)

        # --- Cross-account role trust relationships ---
        try:
            iam = session.client("iam")
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                for role in page["Roles"]:
                    trust_doc = role.get("AssumeRolePolicyDocument", {})
                    external_principals = self._extract_aws_trust_principals(
                        trust_doc, current_account
                    )
                    for principal_info in external_principals:
                        risk = MovementRisk.CRITICAL if principal_info["type"] == "account_root" else MovementRisk.HIGH
                        condition_str = principal_info.get("conditions", "none")

                        opportunities.append(
                            {
                                "source": f"External: {principal_info['principal']}",
                                "target": f"Role: {role['Arn']}",
                                "mechanism": MovementMechanism.ROLE_TRUST.value,
                                "risk": risk.value,
                                "exploitation": (
                                    f"1. Authenticate as {principal_info['principal']}\n"
                                    f"2. sts:AssumeRole to {role['Arn']}\n"
                                    f"3. Conditions: {condition_str}\n"
                                    f"4. Operate within account {current_account} as {role['RoleName']}"
                                ),
                                "provider": "aws",
                                "details": {
                                    "role_name": role["RoleName"],
                                    "role_arn": role["Arn"],
                                    "trusted_principal": principal_info["principal"],
                                    "trust_type": principal_info["type"],
                                    "external_id_required": principal_info.get("external_id", False),
                                    "mfa_required": principal_info.get("mfa_required", False),
                                    "conditions": condition_str,
                                },
                            }
                        )
        except Exception as exc:
            self.logger.warning("AWS IAM trust analysis failed: %s", exc)

        # --- VPC peering connections ---
        try:
            ec2 = session.client("ec2")
            peerings = ec2.describe_vpc_peering_connections(
                Filters=[{"Name": "status-code", "Values": ["active"]}]
            ).get("VpcPeeringConnections", [])

            for peering in peerings:
                requester = peering.get("RequesterVpcInfo", {})
                accepter = peering.get("AccepterVpcInfo", {})
                req_account = requester.get("OwnerId", "")
                acc_account = accepter.get("OwnerId", "")

                is_cross_account = req_account != acc_account

                if is_cross_account:
                    risk = MovementRisk.HIGH
                else:
                    risk = MovementRisk.MEDIUM

                opportunities.append(
                    {
                        "source": f"VPC {requester.get('VpcId', 'N/A')} (account {req_account})",
                        "target": f"VPC {accepter.get('VpcId', 'N/A')} (account {acc_account})",
                        "mechanism": MovementMechanism.VPC_PEERING.value,
                        "risk": risk.value,
                        "exploitation": (
                            f"1. VPC peering {peering['VpcPeeringConnectionId']} is active\n"
                            f"2. Requester CIDR: {requester.get('CidrBlock', 'N/A')}\n"
                            f"3. Accepter CIDR: {accepter.get('CidrBlock', 'N/A')}\n"
                            f"4. {'Cross-account peering — pivot between accounts' if is_cross_account else 'Same-account peering — pivot between VPCs'}\n"
                            "5. Check route tables and security groups for reachable targets"
                        ),
                        "provider": "aws",
                        "details": {
                            "peering_id": peering["VpcPeeringConnectionId"],
                            "requester_vpc": requester.get("VpcId"),
                            "requester_account": req_account,
                            "requester_cidr": requester.get("CidrBlock"),
                            "accepter_vpc": accepter.get("VpcId"),
                            "accepter_account": acc_account,
                            "accepter_cidr": accepter.get("CidrBlock"),
                            "cross_account": is_cross_account,
                        },
                    }
                )
        except Exception as exc:
            self.logger.warning("AWS VPC peering analysis failed: %s", exc)

        # --- Transit Gateway attachments ---
        try:
            ec2 = session.client("ec2")
            tgws = ec2.describe_transit_gateways().get("TransitGateways", [])
            for tgw in tgws:
                tgw_id = tgw["TransitGatewayId"]
                attachments = ec2.describe_transit_gateway_attachments(
                    Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}]
                ).get("TransitGatewayAttachments", [])

                # Group by resource owner to find cross-account
                owner_vpcs: dict[str, list[str]] = {}
                for att in attachments:
                    owner = att.get("ResourceOwnerId", "")
                    rid = att.get("ResourceId", "")
                    owner_vpcs.setdefault(owner, []).append(rid)

                if len(owner_vpcs) > 1:
                    owners = list(owner_vpcs.keys())
                    opportunities.append(
                        {
                            "source": f"TGW {tgw_id} — accounts: {', '.join(owners)}",
                            "target": "All attached VPCs across accounts",
                            "mechanism": MovementMechanism.TRANSIT_GATEWAY.value,
                            "risk": MovementRisk.HIGH.value,
                            "exploitation": (
                                f"1. Transit Gateway {tgw_id} connects {len(attachments)} VPCs across {len(owners)} accounts\n"
                                "2. Check TGW route tables for reachable CIDRs\n"
                                "3. Pivot between accounts via shared routing\n"
                                "4. Enumerate services reachable through the TGW"
                            ),
                            "provider": "aws",
                            "details": {
                                "tgw_id": tgw_id,
                                "accounts": owners,
                                "attachment_count": len(attachments),
                                "vpcs_by_owner": owner_vpcs,
                            },
                        }
                    )
        except Exception as exc:
            self.logger.warning("AWS Transit Gateway analysis failed: %s", exc)

        # --- RAM shared resources ---
        try:
            ram = session.client("ram")
            shares = ram.get_resource_shares(resourceOwner="SELF").get(
                "resourceShares", []
            )
            for share in shares:
                if share.get("status") != "ACTIVE":
                    continue
                share_arn = share["resourceShareArn"]
                share_name = share.get("name", share_arn)

                # Get principals this share is shared with
                try:
                    principals_resp = ram.list_principals(
                        resourceOwner="SELF",
                        resourceShareArns=[share_arn],
                    )
                    shared_principals = [
                        p["id"] for p in principals_resp.get("principals", [])
                    ]
                except Exception:
                    shared_principals = []

                # Get resources in the share
                try:
                    resources_resp = ram.list_resources(
                        resourceOwner="SELF",
                        resourceShareArns=[share_arn],
                    )
                    shared_resources = [
                        r["arn"] for r in resources_resp.get("resources", [])
                    ]
                except Exception:
                    shared_resources = []

                if shared_principals:
                    opportunities.append(
                        {
                            "source": f"Account {current_account} (share: {share_name})",
                            "target": f"Shared with: {', '.join(shared_principals)}",
                            "mechanism": MovementMechanism.SHARED_RESOURCE.value,
                            "risk": MovementRisk.MEDIUM.value,
                            "exploitation": (
                                f"1. RAM share '{share_name}' shares resources with external principals\n"
                                f"2. Shared resources: {', '.join(shared_resources[:5])}\n"
                                f"3. Shared with: {', '.join(shared_principals[:5])}\n"
                                "4. Access shared resources from the external account"
                            ),
                            "provider": "aws",
                            "details": {
                                "share_arn": share_arn,
                                "share_name": share_name,
                                "principals": shared_principals,
                                "resources": shared_resources,
                            },
                        }
                    )
        except Exception as exc:
            self.logger.warning("AWS RAM analysis failed: %s", exc)

        return opportunities

    def _extract_aws_trust_principals(
        self, trust_doc: dict[str, Any], current_account: str
    ) -> list[dict[str, Any]]:
        """Extract external principals from an IAM role trust policy.

        Returns a list of dicts with *principal*, *type*, and optional
        *external_id* / *mfa_required* / *conditions* keys.
        """
        external: list[dict[str, Any]] = []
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

            conditions = stmt.get("Condition", {})
            external_id = bool(
                conditions.get("StringEquals", {}).get("sts:ExternalId")
                or conditions.get("StringEquals", {}).get("aws:PrincipalOrgID")
            )
            mfa_required = bool(
                conditions.get("Bool", {}).get("aws:MultiFactorAuthPresent")
                or conditions.get("BoolIfExists", {}).get("aws:MultiFactorAuthPresent")
            )

            condition_desc = []
            if external_id:
                condition_desc.append("ExternalId required")
            if mfa_required:
                condition_desc.append("MFA required")
            org_id = conditions.get("StringEquals", {}).get("aws:PrincipalOrgID")
            if org_id:
                condition_desc.append(f"OrgID: {org_id}")

            for p in aws_principals:
                # Determine if this principal is external
                if p == "*":
                    external.append(
                        {
                            "principal": "*",
                            "type": "wildcard",
                            "external_id": external_id,
                            "mfa_required": mfa_required,
                            "conditions": ", ".join(condition_desc) or "none",
                        }
                    )
                    continue

                # Extract account from ARN
                # arn:aws:iam::123456789012:root
                # arn:aws:iam::123456789012:role/something
                parts = p.split(":")
                if len(parts) >= 5:
                    account_id = parts[4]
                    if account_id and account_id != current_account:
                        p_type = "account_root" if p.endswith(":root") else "role_or_user"
                        external.append(
                            {
                                "principal": p,
                                "type": p_type,
                                "external_id": external_id,
                                "mfa_required": mfa_required,
                                "conditions": ", ".join(condition_desc) or "none",
                            }
                        )
                elif p.isdigit() and p != current_account:
                    # Bare account ID
                    external.append(
                        {
                            "principal": p,
                            "type": "account_id",
                            "external_id": external_id,
                            "mfa_required": mfa_required,
                            "conditions": ", ".join(condition_desc) or "none",
                        }
                    )

        return external

    # ------------------------------------------------------------------
    # Azure lateral movement
    # ------------------------------------------------------------------

    def _analyze_azure(
        self, credential: Any, subscription_id: str
    ) -> list[dict[str, Any]]:
        """Enumerate lateral movement opportunities in Azure.

        Checks:
        - Cross-subscription role assignments
        - VNet peering
        - Shared Key Vaults
        - Service principal cross-tenant access
        """
        opportunities: list[dict[str, Any]] = []

        try:
            from azure.mgmt.authorization import AuthorizationManagementClient
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.keyvault import KeyVaultManagementClient
            from azure.mgmt.subscription import SubscriptionClient

            self.logger.info("Analyzing Azure lateral movement for subscription %s", subscription_id)

            # --- Cross-subscription access ---
            try:
                sub_client = SubscriptionClient(credential)
                subscriptions = list(sub_client.subscriptions.list())

                if len(subscriptions) > 1:
                    # The credential has access to multiple subscriptions
                    sub_names = [
                        f"{s.display_name} ({s.subscription_id})"
                        for s in subscriptions
                    ]
                    opportunities.append(
                        {
                            "source": f"Current subscription: {subscription_id}",
                            "target": f"Accessible subscriptions: {len(subscriptions)}",
                            "mechanism": MovementMechanism.CROSS_SUBSCRIPTION.value,
                            "risk": MovementRisk.HIGH.value,
                            "exploitation": (
                                f"1. Credential has access to {len(subscriptions)} subscriptions\n"
                                f"2. Subscriptions: {'; '.join(sub_names[:5])}\n"
                                "3. Enumerate resources in each subscription\n"
                                "4. Pivot between subscriptions using same credential"
                            ),
                            "provider": "azure",
                            "details": {
                                "subscription_count": len(subscriptions),
                                "subscriptions": [
                                    {"id": s.subscription_id, "name": s.display_name}
                                    for s in subscriptions
                                ],
                            },
                        }
                    )
            except Exception as exc:
                self.logger.warning("Azure subscription enumeration failed: %s", exc)

            # --- VNet peering ---
            try:
                net_client = NetworkManagementClient(credential, subscription_id)
                for vnet in net_client.virtual_networks.list_all():
                    peerings = list(
                        net_client.virtual_network_peerings.list(
                            resource_group_name=vnet.id.split("/")[4],
                            virtual_network_name=vnet.name,
                        )
                    )
                    for peering in peerings:
                        remote_vnet_id = peering.remote_virtual_network.id if peering.remote_virtual_network else "N/A"
                        is_cross_sub = False
                        remote_sub = ""
                        if remote_vnet_id and "/" in remote_vnet_id:
                            parts = remote_vnet_id.split("/")
                            if len(parts) > 2:
                                remote_sub = parts[2]
                                is_cross_sub = remote_sub != subscription_id

                        risk = MovementRisk.HIGH if is_cross_sub else MovementRisk.MEDIUM

                        opportunities.append(
                            {
                                "source": f"VNet: {vnet.name} ({vnet.id})",
                                "target": f"Remote VNet: {remote_vnet_id}",
                                "mechanism": MovementMechanism.VPC_PEERING.value,
                                "risk": risk.value,
                                "exploitation": (
                                    f"1. VNet peering '{peering.name}' connects {vnet.name} to remote VNet\n"
                                    f"2. Allow forwarded traffic: {peering.allow_forwarded_traffic}\n"
                                    f"3. Allow gateway transit: {peering.allow_gateway_transit}\n"
                                    f"4. {'Cross-subscription peering' if is_cross_sub else 'Same-subscription peering'}\n"
                                    "5. Enumerate reachable hosts and services through peering"
                                ),
                                "provider": "azure",
                                "details": {
                                    "peering_name": peering.name,
                                    "local_vnet": vnet.name,
                                    "remote_vnet": remote_vnet_id,
                                    "allow_forwarded_traffic": peering.allow_forwarded_traffic,
                                    "allow_gateway_transit": peering.allow_gateway_transit,
                                    "use_remote_gateways": peering.use_remote_gateways,
                                    "cross_subscription": is_cross_sub,
                                    "remote_subscription": remote_sub,
                                    "state": peering.peering_state,
                                },
                            }
                        )
            except Exception as exc:
                self.logger.warning("Azure VNet peering analysis failed: %s", exc)

            # --- Shared Key Vaults ---
            try:
                kv_client = KeyVaultManagementClient(credential, subscription_id)
                auth_client = AuthorizationManagementClient(credential, subscription_id)

                for vault in kv_client.vaults.list():
                    vault_name = vault.name
                    vault_id = vault.id
                    if not vault_id:
                        continue

                    # Check access policies for external principals
                    try:
                        rg_name = vault_id.split("/")[4]
                        vault_detail = kv_client.vaults.get(rg_name, vault_name)
                        access_policies = getattr(
                            vault_detail.properties, "access_policies", []
                        ) or []

                        external_access: list[str] = []
                        for policy in access_policies:
                            tenant_id = getattr(policy, "tenant_id", "")
                            object_id = getattr(policy, "object_id", "")
                            perms = getattr(policy, "permissions", None)
                            secret_perms = getattr(perms, "secrets", []) if perms else []
                            key_perms = getattr(perms, "keys", []) if perms else []
                            cert_perms = getattr(perms, "certificates", []) if perms else []

                            if secret_perms or key_perms or cert_perms:
                                external_access.append(
                                    f"ObjectID {object_id} (tenant: {tenant_id}): "
                                    f"secrets={secret_perms}, keys={key_perms}, certs={cert_perms}"
                                )

                        if len(external_access) > 1:
                            opportunities.append(
                                {
                                    "source": f"Key Vault: {vault_name}",
                                    "target": f"{len(external_access)} principals with access",
                                    "mechanism": MovementMechanism.SHARED_SECRET.value,
                                    "risk": MovementRisk.HIGH.value,
                                    "exploitation": (
                                        f"1. Key Vault '{vault_name}' has {len(external_access)} access policies\n"
                                        "2. Shared secrets/keys/certificates between principals\n"
                                        "3. Compromise one principal → access vault → compromise shared secrets\n"
                                        "4. Use retrieved secrets to pivot to other services"
                                    ),
                                    "provider": "azure",
                                    "details": {
                                        "vault_name": vault_name,
                                        "vault_id": vault_id,
                                        "access_policy_count": len(external_access),
                                        "policies": external_access[:10],
                                    },
                                }
                            )
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("Azure Key Vault analysis failed: %s", exc)

        except ImportError:
            self.logger.error(
                "Azure SDK not installed — pip install azure-mgmt-authorization "
                "azure-mgmt-network azure-mgmt-keyvault azure-mgmt-subscription"
            )

        return opportunities

    # ------------------------------------------------------------------
    # GCP lateral movement
    # ------------------------------------------------------------------

    def _analyze_gcp(
        self, project_id: str, credentials: Any
    ) -> list[dict[str, Any]]:
        """Enumerate lateral movement opportunities in GCP.

        Checks:
        - Cross-project IAM bindings
        - VPC peering
        - Shared service accounts
        - Shared VPC (host/service project relationships)
        """
        opportunities: list[dict[str, Any]] = []

        try:
            from googleapiclient.discovery import build as gcp_build

            self.logger.info("Analyzing GCP lateral movement for project %s", project_id)

            # --- Cross-project IAM bindings ---
            try:
                crm = gcp_build("cloudresourcemanager", "v1", credentials=credentials)
                policy = crm.projects().getIamPolicy(
                    resource=project_id, body={}
                ).execute()

                for binding in policy.get("bindings", []):
                    role = binding["role"]
                    for member in binding.get("members", []):
                        # Check for cross-project service accounts
                        if member.startswith("serviceAccount:") and "@" in member:
                            sa_email = member.split(":", 1)[1]
                            # Service account project is encoded in the email
                            # <name>@<project-id>.iam.gserviceaccount.com
                            if ".iam.gserviceaccount.com" in sa_email:
                                sa_project = sa_email.split("@")[1].split(".")[0]
                                if sa_project != project_id:
                                    opportunities.append(
                                        {
                                            "source": f"Project: {sa_project} (SA: {sa_email})",
                                            "target": f"Project: {project_id} (role: {role})",
                                            "mechanism": MovementMechanism.CROSS_PROJECT.value,
                                            "risk": MovementRisk.HIGH.value,
                                            "exploitation": (
                                                f"1. Service account {sa_email} from project {sa_project}\n"
                                                f"2. Has role {role} on project {project_id}\n"
                                                "3. Compromise the SA in the source project\n"
                                                "4. Pivot to target project using the granted role"
                                            ),
                                            "provider": "gcp",
                                            "details": {
                                                "service_account": sa_email,
                                                "source_project": sa_project,
                                                "target_project": project_id,
                                                "role": role,
                                            },
                                        }
                                    )

                        # External users / groups
                        elif member.startswith("user:") or member.startswith("group:"):
                            domain = member.split("@")[-1] if "@" in member else ""
                            if domain:
                                opportunities.append(
                                    {
                                        "source": f"External member: {member}",
                                        "target": f"Project: {project_id} (role: {role})",
                                        "mechanism": MovementMechanism.CROSS_PROJECT.value,
                                        "risk": MovementRisk.MEDIUM.value,
                                        "exploitation": (
                                            f"1. {member} has {role} on project {project_id}\n"
                                            "2. Compromise the user/group account\n"
                                            "3. Access project resources with the granted role"
                                        ),
                                        "provider": "gcp",
                                        "details": {
                                            "member": member,
                                            "target_project": project_id,
                                            "role": role,
                                            "domain": domain,
                                        },
                                    }
                                )
            except Exception as exc:
                self.logger.warning("GCP IAM analysis failed: %s", exc)

            # --- VPC peering ---
            try:
                compute = gcp_build("compute", "v1", credentials=credentials)
                networks = compute.networks().list(project=project_id).execute()
                for network in networks.get("items", []):
                    peerings = network.get("peerings", [])
                    for peering in peerings:
                        peer_network = peering.get("network", "")
                        # Extract project from network URL
                        # https://www.googleapis.com/compute/v1/projects/<project>/global/networks/<name>
                        peer_project = ""
                        if "/projects/" in peer_network:
                            peer_project = peer_network.split("/projects/")[1].split("/")[0]

                        is_cross_project = peer_project and peer_project != project_id

                        risk = MovementRisk.HIGH if is_cross_project else MovementRisk.MEDIUM

                        opportunities.append(
                            {
                                "source": f"Network: {network['name']} (project: {project_id})",
                                "target": f"Peered network: {peer_network}",
                                "mechanism": MovementMechanism.VPC_PEERING.value,
                                "risk": risk.value,
                                "exploitation": (
                                    f"1. VPC peering '{peering.get('name', 'N/A')}' active\n"
                                    f"2. State: {peering.get('state', 'N/A')}\n"
                                    f"3. Export custom routes: {peering.get('exportCustomRoutes', False)}\n"
                                    f"4. Import custom routes: {peering.get('importCustomRoutes', False)}\n"
                                    f"5. {'Cross-project peering — pivot to ' + peer_project if is_cross_project else 'Same-project peering'}"
                                ),
                                "provider": "gcp",
                                "details": {
                                    "peering_name": peering.get("name"),
                                    "local_network": network["name"],
                                    "peer_network": peer_network,
                                    "peer_project": peer_project,
                                    "state": peering.get("state"),
                                    "export_custom_routes": peering.get("exportCustomRoutes", False),
                                    "import_custom_routes": peering.get("importCustomRoutes", False),
                                    "cross_project": is_cross_project,
                                },
                            }
                        )
            except Exception as exc:
                self.logger.warning("GCP VPC peering analysis failed: %s", exc)

            # --- Shared service accounts (SA used across projects) ---
            try:
                iam = gcp_build("iam", "v1", credentials=credentials)
                sa_response = iam.projects().serviceAccounts().list(
                    name=f"projects/{project_id}"
                ).execute()

                for sa in sa_response.get("accounts", []):
                    sa_email = sa["email"]
                    sa_name = sa["name"]

                    # Check SA IAM policy for external bindings
                    try:
                        sa_policy = iam.projects().serviceAccounts().getIamPolicy(
                            resource=sa_name
                        ).execute()

                        for binding in sa_policy.get("bindings", []):
                            role = binding.get("role", "")
                            for member in binding.get("members", []):
                                # External SA or user with actAs / token creator
                                if "iam.gserviceaccount.com" in member:
                                    ext_sa = member.split(":", 1)[-1]
                                    ext_project = ext_sa.split("@")[1].split(".")[0]
                                    if ext_project != project_id:
                                        opportunities.append(
                                            {
                                                "source": f"External SA: {ext_sa} (project: {ext_project})",
                                                "target": f"SA: {sa_email} (role: {role})",
                                                "mechanism": MovementMechanism.SERVICE_PRINCIPAL.value,
                                                "risk": MovementRisk.HIGH.value,
                                                "exploitation": (
                                                    f"1. {ext_sa} has {role} on {sa_email}\n"
                                                    "2. Can impersonate or create tokens for target SA\n"
                                                    f"3. Compromise source SA in project {ext_project}\n"
                                                    f"4. Pivot to project {project_id} via SA impersonation"
                                                ),
                                                "provider": "gcp",
                                                "details": {
                                                    "source_sa": ext_sa,
                                                    "source_project": ext_project,
                                                    "target_sa": sa_email,
                                                    "target_project": project_id,
                                                    "role": role,
                                                },
                                            }
                                        )
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("GCP shared SA analysis failed: %s", exc)

            # --- Shared VPC (host/service project) ---
            try:
                crm_v1 = gcp_build("compute", "v1", credentials=credentials)
                # Check if this project is a Shared VPC host
                try:
                    xpn = crm_v1.projects().getXpnHost(project=project_id).execute()
                    if xpn:
                        # List service projects
                        xpn_resources = crm_v1.projects().getXpnResources(
                            project=project_id
                        ).execute()
                        service_projects = [
                            r.get("id", "") for r in xpn_resources.get("resources", [])
                        ]
                        if service_projects:
                            opportunities.append(
                                {
                                    "source": f"Host project: {project_id}",
                                    "target": f"Service projects: {', '.join(service_projects)}",
                                    "mechanism": MovementMechanism.SHARED_RESOURCE.value,
                                    "risk": MovementRisk.HIGH.value,
                                    "exploitation": (
                                        f"1. Project {project_id} is a Shared VPC host\n"
                                        f"2. {len(service_projects)} service project(s) share its network\n"
                                        "3. Host project controls network/firewall rules\n"
                                        "4. Compromise host → control network for all service projects"
                                    ),
                                    "provider": "gcp",
                                    "details": {
                                        "host_project": project_id,
                                        "service_projects": service_projects,
                                        "shared_vpc": True,
                                    },
                                }
                            )
                except Exception:
                    pass  # Not a Shared VPC host, or insufficient permissions
            except Exception as exc:
                self.logger.warning("GCP Shared VPC analysis failed: %s", exc)

        except ImportError:
            self.logger.error(
                "Google Cloud SDK not installed — pip install google-api-python-client google-auth"
            )

        return opportunities
