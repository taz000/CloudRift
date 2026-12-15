"""Azure Kubernetes Service (AKS) security scanner.

Analyzes AKS clusters and node pools for security misconfigurations
including RBAC, AAD integration, network policies, and API server access.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from cloudrift.core.models import CloudResource, Finding, Severity

if TYPE_CHECKING:
    from azure.mgmt.containerservice import ContainerServiceClient

try:
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )
    from azure.mgmt.containerservice import ContainerServiceClient as _ContainerServiceClient
except ImportError:
    _ContainerServiceClient = None  # type: ignore[assignment, misc]

logger = logging.getLogger(__name__)

# Kubernetes versions considered outdated (minor versions behind current stable)
# Updated periodically; current stable is ~1.29 as of late 2025
_MIN_SUPPORTED_K8S_MINOR = 28


class AKSScanner:
    """Scanner for Azure Kubernetes Service security misconfigurations."""

    def __init__(self) -> None:
        self._client: ContainerServiceClient | None = None
        self._subscription_id: str = ""

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all AKS security scans.

        Args:
            credential: Azure credential (DefaultAzureCredential or similar).
            subscription_id: Azure subscription ID to scan.
            rule_engine: Optional rule engine for custom rule evaluation.

        Returns:
            List of security findings.
        """
        if _ContainerServiceClient is None:
            logger.error(
                "azure-mgmt-containerservice is not installed. "
                "Install with: pip install azure-mgmt-containerservice"
            )
            return []

        self._subscription_id = subscription_id
        findings: list[Finding] = []

        try:
            self._client = _ContainerServiceClient(
                credential=credential,
                subscription_id=subscription_id,
            )
        except ClientAuthenticationError as exc:
            logger.error("Authentication failed for AKS scanner: %s", exc)
            return []

        findings.extend(self.scan_clusters())
        findings.extend(self.scan_node_pools())

        return findings

    # ------------------------------------------------------------------
    # Cluster-level checks
    # ------------------------------------------------------------------

    def scan_clusters(self) -> list[Finding]:
        """Scan AKS clusters for security misconfigurations.

        Checks RBAC, AAD integration, network policy, API server access,
        and Kubernetes version.
        """
        findings: list[Finding] = []
        if self._client is None:
            return findings

        try:
            clusters = list(self._client.managed_clusters.list())
        except HttpResponseError as exc:
            logger.error("Failed to list AKS clusters: %s", exc)
            return findings

        for cluster in clusters:
            resource = CloudResource(
                resource_id=cluster.id or "",
                resource_type="Microsoft.ContainerService/managedClusters",
                region=cluster.location or "unknown",
                name=cluster.name or "unknown",
                details={
                    "kubernetes_version": cluster.kubernetes_version or "unknown",
                    "provisioning_state": cluster.provisioning_state or "unknown",
                    "fqdn": cluster.fqdn or "",
                },
            )

            # --- RBAC disabled ---
            if not getattr(cluster, "enable_rbac", False):
                findings.append(Finding(
                    finding_id=f"azure-aks-no-rbac-{cluster.name}",
                    title="AKS Cluster RBAC Not Enabled",
                    description=(
                        f"AKS cluster '{cluster.name}' does not have Kubernetes "
                        f"RBAC enabled. Without RBAC, any authenticated user has "
                        f"full cluster access."
                    ),
                    severity=Severity.HIGH,
                    resource=resource,
                    provider="azure",
                    service="aks",
                    remediation=(
                        "Enable Kubernetes RBAC on the AKS cluster. Note: enabling "
                        "RBAC on an existing cluster requires recreation. Use "
                        "'az aks create --enable-rbac' for new clusters."
                    ),
                ))

            # --- No AAD integration ---
            aad_profile = getattr(cluster, "aad_profile", None)
            if aad_profile is None:
                findings.append(Finding(
                    finding_id=f"azure-aks-no-aad-{cluster.name}",
                    title="AKS Cluster Missing Azure AD Integration",
                    description=(
                        f"AKS cluster '{cluster.name}' does not have Azure AD "
                        f"(Entra ID) integration configured. Without AAD, cluster "
                        f"authentication relies solely on local Kubernetes credentials."
                    ),
                    severity=Severity.HIGH,
                    resource=resource,
                    provider="azure",
                    service="aks",
                    remediation=(
                        "Enable Azure AD integration with managed AAD: "
                        "'az aks update --enable-aad --aad-admin-group-object-ids <group-id>'"
                    ),
                ))
            else:
                # Check if managed AAD is enabled (preferred over legacy)
                if not getattr(aad_profile, "managed", False):
                    findings.append(Finding(
                        finding_id=f"azure-aks-legacy-aad-{cluster.name}",
                        title="AKS Cluster Uses Legacy AAD Integration",
                        description=(
                            f"AKS cluster '{cluster.name}' uses legacy Azure AD "
                            f"integration instead of AKS-managed Azure AD. Managed "
                            f"AAD simplifies configuration and is the recommended approach."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Migrate to AKS-managed Azure AD integration: "
                            "'az aks update --enable-aad'"
                        ),
                    ))

            # --- No network policy ---
            network_profile = getattr(cluster, "network_profile", None)
            network_policy = (
                getattr(network_profile, "network_policy", None)
                if network_profile
                else None
            )
            if not network_policy:
                findings.append(Finding(
                    finding_id=f"azure-aks-no-network-policy-{cluster.name}",
                    title="AKS Cluster Missing Network Policy",
                    description=(
                        f"AKS cluster '{cluster.name}' does not have a network "
                        f"policy plugin configured (e.g., Azure or Calico). Without "
                        f"network policies, all pod-to-pod traffic is allowed by default."
                    ),
                    severity=Severity.MEDIUM,
                    resource=resource,
                    provider="azure",
                    service="aks",
                    remediation=(
                        "Enable a network policy plugin during cluster creation. "
                        "Use '--network-policy azure' or '--network-policy calico' "
                        "with 'az aks create'. This cannot be changed after creation."
                    ),
                ))

            # --- Public API server / no authorized IP ranges ---
            api_server_profile = getattr(
                cluster, "api_server_access_profile", None
            )
            authorized_ip_ranges = (
                getattr(api_server_profile, "authorized_ip_ranges", None)
                if api_server_profile
                else None
            )
            enable_private_cluster = (
                getattr(api_server_profile, "enable_private_cluster", False)
                if api_server_profile
                else False
            )

            if not enable_private_cluster:
                if not authorized_ip_ranges or len(authorized_ip_ranges) == 0:
                    findings.append(Finding(
                        finding_id=f"azure-aks-public-api-server-{cluster.name}",
                        title="AKS API Server Publicly Accessible Without IP Restrictions",
                        description=(
                            f"AKS cluster '{cluster.name}' has a publicly accessible "
                            f"API server with no authorized IP ranges configured. "
                            f"The Kubernetes API is reachable from any IP address."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Either enable a private cluster or restrict API server "
                            "access with authorized IP ranges: "
                            "'az aks update --api-server-authorized-ip-ranges <CIDRs>'"
                        ),
                    ))
                else:
                    findings.append(Finding(
                        finding_id=f"azure-aks-public-api-no-private-{cluster.name}",
                        title="AKS API Server Is Not Private",
                        description=(
                            f"AKS cluster '{cluster.name}' does not use a private "
                            f"API server endpoint. While authorized IP ranges are "
                            f"configured, the API server is still publicly addressable."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Consider enabling a private cluster for environments "
                            "where the API server should not be internet-accessible: "
                            "'az aks update --enable-private-cluster'"
                        ),
                    ))

            # --- Outdated Kubernetes version ---
            k8s_version = cluster.kubernetes_version or ""
            if k8s_version:
                try:
                    parts = k8s_version.split(".")
                    minor = int(parts[1]) if len(parts) >= 2 else 0
                    if minor < _MIN_SUPPORTED_K8S_MINOR:
                        findings.append(Finding(
                            finding_id=f"azure-aks-outdated-k8s-{cluster.name}",
                            title="AKS Cluster Running Outdated Kubernetes Version",
                            description=(
                                f"AKS cluster '{cluster.name}' is running Kubernetes "
                                f"v{k8s_version}, which may be outdated or approaching "
                                f"end of support. Running unsupported versions exposes "
                                f"the cluster to known vulnerabilities."
                            ),
                            severity=Severity.MEDIUM,
                            resource=resource,
                            provider="azure",
                            service="aks",
                            remediation=(
                                f"Upgrade the cluster to a supported Kubernetes version: "
                                f"'az aks upgrade --kubernetes-version <latest-version>'. "
                                f"Check available versions with 'az aks get-versions --location <region>'."
                            ),
                        ))
                except (ValueError, IndexError):
                    logger.warning(
                        "Could not parse Kubernetes version '%s' for cluster '%s'",
                        k8s_version,
                        cluster.name,
                    )

            # --- Azure Defender for Containers / Microsoft Defender profile ---
            security_profile = getattr(cluster, "security_profile", None)
            defender = (
                getattr(security_profile, "defender", None)
                if security_profile
                else None
            )
            if not defender or not getattr(defender, "security_monitoring", None):
                findings.append(Finding(
                    finding_id=f"azure-aks-no-defender-{cluster.name}",
                    title="AKS Cluster Missing Microsoft Defender for Containers",
                    description=(
                        f"AKS cluster '{cluster.name}' does not have Microsoft "
                        f"Defender for Containers enabled. Defender provides runtime "
                        f"threat detection and vulnerability assessments."
                    ),
                    severity=Severity.MEDIUM,
                    resource=resource,
                    provider="azure",
                    service="aks",
                    remediation=(
                        "Enable Microsoft Defender for Containers in the Azure portal "
                        "under the cluster's Security settings, or via "
                        "'az aks update --enable-defender'."
                    ),
                ))

        return findings

    # ------------------------------------------------------------------
    # Node pool checks
    # ------------------------------------------------------------------

    def scan_node_pools(self) -> list[Finding]:
        """Scan AKS node pools for security misconfigurations.

        Checks OS disk encryption, node pool configuration, and auto-upgrade.
        """
        findings: list[Finding] = []
        if self._client is None:
            return findings

        try:
            clusters = list(self._client.managed_clusters.list())
        except HttpResponseError as exc:
            logger.error("Failed to list AKS clusters for node pool scan: %s", exc)
            return findings

        for cluster in clusters:
            cluster_name = cluster.name or "unknown"
            # Parse resource group from cluster ID
            # Format: /subscriptions/.../resourceGroups/<rg>/providers/...
            resource_group = self._parse_resource_group(cluster.id or "")
            if not resource_group:
                logger.warning(
                    "Could not parse resource group from cluster ID: %s",
                    cluster.id,
                )
                continue

            try:
                agent_pools = list(
                    self._client.agent_pools.list(
                        resource_group_name=resource_group,
                        resource_name=cluster_name,
                    )
                )
            except (HttpResponseError, ResourceNotFoundError) as exc:
                logger.error(
                    "Failed to list agent pools for cluster '%s': %s",
                    cluster_name,
                    exc,
                )
                continue

            for pool in agent_pools:
                pool_name = pool.name or "unknown"
                pool_resource = CloudResource(
                    resource_id=pool.id or "",
                    resource_type="Microsoft.ContainerService/managedClusters/agentPools",
                    region=cluster.location or "unknown",
                    name=f"{cluster_name}/{pool_name}",
                    details={
                        "vm_size": getattr(pool, "vm_size", "unknown"),
                        "os_type": getattr(pool, "os_type", "unknown"),
                        "count": getattr(pool, "count", 0),
                        "mode": getattr(pool, "mode", "unknown"),
                    },
                )

                # --- Unencrypted OS disk ---
                enable_encryption_at_host = getattr(
                    pool, "enable_encryption_at_host", False
                )
                if not enable_encryption_at_host:
                    findings.append(Finding(
                        finding_id=(
                            f"azure-aks-nodepool-no-host-encryption-"
                            f"{cluster_name}-{pool_name}"
                        ),
                        title="AKS Node Pool Missing Host-Based Encryption",
                        description=(
                            f"Node pool '{pool_name}' in AKS cluster '{cluster_name}' "
                            f"does not have encryption at host enabled. Temp disks "
                            f"and OS/data disk caches are stored unencrypted."
                        ),
                        severity=Severity.MEDIUM,
                        resource=pool_resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Enable encryption at host for the node pool. This "
                            "requires a supported VM size and must be enabled at "
                            "pool creation: '--enable-encryption-at-host'."
                        ),
                    ))

                # --- No enable_auto_scaling ---
                enable_auto_scaling = getattr(pool, "enable_auto_scaling", False)
                if not enable_auto_scaling and getattr(pool, "mode", "") == "System":
                    findings.append(Finding(
                        finding_id=(
                            f"azure-aks-nodepool-no-autoscaling-"
                            f"{cluster_name}-{pool_name}"
                        ),
                        title="AKS System Node Pool Missing Auto-Scaling",
                        description=(
                            f"System node pool '{pool_name}' in AKS cluster "
                            f"'{cluster_name}' does not have auto-scaling enabled. "
                            f"Fixed-size pools may cause resource exhaustion or "
                            f"denial of service under load."
                        ),
                        severity=Severity.LOW,
                        resource=pool_resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Enable cluster auto-scaling on the system node pool: "
                            "'az aks nodepool update --enable-cluster-autoscaler "
                            "--min-count <min> --max-count <max>'"
                        ),
                    ))

                # --- FIPS not enabled on node pool ---
                enable_fips = getattr(pool, "enable_fips", False)
                if not enable_fips:
                    findings.append(Finding(
                        finding_id=(
                            f"azure-aks-nodepool-no-fips-"
                            f"{cluster_name}-{pool_name}"
                        ),
                        title="AKS Node Pool FIPS Not Enabled",
                        description=(
                            f"Node pool '{pool_name}' in AKS cluster '{cluster_name}' "
                            f"does not use FIPS-enabled nodes. Regulated workloads "
                            f"may require FIPS 140-2 compliant cryptographic modules."
                        ),
                        severity=Severity.LOW,
                        resource=pool_resource,
                        provider="azure",
                        service="aks",
                        remediation=(
                            "Create a new node pool with FIPS enabled: "
                            "'az aks nodepool add --enable-fips-image'. "
                            "FIPS cannot be enabled on an existing node pool."
                        ),
                    ))

        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_resource_group(resource_id: str) -> str | None:
        """Extract the resource group name from an Azure resource ID."""
        parts = resource_id.lower().split("/")
        try:
            idx = parts.index("resourcegroups")
            # Original-cased ID for the resource group value
            original_parts = resource_id.split("/")
            return original_parts[idx + 1]
        except (ValueError, IndexError):
            return None
