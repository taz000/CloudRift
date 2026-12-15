"""GCP GKE security scanner - Kubernetes Engine cluster configuration."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud import container_v1
    HAS_CONTAINER = True
except ImportError:
    HAS_CONTAINER = False

try:
    from google.api_core.exceptions import (
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False


class GKEScanner:
    """Scans GKE clusters for security misconfigurations.

    Checks cluster isolation, network policies, workload identity,
    binary authorization, encryption, auto-upgrade, and logging.
    """

    SERVICE = "gke"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all GKE security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: List of regions/zones to filter clusters. If None, scans all.

        Returns:
            List of GKE-related security findings.
        """
        if not HAS_CONTAINER:
            logger.warning(
                "google-cloud-container not installed. "
                "Install with: pip install google-cloud-container"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_clusters(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning GKE clusters: %s", e)

        return findings

    def scan_clusters(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan GKE clusters for security issues.

        Checks:
        - Private cluster configuration (private nodes, private endpoint)
        - Master authorized networks
        - Network policy enforcement
        - Workload Identity configuration
        - Binary Authorization
        - Legacy ABAC
        - Database encryption (etcd)
        - Release channel enrollment
        - Logging and monitoring services
        - Node auto-upgrade
        """
        findings: list[Finding] = []
        client = container_v1.ClusterManagerClient(credentials=credentials)

        # Use '-' as location to list clusters in all locations
        parent = f"projects/{project_id}/locations/-"

        try:
            response = client.list_clusters(
                request=container_v1.ListClustersRequest(parent=parent)
            )
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing GKE clusters: %s", e)
            return findings
        except NotFound:
            logger.error("Project %s not found for GKE", project_id)
            return findings

        for cluster in response.clusters:
            location = cluster.location or "unknown"

            # Filter by region if specified
            if regions and location not in regions:
                # Location might be a zone like us-central1-a, extract region
                region_part = "-".join(location.split("-")[:-1]) if "-" in location else location
                if region_part not in regions:
                    continue

            resource = CloudResource(
                uid=cluster.id or cluster.name,
                name=cluster.name,
                resource_type="gcp/gke/cluster",
                region=location,
                arn=cluster.self_link or f"projects/{project_id}/locations/{location}/clusters/{cluster.name}",
                tags=dict(cluster.resource_labels) if cluster.resource_labels else {},
            )

            # Check private cluster configuration
            private_config = cluster.private_cluster_config
            if not private_config or not private_config.enable_private_nodes:
                findings.append(Finding(
                    uid=f"gcp-gke-public-nodes-{cluster.name}",
                    title="GKE cluster nodes have public IP addresses",
                    description=(
                        f"Cluster '{cluster.name}' in {location} does not "
                        "have private nodes enabled. Nodes are assigned "
                        "public IP addresses, increasing attack surface."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable private nodes in the cluster's private "
                        "cluster configuration to remove public IPs from "
                        "worker nodes."
                    ),
                ))

            if not private_config or not private_config.enable_private_endpoint:
                findings.append(Finding(
                    uid=f"gcp-gke-public-endpoint-{cluster.name}",
                    title="GKE cluster has public control plane endpoint",
                    description=(
                        f"Cluster '{cluster.name}' in {location} has a "
                        "publicly accessible control plane endpoint. "
                        "The Kubernetes API server is reachable from the "
                        "internet."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable private endpoint to restrict control plane "
                        "access to the VPC. Use master authorized networks "
                        "if a fully private endpoint is not feasible."
                    ),
                ))

            # Check master authorized networks
            master_auth = cluster.master_authorized_networks_config
            if not master_auth or not master_auth.enabled:
                findings.append(Finding(
                    uid=f"gcp-gke-no-master-auth-networks-{cluster.name}",
                    title="Master authorized networks not configured",
                    description=(
                        f"Cluster '{cluster.name}' does not restrict which "
                        "IP ranges can reach the Kubernetes API server. "
                        "Any IP address can attempt to connect."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable master authorized networks and configure "
                        "allowed CIDR blocks to restrict API server access."
                    ),
                ))

            # Check network policy
            network_policy = cluster.network_policy
            addons = cluster.addons_config
            network_policy_enabled = (
                (network_policy and network_policy.enabled)
                or (addons and addons.network_policy_config
                    and not addons.network_policy_config.disabled)
            )
            if not network_policy_enabled:
                findings.append(Finding(
                    uid=f"gcp-gke-no-network-policy-{cluster.name}",
                    title="Network policy not enabled on GKE cluster",
                    description=(
                        f"Cluster '{cluster.name}' does not have network "
                        "policy enforcement enabled. Pods can communicate "
                        "freely without network segmentation."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable network policy (Calico) on the cluster and "
                        "define NetworkPolicy resources to restrict pod-to-pod "
                        "traffic."
                    ),
                ))

            # Check Workload Identity
            workload_identity = cluster.workload_identity_config
            if not workload_identity or not workload_identity.workload_pool:
                findings.append(Finding(
                    uid=f"gcp-gke-no-workload-identity-{cluster.name}",
                    title="Workload Identity not configured",
                    description=(
                        f"Cluster '{cluster.name}' does not have Workload "
                        "Identity enabled. Pods may use the node's service "
                        "account, violating least privilege."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable Workload Identity to provide fine-grained "
                        "IAM identity to individual Kubernetes workloads "
                        "instead of sharing the node service account."
                    ),
                ))

            # Check Binary Authorization
            binary_auth = cluster.binary_authorization
            if not binary_auth or not binary_auth.enabled:
                findings.append(Finding(
                    uid=f"gcp-gke-no-binary-auth-{cluster.name}",
                    title="Binary Authorization not enabled",
                    description=(
                        f"Cluster '{cluster.name}' does not have Binary "
                        "Authorization enabled. Any container image can "
                        "be deployed without attestation verification."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable Binary Authorization to enforce deploy-time "
                        "security controls and require signed container images."
                    ),
                ))

            # Check Legacy ABAC
            legacy_abac = cluster.legacy_abac
            if legacy_abac and legacy_abac.enabled:
                findings.append(Finding(
                    uid=f"gcp-gke-legacy-abac-{cluster.name}",
                    title="Legacy ABAC enabled on GKE cluster",
                    description=(
                        f"Cluster '{cluster.name}' has legacy Attribute-Based "
                        "Access Control (ABAC) enabled. ABAC is deprecated "
                        "and provides less granular control than RBAC."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Disable legacy ABAC and use Kubernetes RBAC for "
                        "fine-grained access control."
                    ),
                ))

            # Check database encryption (etcd at-rest encryption with CMEK)
            db_encryption = cluster.database_encryption
            if not db_encryption or db_encryption.state != container_v1.DatabaseEncryption.State.ENCRYPTED:
                findings.append(Finding(
                    uid=f"gcp-gke-no-db-encryption-{cluster.name}",
                    title="GKE etcd database encryption not enabled",
                    description=(
                        f"Cluster '{cluster.name}' does not have application-layer "
                        "secrets encryption (etcd encryption with CMEK) enabled. "
                        "Kubernetes secrets are stored unencrypted at the "
                        "application layer."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable application-layer secrets encryption with a "
                        "Cloud KMS key to encrypt etcd data at the application "
                        "layer."
                    ),
                ))

            # Check release channel
            release_channel = cluster.release_channel
            if not release_channel or release_channel.channel == container_v1.ReleaseChannel.Channel.UNSPECIFIED:
                findings.append(Finding(
                    uid=f"gcp-gke-no-release-channel-{cluster.name}",
                    title="GKE cluster not enrolled in release channel",
                    description=(
                        f"Cluster '{cluster.name}' is not enrolled in a "
                        "release channel. It will not receive automatic "
                        "version upgrades and security patches."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enroll the cluster in a release channel (REGULAR "
                        "recommended) to receive automatic upgrades and "
                        "security patches."
                    ),
                ))

            # Check logging service
            if not cluster.logging_service or cluster.logging_service == "none":
                findings.append(Finding(
                    uid=f"gcp-gke-no-logging-{cluster.name}",
                    title="GKE cluster logging not enabled",
                    description=(
                        f"Cluster '{cluster.name}' does not have Cloud "
                        "Logging enabled. Cluster and workload logs are "
                        "not being collected."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable Cloud Logging for the cluster to collect "
                        "system and workload logs for security monitoring."
                    ),
                ))

            # Check monitoring service
            if not cluster.monitoring_service or cluster.monitoring_service == "none":
                findings.append(Finding(
                    uid=f"gcp-gke-no-monitoring-{cluster.name}",
                    title="GKE cluster monitoring not enabled",
                    description=(
                        f"Cluster '{cluster.name}' does not have Cloud "
                        "Monitoring enabled. Cluster metrics and health "
                        "data are not being collected."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Enable Cloud Monitoring for the cluster to collect "
                        "metrics and enable alerting."
                    ),
                ))

            # Check node auto-upgrade on node pools
            for pool in cluster.node_pools or []:
                management = pool.management
                if not management or not management.auto_upgrade:
                    pool_resource = CloudResource(
                        uid=f"{cluster.name}-{pool.name}",
                        name=f"{cluster.name}/{pool.name}",
                        resource_type="gcp/gke/node-pool",
                        region=location,
                        arn=f"projects/{project_id}/locations/{location}/clusters/{cluster.name}/nodePools/{pool.name}",
                        tags={},
                    )

                    findings.append(Finding(
                        uid=f"gcp-gke-no-auto-upgrade-{cluster.name}-{pool.name}",
                        title="Node pool auto-upgrade not enabled",
                        description=(
                            f"Node pool '{pool.name}' in cluster "
                            f"'{cluster.name}' does not have auto-upgrade "
                            "enabled. Nodes will not automatically receive "
                            "security patches."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=pool_resource,
                        recommendation=(
                            "Enable auto-upgrade on the node pool to ensure "
                            "nodes receive security patches automatically."
                        ),
                    ))

        return findings
