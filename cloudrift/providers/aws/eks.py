"""EKS cluster security scanner."""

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


class EKSScanner:
    """Scans EKS clusters and node groups for security misconfigurations."""

    SERVICE = "eks"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("eks", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_clusters())
        return findings

    # ------------------------------------------------------------------
    # Clusters
    # ------------------------------------------------------------------

    def scan_clusters(self) -> list[Finding]:
        findings: list[Finding] = []

        try:
            clusters = self._client.list_clusters()["clusters"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to list EKS clusters: %s", exc)
            return findings

        for cluster_name in clusters:
            try:
                cluster = self._client.describe_cluster(name=cluster_name)["cluster"]
            except botocore.exceptions.ClientError as exc:
                logger.warning("Could not describe cluster %s: %s", cluster_name, exc)
                continue

            resource = self._resource("cluster", cluster_name, cluster_name)

            # --- Public endpoint access ---
            vpc_config = cluster.get("resourcesVpcConfig", {})
            if vpc_config.get("endpointPublicAccess", True):
                public_cidrs = vpc_config.get("publicAccessCidrs", [])
                if "0.0.0.0/0" in public_cidrs:
                    findings.append(Finding(
                        id=f"eks-public-endpoint-{cluster_name}",
                        title=f"EKS cluster '{cluster_name}' API endpoint is publicly accessible",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"EKS cluster {cluster_name} has a public API endpoint accessible "
                            "from 0.0.0.0/0. The Kubernetes API server is reachable from the internet."
                        ),
                        impact="Kubernetes API is exposed to brute-force, credential stuffing, and exploit attempts.",
                        remediation=(
                            "Disable public endpoint access or restrict publicAccessCidrs "
                            "to known IP ranges. Enable private endpoint access."
                        ),
                    ))
                elif public_cidrs:
                    findings.append(Finding(
                        id=f"eks-public-endpoint-restricted-{cluster_name}",
                        title=f"EKS cluster '{cluster_name}' has a restricted public endpoint",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"EKS cluster {cluster_name} has a public endpoint restricted to "
                            f"{len(public_cidrs)} CIDR block(s). Consider disabling it entirely."
                        ),
                        impact="API endpoint is still reachable from the allowed IP ranges over the internet.",
                        remediation="Consider disabling the public endpoint and using VPN/Direct Connect.",
                    ))

            # --- Logging ---
            logging_config = cluster.get("logging", {})
            cluster_logging = logging_config.get("clusterLogging", [])
            enabled_types: set[str] = set()
            for log_group in cluster_logging:
                if log_group.get("enabled", False):
                    enabled_types.update(log_group.get("types", []))

            expected_types = {"api", "audit", "authenticator", "controllerManager", "scheduler"}
            missing_types = expected_types - enabled_types

            if not enabled_types:
                findings.append(Finding(
                    id=f"eks-no-logging-{cluster_name}",
                    title=f"EKS cluster '{cluster_name}' has no control plane logging enabled",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"EKS cluster {cluster_name} does not have any control plane logging "
                        "enabled. API server audit logs and authentication events are not recorded."
                    ),
                    impact="Kubernetes API activity is unmonitored — unauthorized access cannot be detected.",
                    remediation="Enable all control plane log types (api, audit, authenticator, controllerManager, scheduler).",
                ))
            elif missing_types:
                findings.append(Finding(
                    id=f"eks-partial-logging-{cluster_name}",
                    title=f"EKS cluster '{cluster_name}' has incomplete logging",
                    severity=Severity.MEDIUM,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"EKS cluster {cluster_name} is missing these log types: "
                        f"{', '.join(sorted(missing_types))}."
                    ),
                    impact="Gaps in logging reduce visibility into cluster operations.",
                    remediation=f"Enable the missing log types: {', '.join(sorted(missing_types))}.",
                ))

            # --- Secrets encryption (envelope encryption) ---
            encryption_config = cluster.get("encryptionConfig", [])
            has_secrets_encryption = False
            for enc in encryption_config:
                resources_list = enc.get("resources", [])
                if "secrets" in resources_list:
                    has_secrets_encryption = True
                    break

            if not has_secrets_encryption:
                findings.append(Finding(
                    id=f"eks-no-secrets-encryption-{cluster_name}",
                    title=f"EKS cluster '{cluster_name}' does not encrypt Kubernetes secrets with KMS",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"EKS cluster {cluster_name} does not have envelope encryption "
                        "configured for Kubernetes secrets. Secrets are stored in etcd "
                        "without additional encryption."
                    ),
                    impact="Kubernetes secrets (credentials, tokens) are stored unencrypted in etcd.",
                    remediation="Enable envelope encryption with a KMS key for Kubernetes secrets.",
                ))

            # --- Scan node groups ---
            findings.extend(self.scan_node_groups(cluster_name, resource))

        return findings

    # ------------------------------------------------------------------
    # Node Groups
    # ------------------------------------------------------------------

    def scan_node_groups(self, cluster_name: str, cluster_resource: CloudResource) -> list[Finding]:
        findings: list[Finding] = []

        try:
            nodegroups = self._client.list_nodegroups(clusterName=cluster_name)["nodegroups"]
        except botocore.exceptions.ClientError as exc:
            logger.debug("Could not list node groups for %s: %s", cluster_name, exc)
            return findings

        for ng_name in nodegroups:
            try:
                ng = self._client.describe_nodegroup(
                    clusterName=cluster_name, nodegroupName=ng_name
                )["nodegroup"]
            except botocore.exceptions.ClientError as exc:
                logger.debug("Could not describe nodegroup %s: %s", ng_name, exc)
                continue

            resource = self._resource("nodegroup", ng_name, ng_name)

            remote_access = ng.get("remoteAccess", {})
            if remote_access:
                source_sgs = remote_access.get("sourceSecurityGroups", [])
                if not source_sgs:
                    findings.append(Finding(
                        id=f"eks-nodegroup-open-ssh-{cluster_name}-{ng_name}",
                        title=f"EKS nodegroup '{ng_name}' has SSH access without source SG restrictions",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Node group {ng_name} in cluster {cluster_name} has remote SSH "
                            "access configured without source security group restrictions."
                        ),
                        impact="SSH to worker nodes is open to any IP that can reach the nodes.",
                        remediation="Restrict SSH access by specifying source security groups or remove remote access.",
                    ))

            ami_type = ng.get("amiType", "")
            if ami_type == "CUSTOM":
                findings.append(Finding(
                    id=f"eks-nodegroup-custom-ami-{cluster_name}-{ng_name}",
                    title=f"EKS nodegroup '{ng_name}' uses a custom AMI",
                    severity=Severity.LOW,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"Node group {ng_name} in cluster {cluster_name} uses a custom AMI. "
                        "Ensure the AMI is kept up to date with security patches."
                    ),
                    impact="Custom AMIs require manual patching and may fall behind on security updates.",
                    remediation="Maintain a patching pipeline for custom AMIs or use EKS-optimized AMIs.",
                ))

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
