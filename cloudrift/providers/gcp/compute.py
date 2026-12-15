"""GCP Compute Engine security scanner - instances, firewalls, and disks."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud import compute_v1
    HAS_COMPUTE = True
except ImportError:
    HAS_COMPUTE = False

try:
    from google.api_core.exceptions import (
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False

# Default Compute Engine service account pattern
DEFAULT_SA_SUFFIX = "-compute@developer.gserviceaccount.com"

# Cloud-platform scope grants full API access
FULL_ACCESS_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

# Sensitive ports that should not be open from 0.0.0.0/0
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    23: "Telnet",
    21: "FTP",
    445: "SMB",
    135: "RPC",
    11211: "Memcached",
}


def _port_in_range(port: int, allowed: compute_v1.Allowed) -> bool:
    """Check if a specific port falls within a firewall rule's allowed ports."""
    if not allowed.ports:
        # No ports specified means all ports for the protocol
        return True
    for port_spec in allowed.ports:
        if "-" in str(port_spec):
            start, end = str(port_spec).split("-", 1)
            if int(start) <= port <= int(end):
                return True
        elif str(port_spec) == str(port):
            return True
    return False


class ComputeScanner:
    """Scans GCP Compute Engine for security misconfigurations.

    Checks instances, firewall rules, and disk encryption settings.
    """

    SERVICE = "compute"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Compute Engine security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: List of regions/zones to scope instance scan.

        Returns:
            List of compute-related security findings.
        """
        if not HAS_COMPUTE:
            logger.warning(
                "google-cloud-compute not installed. "
                "Install with: pip install google-cloud-compute"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_instances(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning instances: %s", e)

        try:
            findings.extend(self.scan_firewalls(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning firewalls: %s", e)

        try:
            findings.extend(self.scan_disks(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning disks: %s", e)

        return findings

    def scan_instances(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan Compute Engine instances for security issues.

        Checks:
        - External IP addresses on instances
        - Default service account with cloud-platform scope
        - Serial port access enabled
        - Project-wide SSH keys not blocked
        - Shielded VM not enabled
        - Confidential computing not enabled
        """
        findings: list[Finding] = []
        client = compute_v1.InstancesClient(credentials=credentials)

        try:
            # Use aggregatedList to get instances across all zones
            request = compute_v1.AggregatedListInstancesRequest(
                project=project_id,
            )
            agg_list = client.aggregated_list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing instances: %s", e)
            return findings

        for zone_name, instances_scoped_list in agg_list:
            if not instances_scoped_list.instances:
                continue

            # Filter by region if specified
            if regions:
                # Zone format: zones/us-central1-a -> region us-central1
                zone_region = "-".join(zone_name.split("/")[-1].split("-")[:-1])
                if zone_region not in regions:
                    continue

            for instance in instances_scoped_list.instances:
                zone_short = zone_name.split("/")[-1] if "/" in zone_name else zone_name
                resource = CloudResource(
                    uid=str(instance.id),
                    name=instance.name,
                    resource_type="gcp/compute/instance",
                    region=zone_short,
                    arn=instance.self_link or f"projects/{project_id}/zones/{zone_short}/instances/{instance.name}",
                    tags=dict(instance.labels) if instance.labels else {},
                )

                # Check for external IP
                for iface in instance.network_interfaces or []:
                    for access_config in iface.access_configs or []:
                        if access_config.nat_i_p:
                            findings.append(Finding(
                                uid=f"gcp-compute-external-ip-{instance.id}",
                                title="Instance has external IP address",
                                description=(
                                    f"Instance '{instance.name}' in {zone_short} "
                                    f"has external IP {access_config.nat_i_p}. "
                                    "External IPs increase the attack surface."
                                ),
                                severity=Severity.MEDIUM,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=resource,
                                recommendation=(
                                    "Remove the external IP and use Cloud NAT "
                                    "for outbound connectivity, or IAP for "
                                    "inbound SSH/RDP access."
                                ),
                            ))
                            break

                # Check for default service account with broad scope
                for sa in instance.service_accounts or []:
                    if sa.email and sa.email.endswith(DEFAULT_SA_SUFFIX):
                        scopes = list(sa.scopes) if sa.scopes else []
                        if FULL_ACCESS_SCOPE in scopes:
                            findings.append(Finding(
                                uid=f"gcp-compute-default-sa-{instance.id}",
                                title="Instance uses default SA with full access scope",
                                description=(
                                    f"Instance '{instance.name}' uses the "
                                    "default Compute Engine service account "
                                    f"({sa.email}) with cloud-platform scope, "
                                    "granting full API access."
                                ),
                                severity=Severity.HIGH,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=resource,
                                recommendation=(
                                    "Create a dedicated service account with "
                                    "minimum required permissions. Avoid using "
                                    "the default compute service account and "
                                    "cloud-platform scope."
                                ),
                            ))

                # Check metadata for serial port and SSH keys
                metadata_items = {}
                if instance.metadata and instance.metadata.items:
                    for item in instance.metadata.items:
                        metadata_items[item.key] = item.value

                # Serial port enabled
                if metadata_items.get("serial-port-enable", "").lower() in ("true", "1", "yes"):
                    findings.append(Finding(
                        uid=f"gcp-compute-serial-port-{instance.id}",
                        title="Serial port access enabled on instance",
                        description=(
                            f"Instance '{instance.name}' has serial port "
                            "access enabled via metadata. This can be used "
                            "for interactive console access and may bypass "
                            "network security controls."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Disable serial port access by setting "
                            "'serial-port-enable' to 'false' in instance "
                            "metadata unless required for debugging."
                        ),
                    ))

                # Project-wide SSH keys not blocked
                if metadata_items.get("block-project-ssh-keys", "").lower() not in ("true", "1", "yes"):
                    findings.append(Finding(
                        uid=f"gcp-compute-project-ssh-keys-{instance.id}",
                        title="Project-wide SSH keys not blocked",
                        description=(
                            f"Instance '{instance.name}' does not block "
                            "project-wide SSH keys. Any SSH key added at "
                            "the project level can access this instance."
                        ),
                        severity=Severity.LOW,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Set 'block-project-ssh-keys' to 'true' in "
                            "instance metadata and manage SSH keys per "
                            "instance or use OS Login."
                        ),
                    ))

                # Check Shielded VM
                shielded = instance.shielded_instance_config
                if not shielded or not (
                    getattr(shielded, "enable_secure_boot", False)
                    and getattr(shielded, "enable_vtpm", False)
                    and getattr(shielded, "enable_integrity_monitoring", False)
                ):
                    findings.append(Finding(
                        uid=f"gcp-compute-no-shielded-vm-{instance.id}",
                        title="Shielded VM not fully enabled",
                        description=(
                            f"Instance '{instance.name}' does not have all "
                            "Shielded VM features enabled (Secure Boot, "
                            "vTPM, Integrity Monitoring). Shielded VM "
                            "protects against rootkits and bootkits."
                        ),
                        severity=Severity.LOW,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Enable Secure Boot, vTPM, and Integrity "
                            "Monitoring on the instance for Shielded VM "
                            "protection."
                        ),
                    ))

                # Check Confidential Computing
                confidential = instance.confidential_instance_config
                if not confidential or not getattr(confidential, "enable_confidential_compute", False):
                    findings.append(Finding(
                        uid=f"gcp-compute-no-confidential-{instance.id}",
                        title="Confidential Computing not enabled",
                        description=(
                            f"Instance '{instance.name}' does not have "
                            "Confidential Computing enabled. Data in use "
                            "is not encrypted in memory."
                        ),
                        severity=Severity.INFO,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Consider enabling Confidential Computing for "
                            "workloads processing sensitive data to encrypt "
                            "data in use."
                        ),
                    ))

        return findings

    def scan_firewalls(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan firewall rules for security issues.

        Checks:
        - Rules allowing 0.0.0.0/0 source on sensitive ports
        - Ingress rules that allow all traffic (all protocols/ports)
        """
        findings: list[Finding] = []
        client = compute_v1.FirewallsClient(credentials=credentials)

        try:
            request = compute_v1.ListFirewallsRequest(project=project_id)
            firewalls = client.list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing firewalls: %s", e)
            return findings

        for rule in firewalls:
            if rule.direction != "INGRESS":
                continue

            source_ranges = list(rule.source_ranges) if rule.source_ranges else []
            has_open_source = "0.0.0.0/0" in source_ranges or "::/0" in source_ranges

            if not has_open_source:
                continue

            resource = CloudResource(
                uid=str(rule.id),
                name=rule.name,
                resource_type="gcp/compute/firewall",
                region="global",
                arn=rule.self_link or f"projects/{project_id}/global/firewalls/{rule.name}",
                tags={},
            )

            for allowed in rule.allowed or []:
                protocol = allowed.ip_protocol

                # Check for allow-all (all protocols, no port restriction)
                if protocol == "all" or (not allowed.ports and protocol in ("tcp", "udp")):
                    findings.append(Finding(
                        uid=f"gcp-compute-fw-allow-all-{rule.id}",
                        title="Firewall rule allows all traffic from internet",
                        description=(
                            f"Firewall rule '{rule.name}' allows {protocol} "
                            f"traffic from 0.0.0.0/0 on all ports. "
                            "This exposes all services to the internet."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Restrict the source range to specific IP "
                            "addresses or CIDR blocks, and limit to "
                            "necessary ports only."
                        ),
                    ))
                    continue

                # Check sensitive ports
                if protocol in ("tcp", "udp"):
                    for port, service_name in SENSITIVE_PORTS.items():
                        if _port_in_range(port, allowed):
                            severity = Severity.HIGH
                            if port in (22, 3389):
                                severity = Severity.HIGH
                            elif port in (3306, 5432, 1433, 27017, 6379):
                                severity = Severity.CRITICAL

                            findings.append(Finding(
                                uid=f"gcp-compute-fw-sensitive-port-{rule.id}-{port}",
                                title=f"{service_name} ({port}/{protocol}) open to internet",
                                description=(
                                    f"Firewall rule '{rule.name}' allows "
                                    f"{protocol}/{port} ({service_name}) "
                                    "traffic from 0.0.0.0/0."
                                ),
                                severity=severity,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=resource,
                                recommendation=(
                                    f"Restrict {service_name} access to specific "
                                    "source IPs. Use IAP for SSH/RDP access or "
                                    "VPN for database connectivity."
                                ),
                            ))

        return findings

    def scan_disks(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan disks for encryption issues.

        Checks:
        - Disks not using customer-managed encryption keys (CMEK)
        """
        findings: list[Finding] = []
        client = compute_v1.DisksClient(credentials=credentials)

        try:
            request = compute_v1.AggregatedListDisksRequest(project=project_id)
            agg_list = client.aggregated_list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing disks: %s", e)
            return findings

        for zone_name, disks_scoped_list in agg_list:
            if not disks_scoped_list.disks:
                continue

            if regions:
                zone_region = "-".join(zone_name.split("/")[-1].split("-")[:-1])
                if zone_region not in regions:
                    continue

            for disk in disks_scoped_list.disks:
                zone_short = zone_name.split("/")[-1] if "/" in zone_name else zone_name

                # Check for CMEK encryption
                if not disk.disk_encryption_key or not disk.disk_encryption_key.kms_key_name:
                    resource = CloudResource(
                        uid=str(disk.id),
                        name=disk.name,
                        resource_type="gcp/compute/disk",
                        region=zone_short,
                        arn=disk.self_link or f"projects/{project_id}/zones/{zone_short}/disks/{disk.name}",
                        tags=dict(disk.labels) if disk.labels else {},
                    )

                    findings.append(Finding(
                        uid=f"gcp-compute-disk-no-cmek-{disk.id}",
                        title="Disk not encrypted with customer-managed key",
                        description=(
                            f"Disk '{disk.name}' in {zone_short} uses "
                            "Google-managed encryption instead of CMEK. "
                            "CMEK provides additional control over the "
                            "encryption key lifecycle."
                        ),
                        severity=Severity.LOW,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Re-create the disk with a Cloud KMS encryption "
                            "key for customer-managed encryption control."
                        ),
                    ))

        return findings
