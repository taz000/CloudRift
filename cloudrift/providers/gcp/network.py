"""GCP VPC and network security scanner - firewalls, VPCs, and subnets."""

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

# Sensitive ports with service descriptions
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
    23: "Telnet",
    21: "FTP",
    445: "SMB",
    135: "RPC",
    11211: "Memcached",
    5900: "VNC",
    2049: "NFS",
}


def _port_in_range(port: int, port_specs: list[str]) -> bool:
    """Check if a port falls within any of the given port specifications."""
    if not port_specs:
        return True  # No ports means all ports
    for spec in port_specs:
        spec_str = str(spec)
        if "-" in spec_str:
            parts = spec_str.split("-", 1)
            try:
                if int(parts[0]) <= port <= int(parts[1]):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(spec_str) == port:
                    return True
            except ValueError:
                continue
    return False


class NetworkScanner:
    """Scans GCP VPC networks, firewalls, and subnets for security issues.

    Checks firewall rules, VPC configuration, subnet settings including
    flow logs and Private Google Access.
    """

    SERVICE = "network"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all network security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: List of regions to filter subnet scans.

        Returns:
            List of network-related security findings.
        """
        if not HAS_COMPUTE:
            logger.warning(
                "google-cloud-compute not installed. "
                "Install with: pip install google-cloud-compute"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_firewall_rules(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning firewall rules: %s", e)

        try:
            findings.extend(self.scan_vpcs(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning VPCs: %s", e)

        try:
            findings.extend(self.scan_subnets(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning subnets: %s", e)

        return findings

    def scan_firewall_rules(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan firewall rules for security issues.

        Checks:
        - Rules with 0.0.0.0/0 source range
        - Overly permissive rules (allow all protocols)
        - Sensitive ports exposed to the internet
        """
        findings: list[Finding] = []
        client = compute_v1.FirewallsClient(credentials=credentials)

        try:
            request = compute_v1.ListFirewallsRequest(project=project_id)
            firewalls = client.list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing firewall rules: %s", e)
            return findings

        for rule in firewalls:
            # Only check ingress rules
            if rule.direction != "INGRESS":
                continue

            # Check if rule is disabled
            if rule.disabled:
                continue

            source_ranges = list(rule.source_ranges) if rule.source_ranges else []
            has_open_source = "0.0.0.0/0" in source_ranges or "::/0" in source_ranges

            if not has_open_source:
                continue

            resource = CloudResource(
                uid=str(rule.id),
                name=rule.name,
                resource_type="gcp/network/firewall-rule",
                region="global",
                arn=rule.self_link or f"projects/{project_id}/global/firewalls/{rule.name}",
                tags={},
            )

            network_name = rule.network.split("/")[-1] if rule.network else "unknown"

            for allowed in rule.allowed or []:
                protocol = allowed.ip_protocol
                ports = list(allowed.ports) if allowed.ports else []

                # Fully permissive rule (all protocols or TCP/UDP with no port restriction)
                if protocol == "all":
                    findings.append(Finding(
                        uid=f"gcp-network-fw-allow-all-{rule.id}",
                        title="Firewall allows all protocols from internet",
                        description=(
                            f"Firewall rule '{rule.name}' on network "
                            f"'{network_name}' allows ALL protocols from "
                            "0.0.0.0/0. This completely exposes the network."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Restrict the firewall rule to specific protocols "
                            "and ports. Narrow the source range to known IP "
                            "addresses."
                        ),
                    ))
                    continue

                if protocol in ("tcp", "udp") and not ports:
                    findings.append(Finding(
                        uid=f"gcp-network-fw-all-ports-{rule.id}-{protocol}",
                        title=f"Firewall allows all {protocol.upper()} ports from internet",
                        description=(
                            f"Firewall rule '{rule.name}' on network "
                            f"'{network_name}' allows all {protocol.upper()} "
                            "ports from 0.0.0.0/0."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            f"Restrict the {protocol.upper()} ports to only "
                            "those required. Narrow the source range."
                        ),
                    ))
                    continue

                # Check specific sensitive ports
                if protocol in ("tcp", "udp"):
                    for port, service_name in SENSITIVE_PORTS.items():
                        if _port_in_range(port, ports):
                            severity = Severity.HIGH
                            if port in (22, 3389):
                                severity = Severity.HIGH
                            elif port in (3306, 5432, 1433, 27017, 6379):
                                severity = Severity.CRITICAL
                            elif port in (23, 21, 445, 135):
                                severity = Severity.CRITICAL

                            findings.append(Finding(
                                uid=f"gcp-network-fw-{service_name.lower()}-{rule.id}",
                                title=f"{service_name} ({port}/{protocol}) open from internet",
                                description=(
                                    f"Firewall rule '{rule.name}' on network "
                                    f"'{network_name}' allows {service_name} "
                                    f"({protocol}/{port}) from 0.0.0.0/0."
                                ),
                                severity=severity,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=resource,
                                recommendation=(
                                    f"Restrict {service_name} access to specific "
                                    "source IPs. Use IAP for SSH/RDP or VPN for "
                                    "database access."
                                ),
                            ))

        return findings

    def scan_vpcs(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan VPC networks for security issues.

        Checks:
        - Auto-mode subnets (less control over IP ranges)
        - Default network still exists
        """
        findings: list[Finding] = []
        client = compute_v1.NetworksClient(credentials=credentials)

        try:
            request = compute_v1.ListNetworksRequest(project=project_id)
            networks = client.list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing networks: %s", e)
            return findings

        for network in networks:
            resource = CloudResource(
                uid=str(network.id),
                name=network.name,
                resource_type="gcp/network/vpc",
                region="global",
                arn=network.self_link or f"projects/{project_id}/global/networks/{network.name}",
                tags={},
            )

            # Check if it's the default network
            if network.name == "default":
                findings.append(Finding(
                    uid=f"gcp-network-default-vpc-{network.id}",
                    title="Default VPC network exists",
                    description=(
                        f"The default VPC network exists in project "
                        f"{project_id}. The default network comes with "
                        "pre-configured firewall rules that may be overly "
                        "permissive."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Delete the default VPC network and create custom "
                        "VPC networks with explicit subnet and firewall "
                        "configurations."
                    ),
                ))

            # Check auto-mode subnet
            if network.auto_create_subnetworks:
                findings.append(Finding(
                    uid=f"gcp-network-auto-mode-{network.id}",
                    title="VPC uses auto-mode subnets",
                    description=(
                        f"VPC '{network.name}' uses auto-mode subnets. "
                        "Auto-mode networks automatically create subnets "
                        "in every region with predefined IP ranges, "
                        "providing less control over the network topology."
                    ),
                    severity=Severity.LOW,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Convert to custom-mode VPC for explicit control "
                        "over subnet creation and IP address ranges."
                    ),
                ))

        return findings

    def scan_subnets(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan subnetworks for security issues.

        Checks:
        - VPC Flow Logs not enabled
        - Private Google Access not enabled
        """
        findings: list[Finding] = []
        client = compute_v1.SubnetworksClient(credentials=credentials)

        try:
            request = compute_v1.AggregatedListSubnetworksRequest(project=project_id)
            agg_list = client.aggregated_list(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing subnets: %s", e)
            return findings

        for region_name, subnets_scoped_list in agg_list:
            if not subnets_scoped_list.subnetworks:
                continue

            region_short = region_name.split("/")[-1] if "/" in region_name else region_name
            if regions and region_short not in regions:
                continue

            for subnet in subnets_scoped_list.subnetworks:
                resource = CloudResource(
                    uid=str(subnet.id),
                    name=subnet.name,
                    resource_type="gcp/network/subnet",
                    region=region_short,
                    arn=subnet.self_link or f"projects/{project_id}/regions/{region_short}/subnetworks/{subnet.name}",
                    tags={},
                )

                network_name = subnet.network.split("/")[-1] if subnet.network else "unknown"

                # Check VPC Flow Logs
                log_config = subnet.log_config
                flow_logs_enabled = False
                if log_config:
                    flow_logs_enabled = getattr(log_config, "enable", False)

                if not flow_logs_enabled:
                    findings.append(Finding(
                        uid=f"gcp-network-no-flow-logs-{subnet.id}",
                        title="VPC Flow Logs not enabled on subnet",
                        description=(
                            f"Subnet '{subnet.name}' in network "
                            f"'{network_name}' ({region_short}) does not "
                            "have VPC Flow Logs enabled. Network traffic "
                            "is not being logged for security monitoring."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Enable VPC Flow Logs on the subnet for network "
                            "traffic visibility. Set an appropriate aggregation "
                            "interval and sampling rate."
                        ),
                    ))

                # Check Private Google Access
                private_google_access = getattr(subnet, "private_ip_google_access", False)
                if not private_google_access:
                    findings.append(Finding(
                        uid=f"gcp-network-no-private-google-access-{subnet.id}",
                        title="Private Google Access not enabled on subnet",
                        description=(
                            f"Subnet '{subnet.name}' in network "
                            f"'{network_name}' ({region_short}) does not "
                            "have Private Google Access enabled. Instances "
                            "without external IPs cannot reach Google APIs."
                        ),
                        severity=Severity.LOW,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Enable Private Google Access to allow instances "
                            "without external IPs to reach Google APIs and "
                            "services through internal routing."
                        ),
                    ))

        return findings
