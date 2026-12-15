"""Azure Network scanner — NSGs, public IPs, VNets, and WAF analysis."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from azure.mgmt.network import NetworkManagementClient
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )

    HAS_AZURE_NETWORK = True
except ImportError:
    HAS_AZURE_NETWORK = False

# Ports considered sensitive for inbound access from the internet
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    445: "SMB",
    23: "Telnet",
    135: "RPC",
    139: "NetBIOS",
    1521: "Oracle DB",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
}

# Source prefixes that mean "anywhere"
OPEN_SOURCES = {"*", "0.0.0.0/0", "internet", "any", "::/0"}


class NetworkScanner:
    """Scans Azure network resources for security misconfigurations."""

    def __init__(self) -> None:
        self._client: NetworkManagementClient | None = None
        self._subscription_id: str = ""

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all network security scans and return findings."""
        if not HAS_AZURE_NETWORK:
            logger.error(
                "azure-mgmt-network SDK not installed. "
                "Install with: pip install azure-mgmt-network"
            )
            return []

        self._subscription_id = subscription_id
        self._client = NetworkManagementClient(credential, subscription_id)

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_nsgs())
        except ClientAuthenticationError:
            logger.error("Authentication failed for NSG scan")
        except HttpResponseError as exc:
            logger.error("API error scanning NSGs: %s", exc.message)

        try:
            findings.extend(self.scan_public_ips())
        except ClientAuthenticationError:
            logger.error("Authentication failed for public IP scan")
        except HttpResponseError as exc:
            logger.error("API error scanning public IPs: %s", exc.message)

        try:
            findings.extend(self.scan_vnets())
        except ClientAuthenticationError:
            logger.error("Authentication failed for VNet scan")
        except HttpResponseError as exc:
            logger.error("API error scanning VNets: %s", exc.message)

        try:
            findings.extend(self.scan_waf())
        except ClientAuthenticationError:
            logger.error("Authentication failed for WAF scan")
        except HttpResponseError as exc:
            logger.error("API error scanning WAF: %s", exc.message)

        return findings

    # ------------------------------------------------------------------
    # Network Security Groups
    # ------------------------------------------------------------------

    def scan_nsgs(self) -> list[Finding]:
        """List all NSGs and check inbound rules for permissive access."""
        assert self._client is not None

        findings: list[Finding] = []

        for nsg in self._client.network_security_groups.list_all():
            resource_group = _resource_group_from_id(nsg.id)
            resource = CloudResource(
                resource_id=nsg.id,
                resource_type="azure.network.network_security_group",
                name=nsg.name,
                region=nsg.location,
                metadata={
                    "resource_group": resource_group,
                    "subnets": [s.id for s in (nsg.subnets or [])],
                    "nics": [n.id for n in (nsg.network_interfaces or [])],
                },
            )

            # Combine default and custom security rules
            all_rules = list(nsg.security_rules or [])
            all_rules.extend(nsg.default_security_rules or [])

            for rule in all_rules:
                # Only check inbound allow rules
                if (
                    rule.direction
                    and _enum_value(rule.direction).lower() == "inbound"
                    and rule.access
                    and _enum_value(rule.access).lower() == "allow"
                ):
                    source_prefixes = _collect_sources(rule)

                    # Check if any source is open to the internet
                    is_open = any(
                        src.strip().lower() in OPEN_SOURCES
                        for src in source_prefixes
                    )
                    if not is_open:
                        continue

                    # Determine which sensitive ports are exposed
                    exposed_ports = _get_exposed_sensitive_ports(rule)

                    if exposed_ports:
                        port_desc = ", ".join(
                            f"{port} ({SENSITIVE_PORTS.get(port, 'unknown')})"
                            for port in sorted(exposed_ports)
                        )
                        findings.append(
                            Finding(
                                finding_id=f"azure-network-nsg-open-port-{nsg.name}-{rule.name}",
                                title=f"NSG '{nsg.name}' allows inbound from internet on sensitive ports",
                                description=(
                                    f"NSG rule '{rule.name}' in NSG '{nsg.name}' "
                                    f"(resource group '{resource_group}') allows inbound "
                                    f"traffic from the internet on sensitive ports: "
                                    f"{port_desc}. Priority: {rule.priority}."
                                ),
                                severity=Severity.CRITICAL,
                                resource=resource,
                                recommendation=(
                                    "Restrict the source address prefix to specific IP "
                                    "ranges. Use Azure Bastion for SSH/RDP access. "
                                    "Never expose database ports to the internet."
                                ),
                            )
                        )
                    elif _rule_allows_all_ports(rule):
                        # Rule allows all ports from internet
                        findings.append(
                            Finding(
                                finding_id=f"azure-network-nsg-allow-all-{nsg.name}-{rule.name}",
                                title=f"NSG '{nsg.name}' allows all inbound ports from internet",
                                description=(
                                    f"NSG rule '{rule.name}' in NSG '{nsg.name}' "
                                    f"(resource group '{resource_group}') allows ALL "
                                    f"inbound traffic from the internet. "
                                    f"Priority: {rule.priority}."
                                ),
                                severity=Severity.CRITICAL,
                                resource=resource,
                                recommendation=(
                                    "Remove or restrict this rule immediately. Allow "
                                    "only specific ports from known IP ranges."
                                ),
                            )
                        )

        return findings

    # ------------------------------------------------------------------
    # Public IP addresses
    # ------------------------------------------------------------------

    def scan_public_ips(self) -> list[Finding]:
        """List all public IPs and check for unassociated or exposed ones."""
        assert self._client is not None

        findings: list[Finding] = []

        for pip in self._client.public_ip_addresses.list_all():
            resource_group = _resource_group_from_id(pip.id)
            resource = CloudResource(
                resource_id=pip.id,
                resource_type="azure.network.public_ip_address",
                name=pip.name,
                region=pip.location,
                metadata={
                    "resource_group": resource_group,
                    "ip_address": pip.ip_address,
                    "allocation_method": (
                        _enum_value(pip.public_ip_allocation_method)
                        if pip.public_ip_allocation_method
                        else None
                    ),
                    "sku": pip.sku.name if pip.sku else None,
                },
            )

            # Check if public IP is unassociated
            if pip.ip_configuration is None:
                findings.append(
                    Finding(
                        finding_id=f"azure-network-unassociated-pip-{pip.name}",
                        title=f"Public IP '{pip.name}' is not associated with any resource",
                        description=(
                            f"Public IP address '{pip.name}' ({pip.ip_address or 'dynamic'}) "
                            f"in resource group '{resource_group}' is not associated with "
                            "any network interface, load balancer, or gateway. "
                            "Unassociated public IPs incur costs and may indicate "
                            "orphaned resources."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Delete unassociated public IP addresses if no longer needed "
                            "to reduce costs and attack surface."
                        ),
                    )
                )

            # Check for Basic SKU (no zone redundancy, no NSG requirement)
            if pip.sku and _enum_value(pip.sku.name).lower() == "basic":
                findings.append(
                    Finding(
                        finding_id=f"azure-network-basic-sku-pip-{pip.name}",
                        title=f"Public IP '{pip.name}' uses Basic SKU",
                        description=(
                            f"Public IP address '{pip.name}' in resource group "
                            f"'{resource_group}' uses the Basic SKU. Basic SKU public "
                            "IPs are open by default and do not require an NSG. "
                            "Standard SKU public IPs are secure by default."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Migrate to Standard SKU public IP addresses, which are "
                            "secure by default and require explicit NSG rules."
                        ),
                    )
                )

            # Check DDoS protection
            if pip.ddos_settings is None or (
                pip.ddos_settings
                and pip.ddos_settings.protection_mode
                and _enum_value(pip.ddos_settings.protection_mode).lower()
                != "enabled"
            ):
                findings.append(
                    Finding(
                        finding_id=f"azure-network-no-ddos-pip-{pip.name}",
                        title=f"Public IP '{pip.name}' lacks DDoS protection",
                        description=(
                            f"Public IP address '{pip.name}' in resource group "
                            f"'{resource_group}' does not have Azure DDoS Protection "
                            "Standard enabled."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Enable Azure DDoS Protection Standard on the VNet "
                            "associated with this public IP, or enable IP-specific "
                            "DDoS protection."
                        ),
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Virtual Networks
    # ------------------------------------------------------------------

    def scan_vnets(self) -> list[Finding]:
        """List all VNets and check peering and service endpoint config."""
        assert self._client is not None

        findings: list[Finding] = []

        for vnet in self._client.virtual_networks.list_all():
            resource_group = _resource_group_from_id(vnet.id)
            resource = CloudResource(
                resource_id=vnet.id,
                resource_type="azure.network.virtual_network",
                name=vnet.name,
                region=vnet.location,
                metadata={
                    "resource_group": resource_group,
                    "address_space": (
                        vnet.address_space.address_prefixes
                        if vnet.address_space
                        else []
                    ),
                },
            )

            # Check DDoS protection plan
            if not vnet.enable_ddos_protection:
                findings.append(
                    Finding(
                        finding_id=f"azure-network-vnet-no-ddos-{vnet.name}",
                        title=f"VNet '{vnet.name}' does not have DDoS protection enabled",
                        description=(
                            f"Virtual Network '{vnet.name}' in resource group "
                            f"'{resource_group}' does not have Azure DDoS Protection "
                            "Standard enabled. This leaves resources within the VNet "
                            "vulnerable to volumetric attacks."
                        ),
                        severity=Severity.MEDIUM,
                        resource=resource,
                        recommendation=(
                            "Enable Azure DDoS Protection Standard on the virtual network "
                            "to protect against DDoS attacks."
                        ),
                    )
                )

            # Check subnets for missing service endpoints
            recommended_service_endpoints = {
                "Microsoft.Sql",
                "Microsoft.Storage",
                "Microsoft.KeyVault",
                "Microsoft.AzureActiveDirectory",
            }

            if vnet.subnets:
                for subnet in vnet.subnets:
                    configured_endpoints = set()
                    if subnet.service_endpoints:
                        for ep in subnet.service_endpoints:
                            if ep.service:
                                configured_endpoints.add(ep.service)

                    missing = recommended_service_endpoints - configured_endpoints
                    if missing and subnet.name and subnet.name.lower() != "gatewaysubnet":
                        findings.append(
                            Finding(
                                finding_id=f"azure-network-vnet-missing-endpoints-{vnet.name}-{subnet.name}",
                                title=f"Subnet '{subnet.name}' in VNet '{vnet.name}' missing service endpoints",
                                description=(
                                    f"Subnet '{subnet.name}' in VNet '{vnet.name}' "
                                    f"(resource group '{resource_group}') is missing "
                                    f"service endpoints for: {', '.join(sorted(missing))}. "
                                    "Service endpoints route traffic over the Azure backbone "
                                    "and restrict PaaS resource access to the VNet."
                                ),
                                severity=Severity.LOW,
                                resource=resource,
                                recommendation=(
                                    "Enable service endpoints for Azure services used by "
                                    "resources in this subnet."
                                ),
                            )
                        )

            # Check VNet peering — allow_gateway_transit / allow_forwarded_traffic
            if vnet.virtual_network_peerings:
                for peering in vnet.virtual_network_peerings:
                    if peering.allow_forwarded_traffic and peering.allow_gateway_transit:
                        findings.append(
                            Finding(
                                finding_id=f"azure-network-vnet-peering-permissive-{vnet.name}-{peering.name}",
                                title=f"VNet peering '{peering.name}' on '{vnet.name}' allows forwarded traffic and gateway transit",
                                description=(
                                    f"VNet peering '{peering.name}' on VNet '{vnet.name}' "
                                    f"(resource group '{resource_group}') allows both "
                                    "forwarded traffic and gateway transit. This may "
                                    "expose resources to traffic from networks outside "
                                    "the direct peering."
                                ),
                                severity=Severity.LOW,
                                resource=resource,
                                recommendation=(
                                    "Review peering settings. Disable gateway transit "
                                    "and forwarded traffic unless specifically required "
                                    "by the network architecture."
                                ),
                            )
                        )

        return findings

    # ------------------------------------------------------------------
    # Web Application Firewall (Application Gateways)
    # ------------------------------------------------------------------

    def scan_waf(self) -> list[Finding]:
        """Check application gateways for WAF configuration."""
        assert self._client is not None

        findings: list[Finding] = []

        for gw in self._client.application_gateways.list_all():
            resource_group = _resource_group_from_id(gw.id)
            resource = CloudResource(
                resource_id=gw.id,
                resource_type="azure.network.application_gateway",
                name=gw.name,
                region=gw.location,
                metadata={
                    "resource_group": resource_group,
                    "sku_tier": gw.sku.tier if gw.sku else None,
                },
            )

            # Check if WAF is enabled
            has_waf = False
            waf_in_prevention = False

            if gw.sku and gw.sku.tier:
                tier = _enum_value(gw.sku.tier).lower()
                if "waf" in tier:
                    has_waf = True

            if not has_waf:
                findings.append(
                    Finding(
                        finding_id=f"azure-network-appgw-no-waf-{gw.name}",
                        title=f"Application Gateway '{gw.name}' does not have WAF enabled",
                        description=(
                            f"Application Gateway '{gw.name}' in resource group "
                            f"'{resource_group}' is not using the WAF_v2 (or WAF) "
                            "SKU tier. Web applications behind this gateway are not "
                            "protected by Azure Web Application Firewall."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Upgrade the Application Gateway to WAF_v2 tier and enable "
                            "the WAF policy in Prevention mode with OWASP 3.2+ ruleset."
                        ),
                    )
                )
            else:
                # WAF is present — check if it's in Prevention mode
                if gw.web_application_firewall_configuration:
                    waf_config = gw.web_application_firewall_configuration
                    if waf_config.enabled:
                        firewall_mode = _enum_value(waf_config.firewall_mode).lower() if waf_config.firewall_mode else ""
                        if firewall_mode == "prevention":
                            waf_in_prevention = True
                        else:
                            findings.append(
                                Finding(
                                    finding_id=f"azure-network-appgw-waf-detection-{gw.name}",
                                    title=f"Application Gateway '{gw.name}' WAF is in Detection mode",
                                    description=(
                                        f"Application Gateway '{gw.name}' in resource group "
                                        f"'{resource_group}' has WAF enabled but in Detection "
                                        "mode. Malicious requests are logged but not blocked."
                                    ),
                                    severity=Severity.MEDIUM,
                                    resource=resource,
                                    recommendation=(
                                        "Switch the WAF to Prevention mode to actively "
                                        "block malicious requests."
                                    ),
                                )
                            )

                        # Check disabled rule groups
                        if waf_config.disabled_rule_groups:
                            disabled_groups = [
                                drg.rule_group_name
                                for drg in waf_config.disabled_rule_groups
                                if drg.rule_group_name
                            ]
                            if disabled_groups:
                                findings.append(
                                    Finding(
                                        finding_id=f"azure-network-appgw-waf-disabled-rules-{gw.name}",
                                        title=f"Application Gateway '{gw.name}' WAF has disabled rule groups",
                                        description=(
                                            f"Application Gateway '{gw.name}' in resource group "
                                            f"'{resource_group}' has the following WAF rule groups "
                                            f"disabled: {', '.join(disabled_groups)}. Disabled "
                                            "rules reduce WAF protection coverage."
                                        ),
                                        severity=Severity.MEDIUM,
                                        resource=resource,
                                        recommendation=(
                                            "Review disabled rule groups and re-enable them "
                                            "if possible. Use per-rule exclusions instead of "
                                            "disabling entire groups."
                                        ),
                                    )
                                )
                    else:
                        findings.append(
                            Finding(
                                finding_id=f"azure-network-appgw-waf-disabled-{gw.name}",
                                title=f"Application Gateway '{gw.name}' WAF is configured but disabled",
                                description=(
                                    f"Application Gateway '{gw.name}' in resource group "
                                    f"'{resource_group}' has WAF SKU but the WAF is disabled "
                                    "in its configuration."
                                ),
                                severity=Severity.HIGH,
                                resource=resource,
                                recommendation=(
                                    "Enable the WAF configuration and set it to Prevention mode."
                                ),
                            )
                        )

        return findings


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------


def _enum_value(val: Any) -> str:
    """Extract string from an Azure SDK enum or return str(val)."""
    if hasattr(val, "value"):
        return str(val.value)
    return str(val) if val is not None else ""


def _resource_group_from_id(resource_id: str) -> str:
    """Extract the resource group name from an Azure resource ID."""
    parts = resource_id.split("/")
    try:
        idx = [p.lower() for p in parts].index("resourcegroups")
        return parts[idx + 1]
    except (ValueError, IndexError):
        return ""


def _collect_sources(rule: Any) -> list[str]:
    """Collect all source address prefixes from an NSG rule."""
    sources: list[str] = []
    if rule.source_address_prefix:
        sources.append(rule.source_address_prefix)
    if rule.source_address_prefixes:
        sources.extend(rule.source_address_prefixes)
    return sources


def _parse_port_range(port_range: str) -> set[int]:
    """Parse a port range string like '22', '80-443', or '*' into port numbers."""
    port_range = port_range.strip()
    if port_range == "*":
        return set(SENSITIVE_PORTS.keys())
    if "-" in port_range:
        try:
            low, high = port_range.split("-", 1)
            low_int, high_int = int(low), int(high)
            return {p for p in SENSITIVE_PORTS if low_int <= p <= high_int}
        except ValueError:
            return set()
    try:
        port = int(port_range)
        return {port} if port in SENSITIVE_PORTS else set()
    except ValueError:
        return set()


def _get_exposed_sensitive_ports(rule: Any) -> set[int]:
    """Determine which sensitive ports an NSG rule exposes."""
    ports: set[int] = set()

    # Single destination port range
    if rule.destination_port_range:
        ports.update(_parse_port_range(rule.destination_port_range))

    # Multiple destination port ranges
    if rule.destination_port_ranges:
        for port_range in rule.destination_port_ranges:
            ports.update(_parse_port_range(port_range))

    return ports


def _rule_allows_all_ports(rule: Any) -> bool:
    """Check if an NSG rule allows all destination ports."""
    if rule.destination_port_range == "*":
        return True
    if rule.destination_port_ranges and "*" in rule.destination_port_ranges:
        return True
    return False
