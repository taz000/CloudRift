"""VPC and network security scanner."""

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


class NetworkScanner:
    """Scans VPCs, flow logs, NACLs, and VPC endpoints for security issues."""

    SERVICE = "network"

    def scan(
        self,
        session: boto3.Session,
        region: str = "us-east-1",
        account_id: str = "",
        **kwargs: Any,
    ) -> list[Finding]:
        self._client = session.client("ec2", region_name=region)
        self._account_id = account_id
        self._region = region

        findings: list[Finding] = []
        findings.extend(self.scan_vpcs())
        findings.extend(self.scan_flow_logs())
        findings.extend(self.scan_nacls())
        findings.extend(self.scan_endpoints())
        return findings

    # ------------------------------------------------------------------
    # VPCs
    # ------------------------------------------------------------------

    def scan_vpcs(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            vpcs = self._client.describe_vpcs()["Vpcs"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe VPCs: %s", exc)
            return findings

        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            is_default = vpc.get("IsDefault", False)
            resource = self._resource("vpc", vpc_id, vpc_id)

            if is_default:
                try:
                    instances = self._client.describe_instances(
                        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}],
                        MaxResults=5,
                    )
                    has_instances = any(
                        r["Instances"] for r in instances.get("Reservations", [])
                    )
                except botocore.exceptions.ClientError:
                    has_instances = False

                if has_instances:
                    findings.append(Finding(
                        id=f"network-default-vpc-in-use-{vpc_id}",
                        title=f"Default VPC '{vpc_id}' in {self._region} has running instances",
                        severity=Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"The default VPC {vpc_id} in {self._region} contains EC2 instances. "
                            "Default VPCs have permissive settings (public subnets, internet gateway) "
                            "that may not align with security requirements."
                        ),
                        impact="Workloads inherit overly permissive default network settings.",
                        remediation=(
                            "Migrate workloads to custom VPCs with properly configured "
                            "subnets, route tables, and security groups."
                        ),
                    ))
                else:
                    findings.append(Finding(
                        id=f"network-default-vpc-exists-{vpc_id}",
                        title=f"Default VPC '{vpc_id}' exists in {self._region}",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"The default VPC {vpc_id} exists in {self._region}. "
                            "While no instances were found, the default VPC's permissive "
                            "settings could be accidentally used."
                        ),
                        impact="Resources accidentally launched here inherit permissive defaults.",
                        remediation="Consider deleting unused default VPCs.",
                        compliance=["CIS-4.3"],
                    ))

        return findings

    # ------------------------------------------------------------------
    # Flow Logs
    # ------------------------------------------------------------------

    def scan_flow_logs(self) -> list[Finding]:
        findings: list[Finding] = []

        try:
            vpcs = self._client.describe_vpcs()["Vpcs"]
            flow_logs = self._client.describe_flow_logs(
                Filters=[{"Name": "resource-type", "Values": ["VPC"]}]
            )["FlowLogs"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe flow logs: %s", exc)
            return findings

        vpcs_with_logs = {fl["ResourceId"] for fl in flow_logs}

        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            if vpc_id not in vpcs_with_logs:
                resource = self._resource("vpc", vpc_id, vpc_id)
                findings.append(Finding(
                    id=f"network-no-flow-logs-{vpc_id}",
                    title=f"VPC '{vpc_id}' does not have flow logs enabled",
                    severity=Severity.HIGH,
                    provider="aws",
                    service=self.SERVICE,
                    resource=resource,
                    description=(
                        f"VPC {vpc_id} in {self._region} does not have VPC Flow Logs enabled. "
                        "Without flow logs, network traffic cannot be monitored or investigated."
                    ),
                    impact="Network-level attacks and data exfiltration cannot be detected or investigated.",
                    remediation="Enable VPC Flow Logs (at least REJECT traffic) to CloudWatch or S3.",
                    compliance=["CIS-3.9"],
                ))

        return findings

    # ------------------------------------------------------------------
    # NACLs
    # ------------------------------------------------------------------

    def scan_nacls(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            nacls = self._client.describe_network_acls()["NetworkAcls"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe NACLs: %s", exc)
            return findings

        for nacl in nacls:
            nacl_id = nacl["NetworkAclId"]
            vpc_id = nacl.get("VpcId", "")
            is_default = nacl.get("IsDefault", False)
            resource = self._resource("nacl", nacl_id, nacl_id)

            for entry in nacl.get("Entries", []):
                if entry.get("Egress", False):
                    continue

                rule_number = entry.get("RuleNumber", 0)
                if rule_number == 32767:
                    continue

                action = entry.get("RuleAction", "")
                cidr = entry.get("CidrBlock", "")
                protocol = entry.get("Protocol", "")

                if action == "allow" and cidr == "0.0.0.0/0" and protocol == "-1":
                    findings.append(Finding(
                        id=f"network-nacl-allow-all-{nacl_id}-rule-{rule_number}",
                        title=f"NACL '{nacl_id}' rule {rule_number} allows all inbound traffic from 0.0.0.0/0",
                        severity=Severity.HIGH if not is_default else Severity.MEDIUM,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"Network ACL {nacl_id} (VPC: {vpc_id}, "
                            f"{'default' if is_default else 'custom'}) has an inbound rule "
                            f"(#{rule_number}) that allows all protocols from any source."
                        ),
                        impact="All inbound traffic is permitted at the subnet level, bypassing network-layer filtering.",
                        remediation="Restrict NACL rules to specific ports and CIDR ranges.",
                    ))

                port_range = entry.get("PortRange", {})
                from_port = port_range.get("From", 0)
                to_port = port_range.get("To", 0)
                if action == "allow" and cidr == "0.0.0.0/0":
                    sensitive_ports = {22: "SSH", 3389: "RDP"}
                    for port, name in sensitive_ports.items():
                        if from_port <= port <= to_port:
                            findings.append(Finding(
                                id=f"network-nacl-{name.lower()}-open-{nacl_id}-rule-{rule_number}",
                                title=f"NACL '{nacl_id}' allows {name} (port {port}) from 0.0.0.0/0",
                                severity=Severity.HIGH,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Network ACL {nacl_id} rule #{rule_number} allows inbound "
                                    f"{name} from any source."
                                ),
                                impact=f"{name} traffic from any IP is allowed at the subnet boundary.",
                                remediation=f"Restrict {name} access in NACLs to specific source IPs.",
                            ))

        return findings

    # ------------------------------------------------------------------
    # VPC Endpoints
    # ------------------------------------------------------------------

    def scan_endpoints(self) -> list[Finding]:
        """Check for missing VPC endpoints for common AWS services."""
        findings: list[Finding] = []

        try:
            vpcs = self._client.describe_vpcs()["Vpcs"]
            endpoints = self._client.describe_vpc_endpoints()["VpcEndpoints"]
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe VPC endpoints: %s", exc)
            return findings

        vpc_endpoints: dict[str, set[str]] = {}
        for ep in endpoints:
            vpc_id = ep["VpcId"]
            svc_name = ep.get("ServiceName", "")
            vpc_endpoints.setdefault(vpc_id, set()).add(svc_name)

        recommended_services = {
            f"com.amazonaws.{self._region}.s3": "S3",
            f"com.amazonaws.{self._region}.dynamodb": "DynamoDB",
        }

        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            if vpc.get("IsDefault", False):
                continue

            existing = vpc_endpoints.get(vpc_id, set())
            for svc_fqn, svc_short in recommended_services.items():
                if svc_fqn not in existing:
                    resource = self._resource("vpc", vpc_id, vpc_id)
                    findings.append(Finding(
                        id=f"network-no-endpoint-{vpc_id}-{svc_short.lower()}",
                        title=f"VPC '{vpc_id}' lacks a VPC endpoint for {svc_short}",
                        severity=Severity.LOW,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"VPC {vpc_id} does not have a VPC endpoint for {svc_short} "
                            f"({svc_fqn}). Traffic to {svc_short} traverses the internet "
                            "or NAT gateway instead of staying within the AWS network."
                        ),
                        impact=f"Traffic to {svc_short} leaves the AWS network, increasing latency and exposure.",
                        remediation=f"Create a VPC endpoint for {svc_short} to reduce data transfer costs and improve security.",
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
