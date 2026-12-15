"""EC2 security scanner — instances, security groups, EBS volumes, AMIs."""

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

# Ports that should never be open to 0.0.0.0/0
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    1434: "MSSQL Browser",
    27017: "MongoDB",
    27018: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    5601: "Kibana",
    11211: "Memcached",
    445: "SMB",
    135: "RPC",
    139: "NetBIOS",
    23: "Telnet",
    21: "FTP",
    25: "SMTP",
    1521: "Oracle DB",
    2049: "NFS",
    5900: "VNC",
    8080: "HTTP Proxy",
    8443: "HTTPS Alt",
}


class EC2Scanner:
    """Scans EC2 resources for security misconfigurations."""

    SERVICE = "ec2"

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
        findings.extend(self.scan_security_groups())
        findings.extend(self.scan_instances())
        findings.extend(self.scan_ebs_volumes())
        findings.extend(self.scan_amis())
        return findings

    # ------------------------------------------------------------------
    # Security Groups
    # ------------------------------------------------------------------

    def scan_security_groups(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", sg_id)
                vpc_id = sg.get("VpcId", "")
                resource = self._resource("security_group", sg_id, sg_name)

                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort", 0)
                    to_port = perm.get("ToPort", 65535)
                    protocol = perm.get("IpProtocol", "-1")

                    cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
                    cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]

                    open_to_world = "0.0.0.0/0" in cidrs or "::/0" in cidrs
                    if not open_to_world:
                        continue

                    # All traffic (protocol -1)
                    if protocol == "-1":
                        findings.append(Finding(
                            id=f"ec2-sg-all-traffic-open-{sg_id}",
                            title=f"Security group '{sg_name}' ({sg_id}) allows all inbound traffic from the internet",
                            severity=Severity.CRITICAL,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Security group {sg_id} in VPC {vpc_id} allows all protocols/ports "
                                "from 0.0.0.0/0 or ::/0. This effectively disables network filtering."
                            ),
                            impact="All services on associated instances are exposed to the internet.",
                            remediation="Restrict inbound rules to required ports and source IPs only.",
                        ))
                        continue

                    # Check each sensitive port
                    for port, svc_name in SENSITIVE_PORTS.items():
                        if from_port <= port <= to_port:
                            severity = Severity.CRITICAL if port in (22, 3389) else Severity.HIGH
                            findings.append(Finding(
                                id=f"ec2-sg-{svc_name.lower().replace(' ', '-')}-open-{sg_id}-{port}",
                                title=f"Security group '{sg_name}' ({sg_id}) allows {svc_name} (port {port}) from the internet",
                                severity=severity,
                                provider="aws",
                                service=self.SERVICE,
                                resource=resource,
                                description=(
                                    f"Security group {sg_id} allows inbound {svc_name} traffic on port "
                                    f"{port} from 0.0.0.0/0 or ::/0."
                                ),
                                impact=f"{svc_name} service is exposed to brute-force and exploitation from the internet.",
                                remediation=f"Restrict {svc_name} access to known IP ranges or use a bastion/VPN.",
                            ))

        return findings

    # ------------------------------------------------------------------
    # Instances
    # ------------------------------------------------------------------

    def scan_instances(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_id = instance["InstanceId"]
                    state = instance.get("State", {}).get("Name", "unknown")
                    if state == "terminated":
                        continue

                    # Try to get Name tag
                    name = instance_id
                    for tag in instance.get("Tags", []):
                        if tag["Key"] == "Name":
                            name = tag["Value"]
                            break

                    resource = self._resource("instance", instance_id, name)

                    # IMDSv1 check
                    metadata_opts = instance.get("MetadataOptions", {})
                    http_tokens = metadata_opts.get("HttpTokens", "optional")
                    if http_tokens != "required":
                        findings.append(Finding(
                            id=f"ec2-imdsv1-{instance_id}",
                            title=f"Instance '{instance_id}' allows IMDSv1 (instance metadata without tokens)",
                            severity=Severity.HIGH,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Instance {instance_id} has HttpTokens set to '{http_tokens}'. "
                                "IMDSv1 is vulnerable to SSRF-based credential theft."
                            ),
                            impact="SSRF vulnerabilities can be exploited to steal instance credentials via IMDSv1.",
                            remediation="Require IMDSv2 by setting HttpTokens to 'required'.",
                        ))

                    # Public IP check
                    public_ip = instance.get("PublicIpAddress")
                    if public_ip:
                        findings.append(Finding(
                            id=f"ec2-public-ip-{instance_id}",
                            title=f"Instance '{instance_id}' has a public IP address ({public_ip})",
                            severity=Severity.MEDIUM,
                            provider="aws",
                            service=self.SERVICE,
                            resource=resource,
                            description=(
                                f"Instance {instance_id} is assigned public IP {public_ip}. "
                                "Direct internet exposure increases attack surface."
                            ),
                            impact="Instance is directly reachable from the internet, increasing attack surface.",
                            remediation="Use private subnets with NAT gateways or load balancers.",
                        ))

                    # Unencrypted EBS root volume
                    for bdm in instance.get("BlockDeviceMappings", []):
                        ebs = bdm.get("Ebs", {})
                        volume_id = ebs.get("VolumeId", "")
                        if volume_id:
                            try:
                                vols = self._client.describe_volumes(VolumeIds=[volume_id])
                                for vol in vols.get("Volumes", []):
                                    if not vol.get("Encrypted", False):
                                        vol_resource = self._resource("volume", volume_id, volume_id)
                                        findings.append(Finding(
                                            id=f"ec2-unencrypted-ebs-{volume_id}",
                                            title=f"EBS volume '{volume_id}' attached to '{instance_id}' is not encrypted",
                                            severity=Severity.HIGH,
                                            provider="aws",
                                            service=self.SERVICE,
                                            resource=vol_resource,
                                            description=(
                                                f"EBS volume {volume_id} is not encrypted. "
                                                "Data at rest should be encrypted."
                                            ),
                                            impact="Data on the volume is exposed if the underlying storage is compromised.",
                                            remediation="Enable EBS encryption by default or encrypt individual volumes.",
                                        ))
                            except botocore.exceptions.ClientError as exc:
                                logger.debug("Could not describe volume %s: %s", volume_id, exc)

        return findings

    # ------------------------------------------------------------------
    # EBS Volumes (standalone)
    # ------------------------------------------------------------------

    def scan_ebs_volumes(self) -> list[Finding]:
        findings: list[Finding] = []
        paginator = self._client.get_paginator("describe_volumes")
        for page in paginator.paginate():
            for vol in page["Volumes"]:
                volume_id = vol["VolumeId"]
                if not vol.get("Encrypted", False):
                    resource = self._resource("volume", volume_id, volume_id)
                    findings.append(Finding(
                        id=f"ec2-ebs-unencrypted-{volume_id}",
                        title=f"EBS volume '{volume_id}' is not encrypted",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=f"EBS volume {volume_id} does not have encryption enabled.",
                        impact="Unencrypted volumes expose data if storage media is physically compromised.",
                        remediation="Enable default EBS encryption for the region or encrypt this volume.",
                    ))
        return findings

    # ------------------------------------------------------------------
    # AMIs
    # ------------------------------------------------------------------

    def scan_amis(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            images = self._client.describe_images(Owners=["self"])["Images"]
            for img in images:
                image_id = img["ImageId"]
                image_name = img.get("Name", image_id)
                is_public = img.get("Public", False)
                if is_public:
                    resource = self._resource("ami", image_id, image_name)
                    findings.append(Finding(
                        id=f"ec2-public-ami-{image_id}",
                        title=f"AMI '{image_id}' is publicly shared",
                        severity=Severity.HIGH,
                        provider="aws",
                        service=self.SERVICE,
                        resource=resource,
                        description=(
                            f"AMI {image_id} ({image_name}) is publicly accessible. "
                            "Public AMIs may leak sensitive configurations or data."
                        ),
                        impact="Attackers can launch instances from the AMI to extract embedded secrets or configurations.",
                        remediation="Make the AMI private unless intentional public sharing is required.",
                    ))
        except botocore.exceptions.ClientError as exc:
            logger.error("Failed to describe images: %s", exc)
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
