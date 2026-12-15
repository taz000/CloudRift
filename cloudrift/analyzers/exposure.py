"""Public Exposure Analyzer — identifies internet-facing cloud resources.

Categorizes exposed resources by type (storage, compute, database, API,
Kubernetes) and assigns risk scores based on service sensitivity and
protection level.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)


class ExposureType(str, Enum):
    """How a resource is exposed to the internet."""

    PUBLIC_IP = "public_ip"
    DNS = "dns"
    URL = "url"
    OPEN_PORT = "open_port"
    PUBLIC_ACL = "public_acl"
    ANONYMOUS_ACCESS = "anonymous_access"


class ServiceCategory(str, Enum):
    """High-level category of an exposed service."""

    STORAGE = "storage"
    COMPUTE = "compute"
    DATABASE = "database"
    API = "api"
    KUBERNETES = "kubernetes"
    NETWORK = "network"
    SERVERLESS = "serverless"


# Base risk weights per service category — higher means more sensitive
_CATEGORY_BASE_RISK: dict[ServiceCategory, int] = {
    ServiceCategory.DATABASE: 9,
    ServiceCategory.KUBERNETES: 8,
    ServiceCategory.STORAGE: 7,
    ServiceCategory.COMPUTE: 6,
    ServiceCategory.API: 5,
    ServiceCategory.SERVERLESS: 5,
    ServiceCategory.NETWORK: 4,
}

# Protection-level adjustments (subtracted from base risk)
_PROTECTION_ADJUSTMENTS: dict[str, int] = {
    "none": 0,
    "authentication": -2,
    "encryption_in_transit": -1,
    "waf": -1,
    "network_acl": -1,
    "private_link": -3,
    "vpn": -3,
}


@dataclass
class ExposedResource:
    """A single internet-facing resource with risk metadata."""

    resource_id: str
    resource_type: str
    resource_name: str
    provider: str
    region: str
    exposure_type: ExposureType
    exposure_detail: str  # IP address, DNS name, URL, etc.
    service_category: ServiceCategory
    risk_score: int  # 1–10
    protections: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class ExposureAnalyzer:
    """Identifies and risk-scores internet-facing cloud resources.

    Works from an existing list of :class:`Finding` objects produced by
    provider scanners, or directly against cloud APIs for per-provider
    enumeration.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    # ------------------------------------------------------------------
    # Primary entry point — findings-based
    # ------------------------------------------------------------------

    def analyze(
        self,
        findings: list[Finding],
        provider: str,
    ) -> list[dict[str, Any]]:
        """Analyze findings to extract and score internet-facing resources.

        Args:
            findings: List of :class:`Finding` objects from a provider scan.
            provider: One of ``aws``, ``azure``, ``gcp``.

        Returns:
            List of dicts, each describing an exposed resource with keys:
            *resource*, *exposure_type*, *risk_score*, *service_category*,
            and *recommendations*.
        """
        provider = provider.lower().strip()
        exposed: list[dict[str, Any]] = []

        # Group findings by resource
        resource_findings: dict[str, list[Finding]] = {}
        for f in findings:
            rid = getattr(f, "resource_id", None) or getattr(f, "resource", {}).get("id", "unknown")
            resource_findings.setdefault(rid, []).append(f)

        for rid, rfindings in resource_findings.items():
            exposure_info = self._classify_exposure(rfindings, provider)
            if exposure_info:
                exposed.append(exposure_info)

        # Sort by risk descending
        exposed.sort(key=lambda e: e.get("risk_score", 0), reverse=True)
        return exposed

    def _classify_exposure(
        self, findings: list[Finding], provider: str
    ) -> Optional[dict[str, Any]]:
        """Determine whether a set of findings for one resource indicates public exposure."""
        exposure_keywords = {
            "public",
            "internet-facing",
            "open",
            "0.0.0.0/0",
            "::/0",
            "anonymous",
            "unauthenticated",
            "world-readable",
            "publicly accessible",
            "exposed",
        }

        is_exposed = False
        exposure_details: list[str] = []
        protections: list[str] = []
        severity_max = Severity.INFO if hasattr(Severity, "INFO") else "info"

        for f in findings:
            title = getattr(f, "title", "")
            description = getattr(f, "description", "")
            evidence = getattr(f, "evidence", "")
            combined = f"{title} {description} {evidence}".lower()

            if any(kw in combined for kw in exposure_keywords):
                is_exposed = True
                exposure_details.append(title)

            # Track protections found
            if any(w in combined for w in ("waf", "web application firewall")):
                protections.append("waf")
            if any(w in combined for w in ("tls", "ssl", "https", "encryption in transit")):
                protections.append("encryption_in_transit")
            if any(w in combined for w in ("authentication", "auth required")):
                protections.append("authentication")

            f_sev = getattr(f, "severity", None)
            if f_sev and hasattr(f_sev, "value"):
                severity_max = f_sev

        if not is_exposed:
            return None

        # Infer service category and exposure type
        first = findings[0]
        resource_type = getattr(first, "resource_type", "") or ""
        resource_id = getattr(first, "resource_id", "") or ""
        resource_name = getattr(first, "resource_name", resource_id) or resource_id

        category = self._infer_category(resource_type, provider)
        exposure_type = self._infer_exposure_type(exposure_details, resource_type)
        risk_score = self._calculate_risk_score(category, protections)

        recommendations = self._generate_recommendations(category, exposure_type, protections, provider)

        return {
            "resource_id": resource_id,
            "resource_type": resource_type,
            "resource_name": resource_name,
            "provider": provider,
            "exposure_type": exposure_type.value,
            "exposure_detail": "; ".join(exposure_details),
            "service_category": category.value,
            "risk_score": risk_score,
            "protections": list(set(protections)),
            "recommendations": recommendations,
        }

    # ------------------------------------------------------------------
    # Provider-specific enumeration
    # ------------------------------------------------------------------

    def enumerate_aws_public_resources(self, session: Any) -> list[dict[str, Any]]:
        """Directly enumerate public resources in an AWS account.

        Checks S3 buckets, EC2 instances, RDS instances, ELBs, Lambda
        function URLs, and EKS clusters.

        Args:
            session: A ``boto3.Session``.

        Returns:
            List of exposed resource dicts.
        """
        exposed: list[dict[str, Any]] = []

        # --- S3 public buckets ---
        try:
            s3 = session.client("s3")
            buckets = s3.list_buckets().get("Buckets", [])
            for bucket in buckets:
                name = bucket["Name"]
                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    for grant in acl.get("Grants", []):
                        grantee = grant.get("Grantee", {})
                        uri = grantee.get("URI", "")
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            exposed.append(self._build_exposure_dict(
                                resource_id=f"arn:aws:s3:::{name}",
                                resource_type="s3:bucket",
                                resource_name=name,
                                provider="aws",
                                region="global",
                                exposure_type=ExposureType.PUBLIC_ACL,
                                exposure_detail=f"Bucket ACL grants access to {uri.split('/')[-1]}",
                                category=ServiceCategory.STORAGE,
                                protections=[],
                            ))
                            break
                except Exception:
                    pass

                # Check bucket policy for public access
                try:
                    policy_status = s3.get_bucket_policy_status(Bucket=name)
                    if policy_status.get("PolicyStatus", {}).get("IsPublic", False):
                        exposed.append(self._build_exposure_dict(
                            resource_id=f"arn:aws:s3:::{name}",
                            resource_type="s3:bucket",
                            resource_name=name,
                            provider="aws",
                            region="global",
                            exposure_type=ExposureType.PUBLIC_ACL,
                            exposure_detail="Bucket policy allows public access",
                            category=ServiceCategory.STORAGE,
                            protections=[],
                        ))
                except Exception:
                    pass
        except Exception as exc:
            self.logger.warning("S3 enumeration failed: %s", exc)

        # --- EC2 instances with public IPs ---
        try:
            ec2 = session.client("ec2")
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page.get("Reservations", []):
                    for inst in reservation.get("Instances", []):
                        public_ip = inst.get("PublicIpAddress")
                        public_dns = inst.get("PublicDnsName")
                        if public_ip:
                            inst_id = inst["InstanceId"]
                            name_tag = ""
                            for tag in inst.get("Tags", []):
                                if tag["Key"] == "Name":
                                    name_tag = tag["Value"]
                                    break
                            exposed.append(self._build_exposure_dict(
                                resource_id=inst_id,
                                resource_type="ec2:instance",
                                resource_name=name_tag or inst_id,
                                provider="aws",
                                region=inst.get("Placement", {}).get("AvailabilityZone", ""),
                                exposure_type=ExposureType.PUBLIC_IP,
                                exposure_detail=f"Public IP: {public_ip}, DNS: {public_dns or 'N/A'}",
                                category=ServiceCategory.COMPUTE,
                                protections=[],
                            ))
        except Exception as exc:
            self.logger.warning("EC2 enumeration failed: %s", exc)

        # --- RDS public instances ---
        try:
            rds = session.client("rds")
            paginator = rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                for db in page.get("DBInstances", []):
                    if db.get("PubliclyAccessible", False):
                        endpoint = db.get("Endpoint", {})
                        exposed.append(self._build_exposure_dict(
                            resource_id=db["DBInstanceArn"],
                            resource_type="rds:instance",
                            resource_name=db["DBInstanceIdentifier"],
                            provider="aws",
                            region=db.get("AvailabilityZone", ""),
                            exposure_type=ExposureType.DNS,
                            exposure_detail=f"Endpoint: {endpoint.get('Address', 'N/A')}:{endpoint.get('Port', 'N/A')}",
                            category=ServiceCategory.DATABASE,
                            protections=["encryption_in_transit"] if db.get("StorageEncrypted") else [],
                        ))
        except Exception as exc:
            self.logger.warning("RDS enumeration failed: %s", exc)

        # --- ELBv2 internet-facing load balancers ---
        try:
            elbv2 = session.client("elbv2")
            paginator = elbv2.get_paginator("describe_load_balancers")
            for page in paginator.paginate():
                for lb in page.get("LoadBalancers", []):
                    if lb.get("Scheme") == "internet-facing":
                        exposed.append(self._build_exposure_dict(
                            resource_id=lb["LoadBalancerArn"],
                            resource_type="elbv2:loadbalancer",
                            resource_name=lb["LoadBalancerName"],
                            provider="aws",
                            region=lb.get("AvailabilityZones", [{}])[0].get("ZoneName", ""),
                            exposure_type=ExposureType.DNS,
                            exposure_detail=f"DNS: {lb.get('DNSName', 'N/A')}",
                            category=ServiceCategory.NETWORK,
                            protections=[],
                        ))
        except Exception as exc:
            self.logger.warning("ELBv2 enumeration failed: %s", exc)

        # --- Lambda function URLs ---
        try:
            lam = session.client("lambda")
            paginator = lam.get_paginator("list_functions")
            for page in paginator.paginate():
                for fn in page.get("Functions", []):
                    fn_name = fn["FunctionName"]
                    try:
                        url_config = lam.get_function_url_config(FunctionName=fn_name)
                        auth_type = url_config.get("AuthType", "")
                        fn_url = url_config.get("FunctionUrl", "")
                        if auth_type == "NONE":
                            exposed.append(self._build_exposure_dict(
                                resource_id=fn["FunctionArn"],
                                resource_type="lambda:function",
                                resource_name=fn_name,
                                provider="aws",
                                region="",
                                exposure_type=ExposureType.URL,
                                exposure_detail=f"Function URL (no auth): {fn_url}",
                                category=ServiceCategory.SERVERLESS,
                                protections=[],
                            ))
                    except Exception:
                        # Function has no URL config — expected
                        pass
        except Exception as exc:
            self.logger.warning("Lambda URL enumeration failed: %s", exc)

        # --- EKS public clusters ---
        try:
            eks = session.client("eks")
            clusters = eks.list_clusters().get("clusters", [])
            for cluster_name in clusters:
                cluster = eks.describe_cluster(name=cluster_name).get("cluster", {})
                endpoint_config = cluster.get("resourcesVpcConfig", {})
                if endpoint_config.get("endpointPublicAccess", False):
                    exposed.append(self._build_exposure_dict(
                        resource_id=cluster.get("arn", cluster_name),
                        resource_type="eks:cluster",
                        resource_name=cluster_name,
                        provider="aws",
                        region="",
                        exposure_type=ExposureType.URL,
                        exposure_detail=f"Endpoint: {cluster.get('endpoint', 'N/A')}",
                        category=ServiceCategory.KUBERNETES,
                        protections=["authentication"] if endpoint_config.get("publicAccessCidrs") != ["0.0.0.0/0"] else [],
                    ))
        except Exception as exc:
            self.logger.warning("EKS enumeration failed: %s", exc)

        return exposed

    def enumerate_azure_public_resources(
        self, credential: Any, subscription_id: str
    ) -> list[dict[str, Any]]:
        """Directly enumerate public resources in an Azure subscription.

        Args:
            credential: An ``azure.identity`` credential.
            subscription_id: Azure subscription ID.

        Returns:
            List of exposed resource dicts.
        """
        exposed: list[dict[str, Any]] = []

        try:
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.storage import StorageManagementClient
            from azure.mgmt.sql import SqlManagementClient
            from azure.mgmt.containerservice import ContainerServiceClient

            # --- Public IPs ---
            try:
                net_client = NetworkManagementClient(credential, subscription_id)
                for pip in net_client.public_ip_addresses.list_all():
                    if pip.ip_address:
                        exposed.append(self._build_exposure_dict(
                            resource_id=pip.id,
                            resource_type="network:publicip",
                            resource_name=pip.name,
                            provider="azure",
                            region=pip.location or "",
                            exposure_type=ExposureType.PUBLIC_IP,
                            exposure_detail=f"IP: {pip.ip_address}, FQDN: {getattr(pip.dns_settings, 'fqdn', 'N/A') if pip.dns_settings else 'N/A'}",
                            category=ServiceCategory.NETWORK,
                            protections=[],
                        ))
            except Exception as exc:
                self.logger.warning("Azure Public IP enumeration failed: %s", exc)

            # --- Storage accounts with public blob access ---
            try:
                storage_client = StorageManagementClient(credential, subscription_id)
                for account in storage_client.storage_accounts.list():
                    allow_blob = getattr(account, "allow_blob_public_access", None)
                    if allow_blob:
                        exposed.append(self._build_exposure_dict(
                            resource_id=account.id,
                            resource_type="storage:account",
                            resource_name=account.name,
                            provider="azure",
                            region=account.location or "",
                            exposure_type=ExposureType.ANONYMOUS_ACCESS,
                            exposure_detail=f"Blob public access enabled on {account.name}.blob.core.windows.net",
                            category=ServiceCategory.STORAGE,
                            protections=["encryption_in_transit"] if getattr(account, "enable_https_traffic_only", False) else [],
                        ))
            except Exception as exc:
                self.logger.warning("Azure Storage enumeration failed: %s", exc)

            # --- SQL servers with public endpoint ---
            try:
                sql_client = SqlManagementClient(credential, subscription_id)
                for server in sql_client.servers.list():
                    if getattr(server, "public_network_access", "") == "Enabled":
                        exposed.append(self._build_exposure_dict(
                            resource_id=server.id,
                            resource_type="sql:server",
                            resource_name=server.name,
                            provider="azure",
                            region=server.location or "",
                            exposure_type=ExposureType.DNS,
                            exposure_detail=f"FQDN: {server.fully_qualified_domain_name}",
                            category=ServiceCategory.DATABASE,
                            protections=["encryption_in_transit"],
                        ))
            except Exception as exc:
                self.logger.warning("Azure SQL enumeration failed: %s", exc)

            # --- AKS clusters with public API server ---
            try:
                aks_client = ContainerServiceClient(credential, subscription_id)
                for cluster in aks_client.managed_clusters.list():
                    api_profile = getattr(cluster, "api_server_access_profile", None)
                    if not api_profile or not getattr(api_profile, "enable_private_cluster", False):
                        exposed.append(self._build_exposure_dict(
                            resource_id=cluster.id,
                            resource_type="aks:cluster",
                            resource_name=cluster.name,
                            provider="azure",
                            region=cluster.location or "",
                            exposure_type=ExposureType.URL,
                            exposure_detail=f"FQDN: {cluster.fqdn or 'N/A'}",
                            category=ServiceCategory.KUBERNETES,
                            protections=["authentication"],
                        ))
            except Exception as exc:
                self.logger.warning("Azure AKS enumeration failed: %s", exc)

        except ImportError:
            self.logger.error("Azure SDK not installed")

        return exposed

    def enumerate_gcp_public_resources(
        self, project_id: str, credentials: Any
    ) -> list[dict[str, Any]]:
        """Directly enumerate public resources in a GCP project.

        Args:
            project_id: GCP project ID.
            credentials: ``google.auth.credentials.Credentials``.

        Returns:
            List of exposed resource dicts.
        """
        exposed: list[dict[str, Any]] = []

        try:
            from googleapiclient.discovery import build as gcp_build

            # --- Compute instances with external IPs ---
            try:
                compute = gcp_build("compute", "v1", credentials=credentials)
                result = compute.instances().aggregatedList(project=project_id).execute()
                for zone, instances_scoped in result.get("items", {}).items():
                    for inst in instances_scoped.get("instances", []):
                        for iface in inst.get("networkInterfaces", []):
                            for access_config in iface.get("accessConfigs", []):
                                ext_ip = access_config.get("natIP")
                                if ext_ip:
                                    exposed.append(self._build_exposure_dict(
                                        resource_id=inst.get("selfLink", inst["name"]),
                                        resource_type="compute:instance",
                                        resource_name=inst["name"],
                                        provider="gcp",
                                        region=zone.replace("zones/", ""),
                                        exposure_type=ExposureType.PUBLIC_IP,
                                        exposure_detail=f"External IP: {ext_ip}",
                                        category=ServiceCategory.COMPUTE,
                                        protections=[],
                                    ))
            except Exception as exc:
                self.logger.warning("GCP Compute enumeration failed: %s", exc)

            # --- Cloud Storage public buckets ---
            try:
                storage = gcp_build("storage", "v1", credentials=credentials)
                buckets = storage.buckets().list(project=project_id).execute()
                for bucket in buckets.get("items", []):
                    bucket_name = bucket["name"]
                    try:
                        iam_policy = storage.buckets().getIamPolicy(bucket=bucket_name).execute()
                        for binding in iam_policy.get("bindings", []):
                            members = binding.get("members", [])
                            if "allUsers" in members or "allAuthenticatedUsers" in members:
                                exposed.append(self._build_exposure_dict(
                                    resource_id=f"gs://{bucket_name}",
                                    resource_type="storage:bucket",
                                    resource_name=bucket_name,
                                    provider="gcp",
                                    region=bucket.get("location", ""),
                                    exposure_type=ExposureType.ANONYMOUS_ACCESS,
                                    exposure_detail=f"Bucket {bucket_name} grants {binding['role']} to public",
                                    category=ServiceCategory.STORAGE,
                                    protections=[],
                                ))
                                break
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("GCP Storage enumeration failed: %s", exc)

            # --- Cloud SQL public instances ---
            try:
                sqladmin = gcp_build("sqladmin", "v1beta4", credentials=credentials)
                instances = sqladmin.instances().list(project=project_id).execute()
                for inst in instances.get("items", []):
                    settings = inst.get("settings", {})
                    ip_config = settings.get("ipConfiguration", {})
                    if ip_config.get("ipv4Enabled", False):
                        # Check for 0.0.0.0/0 in authorized networks
                        auth_nets = ip_config.get("authorizedNetworks", [])
                        wide_open = any(n.get("value") == "0.0.0.0/0" for n in auth_nets)
                        ip_addresses = inst.get("ipAddresses", [])
                        public_ip = next(
                            (ip["ipAddress"] for ip in ip_addresses if ip.get("type") == "PRIMARY"),
                            "N/A",
                        )
                        if wide_open or public_ip != "N/A":
                            exposed.append(self._build_exposure_dict(
                                resource_id=inst.get("selfLink", inst["name"]),
                                resource_type="cloudsql:instance",
                                resource_name=inst["name"],
                                provider="gcp",
                                region=inst.get("region", ""),
                                exposure_type=ExposureType.PUBLIC_IP,
                                exposure_detail=f"Public IP: {public_ip}, Wide open: {wide_open}",
                                category=ServiceCategory.DATABASE,
                                protections=["encryption_in_transit"] if ip_config.get("requireSsl") else [],
                            ))
            except Exception as exc:
                self.logger.warning("GCP Cloud SQL enumeration failed: %s", exc)

            # --- GKE public clusters ---
            try:
                container = gcp_build("container", "v1", credentials=credentials)
                clusters_resp = container.projects().locations().clusters().list(
                    parent=f"projects/{project_id}/locations/-"
                ).execute()
                for cluster in clusters_resp.get("clusters", []):
                    private_config = cluster.get("privateClusterConfig", {})
                    if not private_config.get("enablePrivateEndpoint", False):
                        exposed.append(self._build_exposure_dict(
                            resource_id=cluster.get("selfLink", cluster["name"]),
                            resource_type="gke:cluster",
                            resource_name=cluster["name"],
                            provider="gcp",
                            region=cluster.get("location", ""),
                            exposure_type=ExposureType.URL,
                            exposure_detail=f"Endpoint: {cluster.get('endpoint', 'N/A')}",
                            category=ServiceCategory.KUBERNETES,
                            protections=["authentication"],
                        ))
            except Exception as exc:
                self.logger.warning("GCP GKE enumeration failed: %s", exc)

            # --- Cloud Functions with public invoker ---
            try:
                functions_svc = gcp_build("cloudfunctions", "v1", credentials=credentials)
                funcs = functions_svc.projects().locations().functions().list(
                    parent=f"projects/{project_id}/locations/-"
                ).execute()
                for fn in funcs.get("functions", []):
                    fn_name = fn["name"]
                    try:
                        policy = functions_svc.projects().locations().functions().getIamPolicy(
                            resource=fn_name
                        ).execute()
                        for binding in policy.get("bindings", []):
                            if binding.get("role") == "roles/cloudfunctions.invoker":
                                if "allUsers" in binding.get("members", []):
                                    exposed.append(self._build_exposure_dict(
                                        resource_id=fn_name,
                                        resource_type="cloudfunctions:function",
                                        resource_name=fn_name.split("/")[-1],
                                        provider="gcp",
                                        region=fn.get("name", "").split("/locations/")[1].split("/")[0] if "/locations/" in fn.get("name", "") else "",
                                        exposure_type=ExposureType.URL,
                                        exposure_detail=f"HTTP trigger: {fn.get('httpsTrigger', {}).get('url', 'N/A')}",
                                        category=ServiceCategory.SERVERLESS,
                                        protections=[],
                                    ))
                    except Exception:
                        pass
            except Exception as exc:
                self.logger.warning("GCP Cloud Functions enumeration failed: %s", exc)

        except ImportError:
            self.logger.error("Google Cloud SDK not installed")

        return exposed

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _infer_category(resource_type: str, provider: str) -> ServiceCategory:
        """Infer service category from resource type string."""
        rt = resource_type.lower()
        storage_tokens = ("s3", "bucket", "storage", "blob", "gcs")
        db_tokens = ("rds", "sql", "dynamo", "database", "cosmos", "spanner", "firestore", "redis", "elasticache")
        compute_tokens = ("ec2", "instance", "vm", "compute")
        api_tokens = ("lambda", "function", "api", "gateway", "apigw", "endpoint")
        k8s_tokens = ("eks", "aks", "gke", "kubernetes", "k8s", "cluster")
        serverless_tokens = ("lambda", "function", "cloud_function", "cloud_run")

        if any(t in rt for t in k8s_tokens):
            return ServiceCategory.KUBERNETES
        if any(t in rt for t in db_tokens):
            return ServiceCategory.DATABASE
        if any(t in rt for t in storage_tokens):
            return ServiceCategory.STORAGE
        if any(t in rt for t in serverless_tokens):
            return ServiceCategory.SERVERLESS
        if any(t in rt for t in compute_tokens):
            return ServiceCategory.COMPUTE
        if any(t in rt for t in api_tokens):
            return ServiceCategory.API
        return ServiceCategory.NETWORK

    @staticmethod
    def _infer_exposure_type(
        details: list[str], resource_type: str
    ) -> ExposureType:
        """Infer the exposure mechanism from finding details."""
        combined = " ".join(details).lower()
        if "0.0.0.0" in combined or "public ip" in combined:
            return ExposureType.PUBLIC_IP
        if "dns" in combined or "fqdn" in combined:
            return ExposureType.DNS
        if "url" in combined or "http" in combined:
            return ExposureType.URL
        if "acl" in combined or "policy" in combined:
            return ExposureType.PUBLIC_ACL
        if "anonymous" in combined or "allusers" in combined:
            return ExposureType.ANONYMOUS_ACCESS
        if "port" in combined:
            return ExposureType.OPEN_PORT
        return ExposureType.PUBLIC_IP

    @staticmethod
    def _calculate_risk_score(
        category: ServiceCategory,
        protections: list[str],
    ) -> int:
        """Calculate risk score from 1–10 based on category and protections."""
        base = _CATEGORY_BASE_RISK.get(category, 5)
        adjustment = sum(
            _PROTECTION_ADJUSTMENTS.get(p, 0) for p in set(protections)
        )
        return max(1, min(10, base + adjustment))

    @staticmethod
    def _generate_recommendations(
        category: ServiceCategory,
        exposure_type: ExposureType,
        protections: list[str],
        provider: str,
    ) -> list[str]:
        """Generate actionable recommendations for an exposed resource."""
        recs: list[str] = []

        # Category-specific
        if category == ServiceCategory.STORAGE:
            recs.append("Remove public ACLs and bucket policies granting anonymous access")
            recs.append("Enable server-side encryption with customer-managed keys")
            if provider == "aws":
                recs.append("Enable S3 Block Public Access at the account level")
            elif provider == "azure":
                recs.append("Set allowBlobPublicAccess to false on the storage account")
            elif provider == "gcp":
                recs.append("Remove allUsers/allAuthenticatedUsers from bucket IAM policy")

        elif category == ServiceCategory.DATABASE:
            recs.append("Disable public endpoint access")
            recs.append("Restrict access to private subnets or VPC/VNet only")
            if "encryption_in_transit" not in protections:
                recs.append("Enforce TLS/SSL for all database connections")
            recs.append("Implement database authentication and audit logging")

        elif category == ServiceCategory.COMPUTE:
            recs.append("Remove public IP assignments where not required")
            recs.append("Place instances behind a load balancer or NAT gateway")
            recs.append("Restrict security group / firewall rules to specific CIDRs")

        elif category == ServiceCategory.KUBERNETES:
            recs.append("Enable private cluster endpoint")
            recs.append("Restrict API server access to authorized networks only")
            recs.append("Implement network policies and pod security standards")
            recs.append("Enable audit logging for the API server")

        elif category in (ServiceCategory.API, ServiceCategory.SERVERLESS):
            recs.append("Require authentication (IAM, API key, OAuth) on all endpoints")
            recs.append("Implement rate limiting and request throttling")
            if "waf" not in protections:
                recs.append("Deploy a WAF in front of public-facing APIs")

        # General
        if "encryption_in_transit" not in protections:
            recs.append("Enforce encryption in transit (TLS 1.2+)")
        recs.append("Enable access logging and monitoring")
        recs.append("Review and apply the principle of least privilege")

        return recs

    def _build_exposure_dict(
        self,
        resource_id: str,
        resource_type: str,
        resource_name: str,
        provider: str,
        region: str,
        exposure_type: ExposureType,
        exposure_detail: str,
        category: ServiceCategory,
        protections: list[str],
    ) -> dict[str, Any]:
        """Build a standardized exposure result dict."""
        risk_score = self._calculate_risk_score(category, protections)
        recommendations = self._generate_recommendations(
            category, exposure_type, protections, provider
        )
        return {
            "resource_id": resource_id,
            "resource_type": resource_type,
            "resource_name": resource_name,
            "provider": provider,
            "region": region,
            "exposure_type": exposure_type.value,
            "exposure_detail": exposure_detail,
            "service_category": category.value,
            "risk_score": risk_score,
            "protections": protections,
            "recommendations": recommendations,
        }
