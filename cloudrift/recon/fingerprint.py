"""Cloud provider fingerprinting module.

Identifies cloud providers and specific services from HTTP headers, DNS
records, IP ranges, and response body patterns.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Published IP range JSON endpoints for each cloud provider
IP_RANGE_URLS: dict[str, str] = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "azure": "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
}


class CloudFingerprinter:
    """Fingerprints cloud providers from HTTP responses, DNS, and IP ranges.

    Analyzes headers, DNS CNAME chains, response bodies, and IP address
    ownership to determine which cloud provider(s) host a given target.
    """

    # --- Header Patterns ---

    HEADER_PATTERNS: dict[str, list[dict[str, str]]] = {
        "aws": [
            {"header": "x-amz-request-id", "match": "present", "service": None},
            {"header": "x-amz-cf-id", "match": "present", "service": "CloudFront"},
            {"header": "x-amz-cf-pop", "match": "present", "service": "CloudFront"},
            {"header": "x-amz-id-2", "match": "present", "service": "S3"},
            {"header": "x-amz-bucket-region", "match": "present", "service": "S3"},
            {"header": "server", "match": "AmazonS3", "service": "S3"},
            {"header": "server", "match": "CloudFront", "service": "CloudFront"},
            {"header": "x-amz-apigw-id", "match": "present", "service": "API Gateway"},
            {"header": "x-amzn-requestid", "match": "present", "service": "Lambda"},
        ],
        "azure": [
            {"header": "x-ms-request-id", "match": "present", "service": None},
            {"header": "x-azure-ref", "match": "present", "service": "Front Door"},
            {"header": "x-ms-blob-type", "match": "present", "service": "Blob Storage"},
            {"header": "x-ms-version", "match": "present", "service": None},
            {"header": "server", "match": "Microsoft-IIS", "service": "IIS"},
            {"header": "server", "match": "Windows-Azure-Blob", "service": "Blob Storage"},
            {"header": "server", "match": "Windows-Azure-Table", "service": "Table Storage"},
            {"header": "server", "match": "Windows-Azure-Queue", "service": "Queue Storage"},
            {"header": "x-ms-meta-", "match": "prefix", "service": None},
        ],
        "gcp": [
            {"header": "x-guploader-uploadid", "match": "present", "service": "Cloud Storage"},
            {"header": "x-cloud-trace-context", "match": "present", "service": None},
            {"header": "x-goog-generation", "match": "present", "service": "Cloud Storage"},
            {"header": "x-goog-metageneration", "match": "present", "service": "Cloud Storage"},
            {"header": "x-goog-hash", "match": "present", "service": "Cloud Storage"},
            {"header": "server", "match": "GSE", "service": None},
            {"header": "server", "match": "UploadServer", "service": "Cloud Storage"},
            {"header": "server", "match": "Google Frontend", "service": "App Engine"},
            {"header": "via", "match": "google", "service": None},
        ],
    }

    # --- DNS CNAME Patterns ---

    DNS_PATTERNS: dict[str, list[dict[str, str]]] = {
        "aws": [
            {"pattern": ".amazonaws.com", "service": None},
            {"pattern": ".cloudfront.net", "service": "CloudFront"},
            {"pattern": ".elb.amazonaws.com", "service": "ELB"},
            {"pattern": ".s3.amazonaws.com", "service": "S3"},
            {"pattern": ".s3-website", "service": "S3 Website"},
            {"pattern": ".elasticbeanstalk.com", "service": "Elastic Beanstalk"},
            {"pattern": ".awsglobalaccelerator.com", "service": "Global Accelerator"},
        ],
        "azure": [
            {"pattern": ".azurewebsites.net", "service": "App Service"},
            {"pattern": ".blob.core.windows.net", "service": "Blob Storage"},
            {"pattern": ".azure-api.net", "service": "API Management"},
            {"pattern": ".trafficmanager.net", "service": "Traffic Manager"},
            {"pattern": ".cloudapp.azure.com", "service": "Cloud App"},
            {"pattern": ".azureedge.net", "service": "CDN"},
            {"pattern": ".database.windows.net", "service": "SQL Database"},
            {"pattern": ".azurecontainer.io", "service": "Container Instances"},
        ],
        "gcp": [
            {"pattern": ".appspot.com", "service": "App Engine"},
            {"pattern": ".run.app", "service": "Cloud Run"},
            {"pattern": ".cloudfunctions.net", "service": "Cloud Functions"},
            {"pattern": ".storage.googleapis.com", "service": "Cloud Storage"},
            {"pattern": ".firebaseapp.com", "service": "Firebase"},
            {"pattern": ".web.app", "service": "Firebase Hosting"},
            {"pattern": ".firebaseio.com", "service": "Firebase Realtime DB"},
        ],
    }

    # --- Well-known cloud IP CIDR blocks (a subset for quick checks) ---
    # These are representative ranges; a full check should fetch the JSON feeds.

    KNOWN_IP_RANGES: dict[str, list[str]] = {
        "aws": [
            "3.0.0.0/8",
            "13.32.0.0/12",
            "15.177.0.0/16",
            "18.0.0.0/8",
            "35.153.0.0/16",
            "52.0.0.0/8",
            "54.0.0.0/8",
            "99.77.0.0/16",
            "99.78.0.0/16",
            "143.204.0.0/16",
            "204.246.160.0/19",
            "205.251.192.0/18",
        ],
        "azure": [
            "13.64.0.0/11",
            "13.96.0.0/13",
            "13.104.0.0/14",
            "20.0.0.0/8",
            "23.96.0.0/13",
            "40.64.0.0/10",
            "51.104.0.0/15",
            "52.96.0.0/12",
            "65.52.0.0/14",
            "104.40.0.0/13",
            "137.116.0.0/15",
            "168.61.0.0/16",
            "191.232.0.0/13",
        ],
        "gcp": [
            "8.8.4.0/24",
            "8.8.8.0/24",
            "8.34.208.0/20",
            "8.35.192.0/20",
            "23.236.48.0/20",
            "23.251.128.0/19",
            "34.0.0.0/8",
            "35.184.0.0/13",
            "35.192.0.0/11",
            "104.154.0.0/15",
            "104.196.0.0/14",
            "107.167.160.0/19",
            "108.170.192.0/18",
            "130.211.0.0/16",
            "146.148.0.0/17",
            "162.216.148.0/22",
            "162.222.176.0/21",
            "173.194.0.0/16",
            "199.192.112.0/22",
            "199.223.232.0/21",
            "209.85.128.0/17",
        ],
    }

    # --- Body patterns for specific service identification ---

    BODY_PATTERNS: dict[str, list[dict[str, str]]] = {
        "aws": [
            {"pattern": "<Code>NoSuchBucket</Code>", "service": "S3"},
            {"pattern": "<Code>AccessDenied</Code>", "service": "S3"},
            {"pattern": "x-amz-request-id", "service": "S3"},
            {"pattern": "AWSAccessKeyId", "service": "S3"},
            {"pattern": "ERROR: The request could not be satisfied", "service": "CloudFront"},
        ],
        "azure": [
            {"pattern": "BlobNotFound", "service": "Blob Storage"},
            {"pattern": "ContainerNotFound", "service": "Blob Storage"},
            {"pattern": "Microsoft Azure App Service", "service": "App Service"},
            {"pattern": "azure-webapps-deploy", "service": "App Service"},
        ],
        "gcp": [
            {"pattern": "NoSuchKey", "service": "Cloud Storage"},
            {"pattern": "BucketNotFound", "service": "Cloud Storage"},
            {"pattern": "Google Cloud Storage", "service": "Cloud Storage"},
            {"pattern": "Powered by Google App Engine", "service": "App Engine"},
        ],
    }

    def __init__(self) -> None:
        self._client = httpx.Client(
            timeout=10.0,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; CloudScanner/1.0)"},
        )
        self._ip_networks: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        self._build_ip_network_cache()

    def _build_ip_network_cache(self) -> None:
        """Pre-compile known IP ranges into network objects for fast lookup."""
        for provider, cidrs in self.KNOWN_IP_RANGES.items():
            self._ip_networks[provider] = [
                ipaddress.ip_network(cidr, strict=False) for cidr in cidrs
            ]

    def fingerprint_url(self, url: str) -> dict[str, Any]:
        """Fingerprint a URL by analyzing HTTP response headers, body, and DNS.

        Makes an HTTP GET request and examines response headers and body
        for cloud provider indicators. Also performs DNS-based fingerprinting
        on the URL's hostname.

        Returns:
            Dict with provider, service, region, confidence, and evidence.
        """
        result: dict[str, Any] = {
            "url": url,
            "provider": None,
            "service": None,
            "region": None,
            "confidence": 0.0,
            "evidence": [],
        }

        try:
            resp = self._client.get(url)
            headers = dict(resp.headers)
            body = resp.text

            # Check headers
            header_result = self._check_headers(headers)
            if header_result["provider"]:
                result["provider"] = header_result["provider"]
                result["service"] = header_result["service"]
                result["evidence"].extend(header_result["evidence"])

            # Check body patterns
            body_result = self._check_body(body)
            if body_result["provider"]:
                if not result["provider"]:
                    result["provider"] = body_result["provider"]
                result["service"] = result["service"] or body_result["service"]
                result["evidence"].extend(body_result["evidence"])

            # Identify specific service
            service_result = self.identify_service(headers, body)
            if service_result["service"] and not result["service"]:
                result["service"] = service_result["service"]
                result["evidence"].extend(service_result["evidence"])

            # Extract region from headers if available
            result["region"] = self._extract_region(headers)

        except httpx.HTTPError as exc:
            logger.debug("HTTP request failed for %s: %s", url, exc)
            result["evidence"].append(f"HTTP request failed: {exc}")

        # Also check DNS
        try:
            from urllib.parse import urlparse
            hostname = urlparse(url).hostname
            if hostname:
                dns_result = self.fingerprint_domain(hostname)
                if dns_result["provider"]:
                    if not result["provider"]:
                        result["provider"] = dns_result["provider"]
                    result["service"] = result["service"] or dns_result["service"]
                    result["evidence"].extend(dns_result["evidence"])
        except Exception as exc:
            logger.debug("DNS fingerprinting failed for %s: %s", url, exc)

        # Calculate confidence
        result["confidence"] = self._calculate_confidence(result["evidence"])

        return result

    def fingerprint_domain(self, domain: str) -> dict[str, Any]:
        """Fingerprint a domain by examining DNS records and CNAME chains.

        Resolves the domain and checks CNAME records against known cloud
        provider patterns.

        Returns:
            Dict with provider, service, region, confidence, and evidence.
        """
        result: dict[str, Any] = {
            "domain": domain,
            "provider": None,
            "service": None,
            "region": None,
            "confidence": 0.0,
            "evidence": [],
        }

        # Resolve CNAME chain
        cname = self._resolve_cname_chain(domain)
        if cname:
            result["evidence"].append(f"CNAME: {domain} -> {cname}")

            for provider, patterns in self.DNS_PATTERNS.items():
                for entry in patterns:
                    if entry["pattern"] in cname.lower():
                        result["provider"] = provider
                        result["service"] = entry["service"]
                        result["evidence"].append(
                            f"DNS pattern match: {entry['pattern']} ({provider})"
                        )
                        # Try to extract region from CNAME
                        result["region"] = self._extract_region_from_cname(cname)
                        break
                if result["provider"]:
                    break

        # Also try IP-based fingerprinting
        try:
            ip_addr = socket.gethostbyname(domain)
            ip_result = self.fingerprint_ip(ip_addr)
            if ip_result["provider"]:
                if not result["provider"]:
                    result["provider"] = ip_result["provider"]
                result["evidence"].extend(ip_result["evidence"])
        except (socket.gaierror, socket.herror):
            pass

        result["confidence"] = self._calculate_confidence(result["evidence"])
        return result

    def fingerprint_ip(self, ip: str) -> dict[str, Any]:
        """Fingerprint an IP address by checking against known cloud IP ranges.

        Returns:
            Dict with provider, service (None for IP-only), region, confidence,
            and evidence.
        """
        result: dict[str, Any] = {
            "ip": ip,
            "provider": None,
            "service": None,
            "region": None,
            "confidence": 0.0,
            "evidence": [],
        }

        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            result["evidence"].append(f"Invalid IP address: {ip}")
            return result

        for provider, networks in self._ip_networks.items():
            for network in networks:
                if addr in network:
                    result["provider"] = provider
                    result["evidence"].append(
                        f"IP {ip} in {provider} range {network}"
                    )
                    result["confidence"] = 0.7  # IP alone is moderate confidence
                    return result

        result["evidence"].append(f"IP {ip} not in any known cloud range")
        return result

    def identify_service(self, headers: dict, body: str) -> dict[str, Any]:
        """Identify the specific cloud service from headers and body content.

        Goes beyond provider identification to determine the exact service
        (S3, CloudFront, App Service, Cloud Run, etc.).

        Returns:
            Dict with provider, service, and evidence list.
        """
        result: dict[str, Any] = {
            "provider": None,
            "service": None,
            "evidence": [],
        }

        # Normalize header keys to lowercase for matching
        lower_headers = {k.lower(): v for k, v in headers.items()}

        # Check all header patterns for specific service identification
        for provider, patterns in self.HEADER_PATTERNS.items():
            for entry in patterns:
                header_key = entry["header"].lower()

                if entry["match"] == "present":
                    if header_key in lower_headers:
                        result["provider"] = provider
                        if entry["service"]:
                            result["service"] = entry["service"]
                            result["evidence"].append(
                                f"Header '{entry['header']}' indicates {provider} {entry['service']}"
                            )
                        break
                elif entry["match"] == "prefix":
                    for key in lower_headers:
                        if key.startswith(header_key):
                            result["provider"] = provider
                            if entry["service"]:
                                result["service"] = entry["service"]
                            result["evidence"].append(
                                f"Header prefix '{entry['header']}' indicates {provider}"
                            )
                            break
                else:
                    # Exact value match
                    if header_key in lower_headers and entry["match"].lower() in lower_headers[header_key].lower():
                        result["provider"] = provider
                        if entry["service"]:
                            result["service"] = entry["service"]
                            result["evidence"].append(
                                f"Header '{entry['header']}: {lower_headers[header_key]}' "
                                f"indicates {provider} {entry['service']}"
                            )
                        break

        # Check body patterns if no service identified yet
        if not result["service"]:
            for provider, patterns in self.BODY_PATTERNS.items():
                for entry in patterns:
                    if entry["pattern"] in body:
                        result["provider"] = result["provider"] or provider
                        result["service"] = entry["service"]
                        result["evidence"].append(
                            f"Body pattern '{entry['pattern']}' indicates {provider} {entry['service']}"
                        )
                        break
                if result["service"]:
                    break

        return result

    def _check_headers(self, headers: dict) -> dict[str, Any]:
        """Check response headers against known cloud provider patterns."""
        result: dict[str, Any] = {"provider": None, "service": None, "evidence": []}
        lower_headers = {k.lower(): v for k, v in headers.items()}

        for provider, patterns in self.HEADER_PATTERNS.items():
            for entry in patterns:
                header_key = entry["header"].lower()

                matched = False
                if entry["match"] == "present":
                    matched = header_key in lower_headers
                elif entry["match"] == "prefix":
                    matched = any(k.startswith(header_key) for k in lower_headers)
                else:
                    matched = (
                        header_key in lower_headers
                        and entry["match"].lower() in lower_headers[header_key].lower()
                    )

                if matched:
                    result["provider"] = provider
                    if entry["service"]:
                        result["service"] = entry["service"]
                    result["evidence"].append(
                        f"Header match: {entry['header']} -> {provider}"
                        + (f" ({entry['service']})" if entry["service"] else "")
                    )

        return result

    def _check_body(self, body: str) -> dict[str, Any]:
        """Check response body against known cloud provider patterns."""
        result: dict[str, Any] = {"provider": None, "service": None, "evidence": []}

        for provider, patterns in self.BODY_PATTERNS.items():
            for entry in patterns:
                if entry["pattern"] in body:
                    result["provider"] = provider
                    result["service"] = entry["service"]
                    result["evidence"].append(
                        f"Body match: '{entry['pattern']}' -> {provider} {entry['service']}"
                    )
                    return result  # First match wins

        return result

    @staticmethod
    def _extract_region(headers: dict) -> str | None:
        """Extract cloud region from response headers if available."""
        lower_headers = {k.lower(): v for k, v in headers.items()}

        # AWS region from bucket-region header
        if "x-amz-bucket-region" in lower_headers:
            return lower_headers["x-amz-bucket-region"]

        # AWS region from request ID patterns
        # Azure region from x-ms-keyvault-region
        if "x-ms-keyvault-region" in lower_headers:
            return lower_headers["x-ms-keyvault-region"]

        return None

    @staticmethod
    def _extract_region_from_cname(cname: str) -> str | None:
        """Extract region from a CNAME record (e.g., s3.us-east-1.amazonaws.com)."""
        cname_lower = cname.lower()

        # AWS region patterns
        aws_regions = [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
            "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2",
            "ap-south-1", "sa-east-1", "ca-central-1",
            "me-south-1", "af-south-1",
        ]
        for region in aws_regions:
            if region in cname_lower:
                return region

        # Azure region patterns
        azure_regions = [
            "eastus", "eastus2", "westus", "westus2", "westus3",
            "centralus", "northcentralus", "southcentralus",
            "northeurope", "westeurope", "uksouth", "ukwest",
            "eastasia", "southeastasia", "japaneast", "japanwest",
            "australiaeast", "australiasoutheast",
        ]
        for region in azure_regions:
            if region in cname_lower:
                return region

        return None

    @staticmethod
    def _resolve_cname_chain(hostname: str) -> str | None:
        """Resolve the CNAME chain for a hostname."""
        try:
            results = socket.getaddrinfo(hostname, None)
            if results:
                canonical = results[0][3]
                if canonical and canonical != hostname:
                    return canonical
            fqdn = socket.getfqdn(hostname)
            if fqdn and fqdn != hostname:
                return fqdn
        except (socket.gaierror, socket.herror, OSError):
            pass
        return None

    @staticmethod
    def _calculate_confidence(evidence: list[str]) -> float:
        """Calculate a confidence score based on the amount of evidence.

        More evidence signals = higher confidence. Each piece of evidence
        contributes to the score, capped at 1.0.
        """
        if not evidence:
            return 0.0

        # Filter out negative/failure evidence
        positive = [e for e in evidence if "not in" not in e and "failed" not in e]
        if not positive:
            return 0.0

        # Base scoring: each positive signal adds confidence
        score = min(len(positive) * 0.25, 1.0)

        # Bonus for specific indicators
        for item in positive:
            if "Header match" in item or "Header '" in item:
                score = min(score + 0.1, 1.0)
            if "CNAME" in item:
                score = min(score + 0.15, 1.0)
            if "Body match" in item or "Body pattern" in item:
                score = min(score + 0.05, 1.0)

        return round(score, 2)
