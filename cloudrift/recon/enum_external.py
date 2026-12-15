"""External cloud enumeration module - no credentials required.

Discovers cloud resources through passive and semi-passive techniques:
bucket enumeration, subdomain discovery, DNS recon, and takeover detection.
"""

from __future__ import annotations

import logging
import socket
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

# Fingerprint strings indicating a dangling/claimable resource
TAKEOVER_FINGERPRINTS: dict[str, list[str]] = {
    "s3": [
        "NoSuchBucket",
        "The specified bucket does not exist",
    ],
    "heroku": [
        "No such app",
        "no-such-app",
        "herokucdn.com/error-pages/no-such-app.html",
    ],
    "github": [
        "There isn't a GitHub Pages site here.",
        "For root URLs (like http://example.com/) you must provide an index.html file",
    ],
    "azure": [
        "404 Web Site not found",
        "The resource you are looking for has been removed",
    ],
    "shopify": [
        "Sorry, this shop is currently unavailable.",
    ],
    "fastly": [
        "Fastly error: unknown domain:",
    ],
    "pantheon": [
        "404 error unknown site!",
        "The gods are wise",
    ],
    "tumblr": [
        "Whatever you were looking for doesn't currently exist at this address.",
    ],
    "wordpress": [
        "Do you want to register",
    ],
    "teamwork": [
        "Oops - We didn't find your site.",
    ],
    "helpjuice": [
        "We could not find what you're looking for.",
    ],
    "helpscout": [
        "No settings were found for this company:",
    ],
    "ghost": [
        "The thing you were looking for is no longer here",
    ],
    "tilda": [
        "Please renew your subscription",
    ],
    "surge": [
        "project not found",
    ],
    "bitbucket": [
        "Repository not found",
    ],
    "zendesk": [
        "Help Center Closed",
    ],
}

# CNAME patterns that indicate a service is potentially claimable
CLAIMABLE_CNAME_PATTERNS: list[str] = [
    ".s3.amazonaws.com",
    ".s3-website",
    ".herokuapp.com",
    ".herokudns.com",
    ".github.io",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".trafficmanager.net",
    ".blob.core.windows.net",
    ".shopifycloud.com",
    ".fastly.net",
    ".pantheonsite.io",
    ".domains.tumblr.com",
    ".wordpress.com",
    ".teamwork.com",
    ".helpjuice.com",
    ".helpscoutdocs.com",
    ".ghost.io",
    ".tilda.ws",
    ".surge.sh",
    ".bitbucket.io",
    ".zendesk.com",
]


class ExternalEnumerator:
    """Discovers cloud resources via external enumeration (no credentials).

    Performs bucket enumeration across AWS S3, GCP Storage, and Azure Blob;
    subdomain discovery via certificate transparency logs; DNS recon for
    cloud provider identification; and subdomain takeover detection.
    """

    DEFAULT_PATTERNS: list[str] = [
        "{company}",
        "{company}-backup",
        "{company}-dev",
        "{company}-staging",
        "{company}-logs",
        "{company}-assets",
        "{company}-data",
        "{company}-media",
        "{company}-static",
        "{company}-uploads",
        "{company}-images",
        "{company}-archive",
        "{company}-internal",
        "{company}-test",
        "{company}-prod",
        "{company}-private",
        "{company}-public",
        "{company}-web",
        "{company}-api",
        "{company}-cdn",
        "{company}-config",
        "{company}-db",
        "{company}-docs",
        "{company}-infra",
        "{company}-ops",
        "{company}-sec",
        "{company}-temp",
        "{company}-reports",
        "dev-{company}",
        "staging-{company}",
        "prod-{company}",
        "{company}app",
        "{company}data",
    ]

    def __init__(self, target: str, wordlist: Path | None = None) -> None:
        self.target = target
        self.wordlist = wordlist
        self._custom_patterns: list[str] = []

        if wordlist and wordlist.exists():
            self._custom_patterns = [
                line.strip()
                for line in wordlist.read_text().splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        self._client = httpx.Client(
            timeout=10.0,
            follow_redirects=False,
            headers={"User-Agent": "Mozilla/5.0 (compatible; CloudScanner/1.0)"},
        )

    def _get_patterns(self, company: str) -> list[str]:
        """Generate bucket/resource name candidates from patterns."""
        patterns = self._custom_patterns if self._custom_patterns else self.DEFAULT_PATTERNS
        return [p.format(company=company) for p in patterns]

    def enumerate_s3_buckets(self, company: str) -> list[dict]:
        """Enumerate AWS S3 buckets by checking pattern-generated names.

        Checks https://{bucket}.s3.amazonaws.com via HEAD request:
        - 200: bucket exists and is publicly accessible
        - 403: bucket exists but is private
        - 404: bucket does not exist
        """
        results: list[dict] = []
        candidates = self._get_patterns(company)

        for bucket in candidates:
            url = f"https://{bucket}.s3.amazonaws.com"
            try:
                resp = self._client.head(url)
                if resp.status_code == 200:
                    results.append({
                        "bucket": bucket,
                        "provider": "aws",
                        "url": url,
                        "status": "public",
                        "status_code": 200,
                    })
                    logger.info("S3 bucket found (public): %s", bucket)
                elif resp.status_code == 403:
                    results.append({
                        "bucket": bucket,
                        "provider": "aws",
                        "url": url,
                        "status": "exists-private",
                        "status_code": 403,
                    })
                    logger.info("S3 bucket found (private): %s", bucket)
                # 404 = not found, skip
            except httpx.HTTPError as exc:
                logger.debug("S3 check failed for %s: %s", bucket, exc)

        return results

    def enumerate_gcs_buckets(self, company: str) -> list[dict]:
        """Enumerate Google Cloud Storage buckets.

        Checks https://storage.googleapis.com/{bucket} via HEAD request.
        """
        results: list[dict] = []
        candidates = self._get_patterns(company)

        for bucket in candidates:
            url = f"https://storage.googleapis.com/{bucket}"
            try:
                resp = self._client.head(url)
                if resp.status_code == 200:
                    results.append({
                        "bucket": bucket,
                        "provider": "gcp",
                        "url": url,
                        "status": "public",
                        "status_code": 200,
                    })
                    logger.info("GCS bucket found (public): %s", bucket)
                elif resp.status_code == 403:
                    results.append({
                        "bucket": bucket,
                        "provider": "gcp",
                        "url": url,
                        "status": "exists-private",
                        "status_code": 403,
                    })
                    logger.info("GCS bucket found (private): %s", bucket)
            except httpx.HTTPError as exc:
                logger.debug("GCS check failed for %s: %s", bucket, exc)

        return results

    def enumerate_azure_blobs(self, company: str) -> list[dict]:
        """Enumerate Azure Blob Storage containers.

        Checks https://{company}.blob.core.windows.net via HEAD request.
        """
        results: list[dict] = []
        candidates = self._get_patterns(company)

        for name in candidates:
            url = f"https://{name}.blob.core.windows.net"
            try:
                resp = self._client.head(url)
                if resp.status_code == 200:
                    results.append({
                        "account": name,
                        "provider": "azure",
                        "url": url,
                        "status": "public",
                        "status_code": 200,
                    })
                    logger.info("Azure blob account found (public): %s", name)
                elif resp.status_code == 403:
                    results.append({
                        "account": name,
                        "provider": "azure",
                        "url": url,
                        "status": "exists-private",
                        "status_code": 403,
                    })
                    logger.info("Azure blob account found (private): %s", name)
                elif resp.status_code == 400:
                    # Azure returns 400 for existing accounts with no container
                    results.append({
                        "account": name,
                        "provider": "azure",
                        "url": url,
                        "status": "exists-no-container",
                        "status_code": 400,
                    })
            except httpx.HTTPError as exc:
                logger.debug("Azure check failed for %s: %s", name, exc)

        return results

    def enumerate_subdomains(self, domain: str) -> list[dict]:
        """Discover subdomains via certificate transparency logs (crt.sh).

        Queries https://crt.sh/?q=%.{domain}&output=json and extracts
        unique subdomain names from certificate entries.
        """
        results: list[dict] = []
        url = f"https://crt.sh/?q=%.{domain}&output=json"

        try:
            resp = self._client.get(url, timeout=30.0)
            if resp.status_code != 200:
                logger.warning("crt.sh returned status %d for %s", resp.status_code, domain)
                return results

            entries = resp.json()
            seen: set[str] = set()

            for entry in entries:
                name_value = entry.get("name_value", "")
                # crt.sh can return multiple names separated by newlines
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    # Skip wildcard entries and already-seen names
                    if name.startswith("*."):
                        name = name[2:]
                    if name and name not in seen and name.endswith(f".{domain}"):
                        seen.add(name)
                        results.append({
                            "subdomain": name,
                            "source": "crt.sh",
                            "issuer": entry.get("issuer_name", ""),
                            "not_before": entry.get("not_before", ""),
                            "not_after": entry.get("not_after", ""),
                        })

            logger.info("Found %d unique subdomains for %s", len(results), domain)

        except httpx.HTTPError as exc:
            logger.error("crt.sh query failed for %s: %s", domain, exc)
        except (ValueError, KeyError) as exc:
            logger.error("Failed to parse crt.sh response for %s: %s", domain, exc)

        return results

    def check_subdomain_takeover(self, subdomains: list[str]) -> list[dict]:
        """Check subdomains for potential takeover vulnerabilities.

        Resolves CNAME records and checks if the target is a claimable
        service. If the CNAME points to a known service and the service
        returns a fingerprint string indicating the resource is unclaimed,
        the subdomain is flagged as vulnerable.
        """
        results: list[dict] = []

        for subdomain in subdomains:
            try:
                # Resolve CNAME
                cname = self._resolve_cname(subdomain)
                if not cname:
                    continue

                # Check if CNAME points to a claimable service
                service = self._identify_claimable_service(cname)
                if not service:
                    continue

                # Check the response body for fingerprint strings
                vulnerable = False
                fingerprints_matched: list[str] = []
                try:
                    resp = self._client.get(
                        f"https://{subdomain}",
                        timeout=10.0,
                        follow_redirects=True,
                    )
                    body = resp.text

                    for fp in TAKEOVER_FINGERPRINTS.get(service, []):
                        if fp in body:
                            vulnerable = True
                            fingerprints_matched.append(fp)

                except httpx.HTTPError:
                    # Connection failure to a claimable CNAME is also a signal
                    vulnerable = True
                    fingerprints_matched.append("connection_failed")

                if vulnerable:
                    results.append({
                        "subdomain": subdomain,
                        "cname": cname,
                        "service": service,
                        "vulnerable": True,
                        "fingerprints": fingerprints_matched,
                        "severity": "HIGH",
                    })
                    logger.warning(
                        "Potential subdomain takeover: %s -> %s (%s)",
                        subdomain, cname, service,
                    )
                else:
                    results.append({
                        "subdomain": subdomain,
                        "cname": cname,
                        "service": service,
                        "vulnerable": False,
                        "fingerprints": [],
                        "severity": "INFO",
                    })

            except Exception as exc:
                logger.debug("Takeover check failed for %s: %s", subdomain, exc)

        return results

    def dns_recon(self, domain: str) -> list[dict]:
        """Perform DNS reconnaissance to identify cloud provider usage.

        Checks common subdomains and resolves their CNAME records to
        identify cloud provider patterns (AWS, Azure, GCP, etc.).
        """
        cloud_cname_patterns: dict[str, str] = {
            ".amazonaws.com": "AWS",
            ".cloudfront.net": "AWS CloudFront",
            ".elb.amazonaws.com": "AWS ELB",
            ".s3.amazonaws.com": "AWS S3",
            ".s3-website": "AWS S3 Website",
            ".azurewebsites.net": "Azure App Service",
            ".blob.core.windows.net": "Azure Blob Storage",
            ".azure-api.net": "Azure API Management",
            ".trafficmanager.net": "Azure Traffic Manager",
            ".cloudapp.azure.com": "Azure Cloud App",
            ".azureedge.net": "Azure CDN",
            ".appspot.com": "GCP App Engine",
            ".run.app": "GCP Cloud Run",
            ".cloudfunctions.net": "GCP Cloud Functions",
            ".storage.googleapis.com": "GCP Cloud Storage",
        }

        common_prefixes = [
            "", "www", "api", "app", "mail", "cdn", "static", "assets",
            "media", "docs", "dev", "staging", "prod", "admin", "portal",
            "dashboard", "login", "auth", "sso", "vpn", "git", "ci",
            "jenkins", "grafana", "monitor", "status", "blog",
        ]

        results: list[dict] = []
        seen_cnames: set[str] = set()

        for prefix in common_prefixes:
            fqdn = f"{prefix}.{domain}" if prefix else domain
            cname = self._resolve_cname(fqdn)
            if not cname or cname in seen_cnames:
                continue

            seen_cnames.add(cname)

            for pattern, provider in cloud_cname_patterns.items():
                if pattern in cname.lower():
                    results.append({
                        "subdomain": fqdn,
                        "cname": cname,
                        "provider": provider,
                        "pattern": pattern,
                    })
                    logger.info(
                        "Cloud DNS record found: %s -> %s (%s)",
                        fqdn, cname, provider,
                    )
                    break

        return results

    def run_all(self, company: str, domain: str | None = None) -> dict:
        """Run all enumeration techniques and return consolidated results.

        Args:
            company: Company name for bucket/resource enumeration.
            domain: Optional domain for subdomain and DNS recon.

        Returns:
            Dictionary with keys for each enumeration type and their results.
        """
        results: dict = {
            "target": self.target,
            "company": company,
            "s3_buckets": [],
            "gcs_buckets": [],
            "azure_blobs": [],
            "subdomains": [],
            "takeover_candidates": [],
            "dns_records": [],
        }

        logger.info("Starting external enumeration for company=%s", company)

        results["s3_buckets"] = self.enumerate_s3_buckets(company)
        results["gcs_buckets"] = self.enumerate_gcs_buckets(company)
        results["azure_blobs"] = self.enumerate_azure_blobs(company)

        if domain:
            results["subdomains"] = self.enumerate_subdomains(domain)

            subdomain_names = [s["subdomain"] for s in results["subdomains"]]
            if subdomain_names:
                results["takeover_candidates"] = self.check_subdomain_takeover(
                    subdomain_names
                )

            results["dns_records"] = self.dns_recon(domain)

        # Summary counts
        results["summary"] = {
            "total_s3_buckets": len(results["s3_buckets"]),
            "total_gcs_buckets": len(results["gcs_buckets"]),
            "total_azure_blobs": len(results["azure_blobs"]),
            "total_subdomains": len(results["subdomains"]),
            "takeover_vulnerable": sum(
                1 for t in results["takeover_candidates"] if t.get("vulnerable")
            ),
            "cloud_dns_records": len(results["dns_records"]),
        }

        logger.info("External enumeration complete: %s", results["summary"])
        return results

    @staticmethod
    def _resolve_cname(hostname: str) -> str | None:
        """Resolve a hostname's CNAME record."""
        try:
            result = socket.getaddrinfo(hostname, None)
            # Try to get canonical name from the result
            if result:
                canonical = result[0][3]  # canonname field
                if canonical and canonical != hostname:
                    return canonical

            # Fallback: try socket.getfqdn
            fqdn = socket.getfqdn(hostname)
            if fqdn and fqdn != hostname:
                return fqdn
        except (socket.gaierror, socket.herror, OSError):
            pass
        return None

    @staticmethod
    def _identify_claimable_service(cname: str) -> str | None:
        """Identify if a CNAME target is a claimable service."""
        cname_lower = cname.lower()
        for pattern in CLAIMABLE_CNAME_PATTERNS:
            if pattern in cname_lower:
                # Map pattern to service key used in TAKEOVER_FINGERPRINTS
                if "s3" in pattern:
                    return "s3"
                elif "heroku" in pattern:
                    return "heroku"
                elif "github" in pattern:
                    return "github"
                elif "azure" in pattern or "cloudapp" in pattern or "trafficmanager" in pattern:
                    return "azure"
                elif "shopify" in pattern:
                    return "shopify"
                elif "fastly" in pattern:
                    return "fastly"
                elif "pantheon" in pattern:
                    return "pantheon"
                elif "tumblr" in pattern:
                    return "tumblr"
                elif "wordpress" in pattern:
                    return "wordpress"
                elif "teamwork" in pattern:
                    return "teamwork"
                elif "helpjuice" in pattern:
                    return "helpjuice"
                elif "helpscout" in pattern:
                    return "helpscout"
                elif "ghost" in pattern:
                    return "ghost"
                elif "tilda" in pattern:
                    return "tilda"
                elif "surge" in pattern:
                    return "surge"
                elif "bitbucket" in pattern:
                    return "bitbucket"
                elif "zendesk" in pattern:
                    return "zendesk"
        return None
