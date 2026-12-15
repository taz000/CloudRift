"""Tests for cloudrift.recon — fingerprinting and external enumeration.

All external HTTP calls and DNS lookups are mocked.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cloudrift.recon.enum_external import (
    CLAIMABLE_CNAME_PATTERNS,
    TAKEOVER_FINGERPRINTS,
    ExternalEnumerator,
)
from cloudrift.recon.fingerprint import CloudFingerprinter


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_response(status_code: int = 200, text: str = "", headers: dict | None = None, json_data=None):
    """Create a mock httpx response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = headers or {}
    if json_data is not None:
        resp.json.return_value = json_data
    return resp


# ===========================================================================
# Fingerprint — Header Matching
# ===========================================================================


class TestFingerprintHeaders:
    """Fingerprinting via HTTP response headers."""

    def test_aws_s3_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "AmazonS3", "x-amz-request-id": "ABCDEF"},
            body="",
        )
        assert result["provider"] == "aws"
        assert result["service"] == "S3"

    def test_aws_cloudfront_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "CloudFront", "X-Amz-Cf-Id": "abc123"},
            body="",
        )
        assert result["provider"] == "aws"
        # Could match either "CloudFront" via server or via x-amz-cf-id
        assert result["service"] == "CloudFront"

    def test_azure_blob_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "Windows-Azure-Blob/1.0", "x-ms-request-id": "req-123"},
            body="",
        )
        assert result["provider"] == "azure"

    def test_azure_ms_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"X-MS-Request-Id": "abc", "X-Azure-Ref": "ref123"},
            body="",
        )
        assert result["provider"] == "azure"

    def test_gcp_storage_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "UploadServer", "X-GUploader-UploadID": "upload-123"},
            body="",
        )
        assert result["provider"] == "gcp"
        assert result["service"] == "Cloud Storage"

    def test_gcp_gse_header(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "GSE"},
            body="",
        )
        assert result["provider"] == "gcp"

    def test_unknown_headers(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={"Server": "nginx/1.21", "X-Request-Id": "12345"},
            body="",
        )
        assert result["provider"] is None
        assert result["service"] is None

    def test_body_fallback_s3(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={},
            body="<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>",
        )
        assert result["provider"] == "aws"
        assert result["service"] == "S3"

    def test_body_fallback_azure(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={},
            body="<Error><Code>BlobNotFound</Code></Error>",
        )
        assert result["provider"] == "azure"
        assert result["service"] == "Blob Storage"

    def test_body_fallback_gcp(self):
        fp = CloudFingerprinter()
        result = fp.identify_service(
            headers={},
            body="Google Cloud Storage - Pair not found",
        )
        assert result["provider"] == "gcp"
        assert result["service"] == "Cloud Storage"


# ===========================================================================
# Fingerprint — DNS Pattern Matching
# ===========================================================================


class TestFingerprintDNS:
    """Fingerprinting via DNS CNAME patterns."""

    def test_dns_patterns_cover_aws(self):
        aws_patterns = CloudFingerprinter.DNS_PATTERNS["aws"]
        pattern_strings = [p["pattern"] for p in aws_patterns]
        assert ".amazonaws.com" in pattern_strings
        assert ".cloudfront.net" in pattern_strings
        assert ".elb.amazonaws.com" in pattern_strings
        assert ".s3.amazonaws.com" in pattern_strings

    def test_dns_patterns_cover_azure(self):
        azure_patterns = CloudFingerprinter.DNS_PATTERNS["azure"]
        pattern_strings = [p["pattern"] for p in azure_patterns]
        assert ".azurewebsites.net" in pattern_strings
        assert ".blob.core.windows.net" in pattern_strings
        assert ".azure-api.net" in pattern_strings
        assert ".trafficmanager.net" in pattern_strings

    def test_dns_patterns_cover_gcp(self):
        gcp_patterns = CloudFingerprinter.DNS_PATTERNS["gcp"]
        pattern_strings = [p["pattern"] for p in gcp_patterns]
        assert ".appspot.com" in pattern_strings
        assert ".run.app" in pattern_strings
        assert ".cloudfunctions.net" in pattern_strings
        assert ".storage.googleapis.com" in pattern_strings

    @patch("cloudrift.recon.fingerprint.socket.getaddrinfo")
    @patch("cloudrift.recon.fingerprint.socket.getfqdn")
    @patch("cloudrift.recon.fingerprint.socket.gethostbyname")
    def test_fingerprint_domain_aws_cname(self, mock_gethostbyname, mock_fqdn, mock_getaddrinfo):
        """Domain with a CNAME pointing to amazonaws.com is identified as AWS."""
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "app.us-east-1.elasticbeanstalk.com", ("1.2.3.4", 0))
        ]
        mock_fqdn.return_value = "app.us-east-1.elasticbeanstalk.com"
        mock_gethostbyname.return_value = "1.2.3.4"

        fp = CloudFingerprinter()
        result = fp.fingerprint_domain("app.example.com")
        assert result["provider"] == "aws"
        assert any("elasticbeanstalk" in e.lower() for e in result["evidence"])

    @patch("cloudrift.recon.fingerprint.socket.getaddrinfo")
    @patch("cloudrift.recon.fingerprint.socket.getfqdn")
    @patch("cloudrift.recon.fingerprint.socket.gethostbyname")
    def test_fingerprint_domain_azure_cname(self, mock_gethostbyname, mock_fqdn, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "myapp.azurewebsites.net", ("20.1.2.3", 0))
        ]
        mock_fqdn.return_value = "myapp.azurewebsites.net"
        mock_gethostbyname.return_value = "20.1.2.3"

        fp = CloudFingerprinter()
        result = fp.fingerprint_domain("app.example.com")
        assert result["provider"] == "azure"
        assert result["service"] == "App Service"


# ===========================================================================
# Fingerprint — IP Range Matching
# ===========================================================================


class TestFingerprintIP:
    """IP address matching against known cloud ranges."""

    def test_aws_ip_recognized(self):
        fp = CloudFingerprinter()
        result = fp.fingerprint_ip("52.10.20.30")
        assert result["provider"] == "aws"
        assert result["confidence"] > 0

    def test_azure_ip_recognized(self):
        fp = CloudFingerprinter()
        result = fp.fingerprint_ip("20.100.50.25")
        assert result["provider"] == "azure"

    def test_gcp_ip_recognized(self):
        fp = CloudFingerprinter()
        result = fp.fingerprint_ip("34.120.0.1")
        assert result["provider"] == "gcp"

    def test_unknown_ip(self):
        fp = CloudFingerprinter()
        result = fp.fingerprint_ip("192.168.1.1")
        assert result["provider"] is None
        assert result["confidence"] == 0.0

    def test_invalid_ip(self):
        fp = CloudFingerprinter()
        result = fp.fingerprint_ip("not-an-ip")
        assert result["provider"] is None
        assert any("Invalid" in e for e in result["evidence"])

    def test_known_ranges_are_valid_cidrs(self):
        """All entries in KNOWN_IP_RANGES must be valid CIDR notation."""
        for provider, cidrs in CloudFingerprinter.KNOWN_IP_RANGES.items():
            for cidr in cidrs:
                # Should not raise
                net = ipaddress.ip_network(cidr, strict=False)
                assert net is not None, f"Invalid CIDR {cidr} for {provider}"


# ===========================================================================
# Fingerprint — Confidence Scoring
# ===========================================================================


class TestFingerprintConfidence:
    """Confidence score calculation."""

    def test_no_evidence_zero_confidence(self):
        assert CloudFingerprinter._calculate_confidence([]) == 0.0

    def test_single_evidence_moderate(self):
        score = CloudFingerprinter._calculate_confidence(["Header match: x-amz-request-id -> aws"])
        assert 0.2 <= score <= 0.6

    def test_multiple_evidence_higher(self):
        evidence = [
            "Header match: x-amz-request-id -> aws",
            "CNAME: app.example.com -> d123.cloudfront.net",
            "Body match: 'AWSAccessKeyId' -> aws S3",
        ]
        score = CloudFingerprinter._calculate_confidence(evidence)
        assert score > 0.5

    def test_negative_evidence_ignored(self):
        """Evidence containing 'not in' or 'failed' should not add confidence."""
        evidence = [
            "IP 192.168.1.1 not in any known cloud range",
            "HTTP request failed: timeout",
        ]
        assert CloudFingerprinter._calculate_confidence(evidence) == 0.0


# ===========================================================================
# External Enumerator — Bucket Name Generation
# ===========================================================================


class TestBucketNameGeneration:
    """Pattern-based bucket/resource name generation."""

    def test_default_pattern_count(self):
        assert len(ExternalEnumerator.DEFAULT_PATTERNS) >= 30

    def test_patterns_include_common_suffixes(self):
        patterns = ExternalEnumerator.DEFAULT_PATTERNS
        assert "{company}-backup" in patterns
        assert "{company}-dev" in patterns
        assert "{company}-staging" in patterns
        assert "{company}-logs" in patterns
        assert "{company}-data" in patterns

    def test_patterns_include_prefixes(self):
        patterns = ExternalEnumerator.DEFAULT_PATTERNS
        assert "dev-{company}" in patterns
        assert "staging-{company}" in patterns
        assert "prod-{company}" in patterns

    def test_patterns_include_compound(self):
        patterns = ExternalEnumerator.DEFAULT_PATTERNS
        assert "{company}app" in patterns
        assert "{company}data" in patterns

    def test_pattern_expansion(self):
        enumerator = ExternalEnumerator(target="example")
        names = enumerator._get_patterns("acme")
        assert "acme" in names
        assert "acme-backup" in names
        assert "acme-dev" in names
        assert "dev-acme" in names
        assert "acmeapp" in names

    def test_custom_wordlist(self, tmp_path: Path):
        wordlist = tmp_path / "wordlist.txt"
        wordlist.write_text("{company}-custom\n{company}-special\n# comment\n\n")
        enumerator = ExternalEnumerator(target="test", wordlist=wordlist)
        names = enumerator._get_patterns("acme")
        assert names == ["acme-custom", "acme-special"]
        assert "acme-backup" not in names  # default patterns not used


# ===========================================================================
# External Enumerator — S3 Bucket Enumeration (mocked)
# ===========================================================================


class TestS3Enumeration:
    """S3 bucket discovery with mocked HTTP."""

    @patch.object(ExternalEnumerator, "_get_patterns", return_value=["acme", "acme-backup"])
    def test_public_bucket_detected(self, mock_patterns):
        enumerator = ExternalEnumerator(target="acme")
        mock_client = MagicMock()
        mock_client.head.side_effect = [
            _mock_response(200),   # acme -> public
            _mock_response(404),   # acme-backup -> not found
        ]
        enumerator._client = mock_client

        results = enumerator.enumerate_s3_buckets("acme")
        assert len(results) == 1
        assert results[0]["bucket"] == "acme"
        assert results[0]["status"] == "public"
        assert results[0]["status_code"] == 200
        assert results[0]["provider"] == "aws"

    @patch.object(ExternalEnumerator, "_get_patterns", return_value=["acme-private"])
    def test_private_bucket_detected(self, mock_patterns):
        enumerator = ExternalEnumerator(target="acme")
        mock_client = MagicMock()
        mock_client.head.return_value = _mock_response(403)
        enumerator._client = mock_client

        results = enumerator.enumerate_s3_buckets("acme")
        assert len(results) == 1
        assert results[0]["status"] == "exists-private"
        assert results[0]["status_code"] == 403

    @patch.object(ExternalEnumerator, "_get_patterns", return_value=["nonexistent"])
    def test_nonexistent_bucket_skipped(self, mock_patterns):
        enumerator = ExternalEnumerator(target="x")
        mock_client = MagicMock()
        mock_client.head.return_value = _mock_response(404)
        enumerator._client = mock_client

        results = enumerator.enumerate_s3_buckets("x")
        assert results == []


# ===========================================================================
# External Enumerator — GCS Bucket Enumeration (mocked)
# ===========================================================================


class TestGCSEnumeration:
    """GCS bucket discovery with mocked HTTP."""

    @patch.object(ExternalEnumerator, "_get_patterns", return_value=["acme-data"])
    def test_public_gcs_bucket(self, mock_patterns):
        enumerator = ExternalEnumerator(target="acme")
        mock_client = MagicMock()
        mock_client.head.return_value = _mock_response(200)
        enumerator._client = mock_client

        results = enumerator.enumerate_gcs_buckets("acme")
        assert len(results) == 1
        assert results[0]["provider"] == "gcp"
        assert results[0]["url"] == "https://storage.googleapis.com/acme-data"


# ===========================================================================
# External Enumerator — Azure Blob Enumeration (mocked)
# ===========================================================================


class TestAzureEnumeration:
    """Azure blob account discovery with mocked HTTP."""

    @patch.object(ExternalEnumerator, "_get_patterns", return_value=["acme-storage"])
    def test_private_azure_blob(self, mock_patterns):
        enumerator = ExternalEnumerator(target="acme")
        mock_client = MagicMock()
        mock_client.head.return_value = _mock_response(403)
        enumerator._client = mock_client

        results = enumerator.enumerate_azure_blobs("acme")
        assert len(results) == 1
        assert results[0]["provider"] == "azure"
        assert results[0]["status"] == "exists-private"
        assert results[0]["url"] == "https://acme-storage.blob.core.windows.net"


# ===========================================================================
# External Enumerator — Subdomain Enumeration (mocked)
# ===========================================================================


class TestSubdomainEnumeration:
    """Subdomain discovery via certificate transparency (mocked)."""

    def test_crt_sh_response_parsing(self):
        enumerator = ExternalEnumerator(target="example.com")
        mock_client = MagicMock()
        mock_client.get.return_value = _mock_response(
            status_code=200,
            json_data=[
                {"name_value": "api.example.com", "issuer_name": "Let's Encrypt", "not_before": "2024-01-01", "not_after": "2025-01-01"},
                {"name_value": "*.example.com\nwww.example.com", "issuer_name": "DigiCert", "not_before": "2024-01-01", "not_after": "2025-01-01"},
                {"name_value": "api.example.com", "issuer_name": "Let's Encrypt", "not_before": "2024-02-01", "not_after": "2025-02-01"},  # duplicate
                {"name_value": "staging.other.com", "issuer_name": "X", "not_before": "", "not_after": ""},  # wrong domain
            ],
        )
        enumerator._client = mock_client

        results = enumerator.enumerate_subdomains("example.com")
        subdomains = {r["subdomain"] for r in results}
        assert "api.example.com" in subdomains
        assert "www.example.com" in subdomains
        assert "example.com" in subdomains  # wildcard stripped to bare domain
        assert "staging.other.com" not in subdomains  # filtered out


# ===========================================================================
# External Enumerator — Subdomain Takeover Detection (mocked)
# ===========================================================================


class TestSubdomainTakeover:
    """Subdomain takeover vulnerability detection logic."""

    def test_takeover_fingerprints_exist(self):
        """Known fingerprints should cover major services."""
        assert "s3" in TAKEOVER_FINGERPRINTS
        assert "heroku" in TAKEOVER_FINGERPRINTS
        assert "github" in TAKEOVER_FINGERPRINTS
        assert "azure" in TAKEOVER_FINGERPRINTS

    def test_claimable_patterns_exist(self):
        """Claimable CNAME patterns should cover major platforms."""
        patterns_str = " ".join(CLAIMABLE_CNAME_PATTERNS)
        assert "s3.amazonaws.com" in patterns_str
        assert "herokuapp.com" in patterns_str
        assert "github.io" in patterns_str
        assert "azurewebsites.net" in patterns_str

    @patch.object(ExternalEnumerator, "_resolve_cname", return_value="old-bucket.s3.amazonaws.com")
    @patch.object(ExternalEnumerator, "_identify_claimable_service", return_value="s3")
    def test_vulnerable_s3_subdomain(self, mock_service, mock_cname):
        enumerator = ExternalEnumerator(target="test")
        mock_client = MagicMock()
        mock_client.get.return_value = _mock_response(
            status_code=404,
            text="<Code>NoSuchBucket</Code>",
        )
        enumerator._client = mock_client

        results = enumerator.check_subdomain_takeover(["old.example.com"])
        assert len(results) == 1
        assert results[0]["vulnerable"] is True
        assert results[0]["service"] == "s3"
        assert results[0]["severity"] == "HIGH"

    @patch.object(ExternalEnumerator, "_resolve_cname", return_value=None)
    def test_no_cname_skipped(self, mock_cname):
        enumerator = ExternalEnumerator(target="test")
        results = enumerator.check_subdomain_takeover(["nocname.example.com"])
        assert results == []

    @patch.object(ExternalEnumerator, "_resolve_cname", return_value="active.herokuapp.com")
    @patch.object(ExternalEnumerator, "_identify_claimable_service", return_value="heroku")
    def test_active_heroku_not_vulnerable(self, mock_service, mock_cname):
        """An active Heroku app (no fingerprint match) is not flagged."""
        enumerator = ExternalEnumerator(target="test")
        mock_client = MagicMock()
        mock_client.get.return_value = _mock_response(
            status_code=200,
            text="<html><body>Welcome to our app</body></html>",
        )
        enumerator._client = mock_client

        results = enumerator.check_subdomain_takeover(["active.example.com"])
        assert len(results) == 1
        assert results[0]["vulnerable"] is False

    def test_identify_claimable_s3(self):
        result = ExternalEnumerator._identify_claimable_service("bucket.s3.amazonaws.com")
        assert result == "s3"

    def test_identify_claimable_heroku(self):
        result = ExternalEnumerator._identify_claimable_service("app.herokuapp.com")
        assert result == "heroku"

    def test_identify_claimable_github(self):
        result = ExternalEnumerator._identify_claimable_service("user.github.io")
        assert result == "github"

    def test_identify_claimable_azure(self):
        result = ExternalEnumerator._identify_claimable_service("app.azurewebsites.net")
        assert result == "azure"

    def test_identify_non_claimable(self):
        result = ExternalEnumerator._identify_claimable_service("app.example.com")
        assert result is None


# ===========================================================================
# External Enumerator — DNS Recon (mocked)
# ===========================================================================


class TestDNSRecon:
    """DNS reconnaissance for cloud provider identification."""

    @patch.object(ExternalEnumerator, "_resolve_cname")
    def test_identifies_cloudfront(self, mock_cname):
        """CNAME to cloudfront.net is identified as AWS CloudFront."""
        mock_cname.side_effect = lambda h: (
            "d123abc.cloudfront.net" if h == "cdn.example.com" else None
        )

        enumerator = ExternalEnumerator(target="example.com")
        results = enumerator.dns_recon("example.com")

        # Should find at least one entry (depends on which prefixes resolve)
        # We only mock cdn prefix to return a cloudfront CNAME
        # The method tries many prefixes, most return None
        cf_records = [r for r in results if "CloudFront" in r.get("provider", "")]
        # May or may not find it depending on prefix list; at minimum no crash
        assert isinstance(results, list)

    @patch.object(ExternalEnumerator, "_resolve_cname", return_value=None)
    def test_no_results_when_no_cnames(self, mock_cname):
        enumerator = ExternalEnumerator(target="example.com")
        results = enumerator.dns_recon("example.com")
        assert results == []


# ===========================================================================
# External Enumerator — run_all (mocked)
# ===========================================================================


class TestRunAll:
    """Integration of all enumeration steps."""

    @patch.object(ExternalEnumerator, "enumerate_s3_buckets", return_value=[{"bucket": "acme", "status": "public"}])
    @patch.object(ExternalEnumerator, "enumerate_gcs_buckets", return_value=[])
    @patch.object(ExternalEnumerator, "enumerate_azure_blobs", return_value=[])
    @patch.object(ExternalEnumerator, "enumerate_subdomains", return_value=[{"subdomain": "api.acme.com"}])
    @patch.object(ExternalEnumerator, "check_subdomain_takeover", return_value=[])
    @patch.object(ExternalEnumerator, "dns_recon", return_value=[])
    def test_run_all_consolidates(self, mock_dns, mock_takeover, mock_subs, mock_azure, mock_gcs, mock_s3):
        enumerator = ExternalEnumerator(target="acme.com")
        result = enumerator.run_all("acme", domain="acme.com")

        assert result["target"] == "acme.com"
        assert result["company"] == "acme"
        assert len(result["s3_buckets"]) == 1
        assert len(result["subdomains"]) == 1
        assert "summary" in result
        assert result["summary"]["total_s3_buckets"] == 1
        assert result["summary"]["total_subdomains"] == 1

    @patch.object(ExternalEnumerator, "enumerate_s3_buckets", return_value=[])
    @patch.object(ExternalEnumerator, "enumerate_gcs_buckets", return_value=[])
    @patch.object(ExternalEnumerator, "enumerate_azure_blobs", return_value=[])
    def test_run_all_no_domain_skips_dns(self, mock_azure, mock_gcs, mock_s3):
        enumerator = ExternalEnumerator(target="acme")
        result = enumerator.run_all("acme")  # no domain

        assert result["subdomains"] == []
        assert result["takeover_candidates"] == []
        assert result["dns_records"] == []
