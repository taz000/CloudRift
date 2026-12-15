"""AWS scan orchestrator — dispatches to per-service scanners."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from cloudrift.core.models import Finding
from cloudrift.providers import BaseScanner, register_provider

logger = logging.getLogger(__name__)

try:
    import boto3
    import botocore.exceptions
except ImportError:
    boto3 = None  # type: ignore[assignment]
    botocore = None  # type: ignore[assignment]


def _ensure_boto3() -> None:
    if boto3 is None:
        raise ImportError(
            "boto3 is required for the AWS provider. "
            "Install it with: pip install boto3"
        )


# Lazy imports to avoid circular dependency; mapping is populated once at
# class-body time and each value is resolved on first use.
_SERVICE_MODULE_MAP: dict[str, tuple[str, str]] = {
    "iam": ("cloudrift.providers.aws.iam", "IAMScanner"),
    "s3": ("cloudrift.providers.aws.s3", "S3Scanner"),
    "ec2": ("cloudrift.providers.aws.ec2", "EC2Scanner"),
    "rds": ("cloudrift.providers.aws.rds", "RDSScanner"),
    "lambda": ("cloudrift.providers.aws.lambda_scan", "LambdaScanScanner"),
    "cloudtrail": ("cloudrift.providers.aws.cloudtrail", "CloudTrailScanner"),
    "secrets": ("cloudrift.providers.aws.secrets", "SecretsScanner"),
    "network": ("cloudrift.providers.aws.network", "NetworkScanner"),
    "eks": ("cloudrift.providers.aws.eks", "EKSScanner"),
    "guardduty": ("cloudrift.providers.aws.guardduty", "GuardDutyScanner"),
    "kms": ("cloudrift.providers.aws.kms", "KMSScanner"),
}


def _resolve_scanner(service: str):
    """Dynamically import and return the scanner class for *service*."""
    import importlib

    mod_path, cls_name = _SERVICE_MODULE_MAP[service]
    mod = importlib.import_module(mod_path)
    return getattr(mod, cls_name)


@register_provider("aws")
class AWSScanner(BaseScanner):
    """Top-level AWS scanner that orchestrates per-service scans."""

    SUPPORTED_SERVICES = tuple(_SERVICE_MODULE_MAP.keys())

    def __init__(self) -> None:
        _ensure_boto3()
        self._session: boto3.Session | None = None
        self._account_id: str = ""

    # ------------------------------------------------------------------
    # BaseScanner interface
    # ------------------------------------------------------------------

    def authenticate(self, profile: str | None = None) -> bool:
        """Create a boto3 session and verify credentials via STS.

        Args:
            profile: Named AWS CLI profile. ``None`` uses the default
                     credential chain (env vars, instance role, etc.).

        Returns:
            ``True`` on success, ``False`` on failure.
        """
        _ensure_boto3()
        try:
            self._session = boto3.Session(profile_name=profile)
            sts = self._session.client("sts")
            identity = sts.get_caller_identity()
            self._account_id = identity["Account"]
            logger.info(
                "Authenticated as %s (account %s)",
                identity["Arn"],
                self._account_id,
            )
            return True
        except botocore.exceptions.NoCredentialsError:
            logger.error("No AWS credentials found.")
            return False
        except botocore.exceptions.ClientError as exc:
            logger.error("AWS authentication failed: %s", exc)
            return False
        except Exception as exc:  # noqa: BLE001
            logger.error("Unexpected authentication error: %s", exc)
            return False

    def get_account_id(self) -> str:
        """Return the AWS account ID determined during authentication."""
        return self._account_id

    def scan(
        self,
        services: list[str],
        regions: list[str],
        *,
        max_workers: int = 4,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run selected service scans across the requested regions.

        Args:
            services: Service names (see ``SUPPORTED_SERVICES``) or
                      ``['all']`` for every service.
            regions: Region codes or ``['all']`` to auto-discover them.
            max_workers: Thread pool size for parallel scanning.

        Returns:
            Aggregated list of :class:`Finding` objects.
        """
        if self._session is None:
            raise RuntimeError("Call authenticate() before scan().")

        resolved_services = self._resolve_services(services)
        resolved_regions = self._resolve_regions(regions)

        # IAM is global — scan it once, not per-region.
        global_services = {"iam"}
        regional_services = [s for s in resolved_services if s not in global_services]
        global_service_list = [s for s in resolved_services if s in global_services]

        all_findings: list[Finding] = []
        futures = {}

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            # Global (non-regional) services
            for svc in global_service_list:
                future = pool.submit(self._run_service_scan, svc, "us-east-1", **kwargs)
                futures[future] = (svc, "global")

            # Regional services
            for region in resolved_regions:
                for svc in regional_services:
                    future = pool.submit(self._run_service_scan, svc, region, **kwargs)
                    futures[future] = (svc, region)

            for future in as_completed(futures):
                svc, region = futures[future]
                try:
                    findings = future.result()
                    all_findings.extend(findings)
                    logger.info(
                        "Service %s in %s returned %d findings",
                        svc, region, len(findings),
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.error(
                        "Scanner %s in %s failed: %s", svc, region, exc
                    )

        logger.info("Scan complete — %d total findings.", len(all_findings))
        return all_findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_services(self, services: list[str]) -> list[str]:
        if "all" in services:
            return list(self.SUPPORTED_SERVICES)
        unknown = set(services) - set(self.SUPPORTED_SERVICES)
        if unknown:
            logger.warning("Unknown services will be skipped: %s", unknown)
        return [s for s in services if s in self.SUPPORTED_SERVICES]

    def _resolve_regions(self, regions: list[str]) -> list[str]:
        """Return an explicit list of region codes.

        If *regions* is ``['all']``, enumerate them via the EC2 API.
        """
        if "all" not in regions:
            return regions
        try:
            ec2 = self._session.client("ec2", region_name="us-east-1")  # type: ignore[union-attr]
            resp = ec2.describe_regions(
                Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
            )
            discovered = [r["RegionName"] for r in resp["Regions"]]
            logger.info("Discovered %d regions.", len(discovered))
            return discovered
        except Exception as exc:  # noqa: BLE001
            logger.warning("Region discovery failed (%s); falling back to defaults.", exc)
            return [
                "us-east-1", "us-east-2", "us-west-1", "us-west-2",
                "eu-west-1", "eu-west-2", "eu-central-1",
                "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
            ]

    def _run_service_scan(self, service: str, region: str, **kwargs: Any) -> list[Finding]:
        """Instantiate the scanner for *service* and invoke its ``scan`` method."""
        scanner_cls = _resolve_scanner(service)
        scanner = scanner_cls()
        return scanner.scan(session=self._session, region=region, account_id=self._account_id, **kwargs)
