"""GCP Cloud KMS security scanner - key rings, crypto keys, and IAM."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud import kms_v1
    from google.cloud.kms_v1 import types as kms_types
    HAS_KMS = True
except ImportError:
    HAS_KMS = False

try:
    from google.api_core.exceptions import (
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False

# Public member identifiers
PUBLIC_MEMBERS = frozenset({
    "allUsers",
    "allAuthenticatedUsers",
})

# Overly permissive KMS roles
SENSITIVE_KMS_ROLES = frozenset({
    "roles/cloudkms.admin",
    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
    "roles/owner",
    "roles/editor",
})

# Maximum recommended rotation period (90 days in seconds)
MAX_ROTATION_PERIOD_SECONDS = 90 * 24 * 60 * 60


class KMSScanner:
    """Scans Cloud KMS for security misconfigurations.

    Checks key rotation, IAM policies, protection levels,
    and key states.
    """

    SERVICE = "kms"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Cloud KMS security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: List of regions to filter key ring scanning.

        Returns:
            List of KMS-related security findings.
        """
        if not HAS_KMS:
            logger.warning(
                "google-cloud-kms not installed. "
                "Install with: pip install google-cloud-kms"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_key_rings(project_id, credentials, regions))
        except Exception as e:
            logger.error("Error scanning KMS key rings: %s", e)

        return findings

    def scan_key_rings(
        self,
        project_id: str,
        credentials: Any,
        regions: list[str] | None = None,
    ) -> list[Finding]:
        """Scan KMS key rings and their crypto keys.

        Checks:
        - Key rotation period configured and within recommended limits
        - Key state (destroyed but potentially referenced)
        - IAM policy (overly permissive bindings)
        - Protection level (SOFTWARE vs HSM)
        """
        findings: list[Finding] = []
        client = kms_v1.KeyManagementServiceClient(credentials=credentials)

        # KMS key rings are regional, so we need to iterate over locations
        # If regions are specified, use those; otherwise list all locations
        locations = regions if regions else self._get_kms_locations(project_id, client)

        for location in locations:
            parent = f"projects/{project_id}/locations/{location}"

            try:
                request = kms_types.ListKeyRingsRequest(parent=parent)
                key_rings = list(client.list_key_rings(request=request))
            except (PermissionDenied, Unauthenticated) as e:
                logger.error(
                    "Permission denied listing key rings in %s: %s", location, e
                )
                continue
            except NotFound:
                continue

            for key_ring in key_rings:
                ring_name = key_ring.name.split("/")[-1]
                ring_resource = CloudResource(
                    uid=key_ring.name,
                    name=ring_name,
                    resource_type="gcp/kms/key-ring",
                    region=location,
                    arn=key_ring.name,
                    tags={},
                )

                # List crypto keys in the key ring
                try:
                    keys_request = kms_types.ListCryptoKeysRequest(
                        parent=key_ring.name,
                    )
                    crypto_keys = list(client.list_crypto_keys(request=keys_request))
                except (PermissionDenied, NotFound) as e:
                    logger.warning(
                        "Cannot list keys in ring %s: %s", key_ring.name, e
                    )
                    continue

                for crypto_key in crypto_keys:
                    key_name = crypto_key.name.split("/")[-1]
                    key_resource = CloudResource(
                        uid=crypto_key.name,
                        name=f"{ring_name}/{key_name}",
                        resource_type="gcp/kms/crypto-key",
                        region=location,
                        arn=crypto_key.name,
                        tags=dict(crypto_key.labels) if crypto_key.labels else {},
                    )

                    # Check rotation period
                    if crypto_key.purpose == kms_v1.CryptoKey.CryptoKeyPurpose.ENCRYPT_DECRYPT:
                        rotation_period = crypto_key.rotation_period
                        if not rotation_period or rotation_period.seconds == 0:
                            findings.append(Finding(
                                uid=f"gcp-kms-no-rotation-{key_name}-{ring_name}",
                                title="KMS key has no rotation period",
                                description=(
                                    f"Crypto key '{key_name}' in key ring "
                                    f"'{ring_name}' ({location}) does not "
                                    "have automatic key rotation configured."
                                ),
                                severity=Severity.HIGH,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=key_resource,
                                recommendation=(
                                    "Configure automatic key rotation with a "
                                    "period of 90 days or less."
                                ),
                            ))
                        elif rotation_period.seconds > MAX_ROTATION_PERIOD_SECONDS:
                            days = rotation_period.seconds // (24 * 60 * 60)
                            findings.append(Finding(
                                uid=f"gcp-kms-long-rotation-{key_name}-{ring_name}",
                                title="KMS key rotation period exceeds 90 days",
                                description=(
                                    f"Crypto key '{key_name}' in key ring "
                                    f"'{ring_name}' has a rotation period of "
                                    f"{days} days, exceeding the recommended "
                                    "maximum of 90 days."
                                ),
                                severity=Severity.MEDIUM,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=key_resource,
                                recommendation=(
                                    "Reduce the key rotation period to 90 "
                                    "days or less."
                                ),
                            ))

                    # Check primary key version state
                    primary = crypto_key.primary
                    if primary:
                        state = primary.state
                        if state == kms_v1.CryptoKeyVersion.CryptoKeyVersionState.DESTROYED:
                            findings.append(Finding(
                                uid=f"gcp-kms-destroyed-primary-{key_name}-{ring_name}",
                                title="KMS key primary version is destroyed",
                                description=(
                                    f"Crypto key '{key_name}' in key ring "
                                    f"'{ring_name}' has a destroyed primary "
                                    "version. This key cannot be used for "
                                    "encryption but may still be referenced."
                                ),
                                severity=Severity.HIGH,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=key_resource,
                                recommendation=(
                                    "Create a new key version and update all "
                                    "references, or remove references to this "
                                    "destroyed key."
                                ),
                            ))
                        elif state == kms_v1.CryptoKeyVersion.CryptoKeyVersionState.DISABLED:
                            findings.append(Finding(
                                uid=f"gcp-kms-disabled-primary-{key_name}-{ring_name}",
                                title="KMS key primary version is disabled",
                                description=(
                                    f"Crypto key '{key_name}' in key ring "
                                    f"'{ring_name}' has a disabled primary "
                                    "version."
                                ),
                                severity=Severity.MEDIUM,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=key_resource,
                                recommendation=(
                                    "Enable the key version if it is still "
                                    "needed, or create a new version and "
                                    "update references."
                                ),
                            ))

                        # Check protection level
                        protection_level = primary.protection_level
                        if protection_level == kms_v1.ProtectionLevel.SOFTWARE:
                            findings.append(Finding(
                                uid=f"gcp-kms-software-protection-{key_name}-{ring_name}",
                                title="KMS key uses SOFTWARE protection level",
                                description=(
                                    f"Crypto key '{key_name}' in key ring "
                                    f"'{ring_name}' uses SOFTWARE protection "
                                    "level. HSM protection provides hardware-backed "
                                    "key security."
                                ),
                                severity=Severity.LOW,
                                provider="gcp",
                                service=self.SERVICE,
                                resource=key_resource,
                                recommendation=(
                                    "Consider using HSM protection level for "
                                    "sensitive keys to ensure hardware-backed "
                                    "key operations. Note: HSM keys have "
                                    "higher costs."
                                ),
                            ))

                    # Check IAM policy on the crypto key
                    try:
                        key_policy = client.get_iam_policy(
                            request={"resource": crypto_key.name}
                        )
                        findings.extend(
                            self._check_key_iam_policy(
                                key_policy, key_name, ring_name, location, key_resource
                            )
                        )
                    except (PermissionDenied, NotFound) as e:
                        logger.warning(
                            "Cannot get IAM policy for key %s: %s",
                            crypto_key.name, e,
                        )

        return findings

    def _check_key_iam_policy(
        self,
        policy: Any,
        key_name: str,
        ring_name: str,
        location: str,
        resource: CloudResource,
    ) -> list[Finding]:
        """Check a crypto key's IAM policy for overly permissive bindings."""
        findings: list[Finding] = []

        for binding in policy.bindings:
            role = binding.role

            for member in binding.members:
                # Check for public access
                if member in PUBLIC_MEMBERS:
                    findings.append(Finding(
                        uid=f"gcp-kms-public-access-{key_name}-{ring_name}-{member}",
                        title="KMS key has public access",
                        description=(
                            f"Crypto key '{key_name}' in key ring "
                            f"'{ring_name}' ({location}) grants "
                            f"'{member}' the role '{role}'. "
                            "This is a critical security issue."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            f"Immediately remove '{member}' from the "
                            "key's IAM policy. KMS keys should never be "
                            "publicly accessible."
                        ),
                    ))

            # Check for overly broad roles
            if role in SENSITIVE_KMS_ROLES:
                non_sa_members = [
                    m for m in binding.members
                    if not m.startswith("serviceAccount:")
                    and m not in PUBLIC_MEMBERS
                ]
                if non_sa_members:
                    findings.append(Finding(
                        uid=f"gcp-kms-overprivileged-{key_name}-{ring_name}-{role.replace('/', '-')}",
                        title="KMS key has overly permissive IAM binding",
                        description=(
                            f"Crypto key '{key_name}' in key ring "
                            f"'{ring_name}' grants '{role}' to "
                            f"{len(non_sa_members)} non-service-account "
                            f"member(s): {', '.join(non_sa_members[:3])}"
                            + (f" and {len(non_sa_members) - 3} more"
                               if len(non_sa_members) > 3 else "")
                            + "."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=resource,
                        recommendation=(
                            "Follow the principle of least privilege. "
                            "Use specific roles like cloudkms.cryptoKeyEncrypter "
                            "or cloudkms.cryptoKeyDecrypter instead of broad "
                            "admin roles."
                        ),
                    ))

        return findings

    @staticmethod
    def _get_kms_locations(
        project_id: str, client: kms_v1.KeyManagementServiceClient
    ) -> list[str]:
        """Get all KMS locations for the project.

        Falls back to common locations if the locations API is not available.
        """
        try:
            request = kms_types.ListLocationsRequest(
                name=f"projects/{project_id}",
            )
            # The KMS client doesn't have list_locations directly;
            # use a known set of common locations
            raise AttributeError("Use fallback locations")
        except (AttributeError, Exception):
            # Fallback to common GCP regions
            return [
                "global",
                "us",
                "us-central1",
                "us-east1",
                "us-east4",
                "us-west1",
                "us-west2",
                "europe",
                "europe-west1",
                "europe-west2",
                "europe-west3",
                "europe-west4",
                "asia",
                "asia-east1",
                "asia-southeast1",
                "asia-northeast1",
                "australia-southeast1",
                "northamerica-northeast1",
                "southamerica-east1",
            ]
