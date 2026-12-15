"""GCP IAM security scanner - service accounts, policies, and permissions."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from google.cloud import iam_admin_v1
    from google.cloud.iam_admin_v1 import types as iam_types
    HAS_IAM_ADMIN = True
except ImportError:
    HAS_IAM_ADMIN = False

try:
    from google.cloud import resourcemanager_v3
    HAS_RESOURCE_MANAGER = True
except ImportError:
    HAS_RESOURCE_MANAGER = False

try:
    from google.api_core.exceptions import (
        NotFound,
        PermissionDenied,
        Unauthenticated,
    )
    HAS_API_CORE = True
except ImportError:
    HAS_API_CORE = False

# Primitive roles that grant broad permissions
PRIMITIVE_ROLES = frozenset({
    "roles/owner",
    "roles/editor",
    "roles/viewer",
})

# Overly permissive roles for service accounts
OVERPRIVILEGED_SA_ROLES = frozenset({
    "roles/owner",
    "roles/editor",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/resourcemanager.projectIamAdmin",
})

# Public member identifiers
PUBLIC_MEMBERS = frozenset({
    "allUsers",
    "allAuthenticatedUsers",
})

KEY_MAX_AGE_DAYS = 90


class IAMScanner:
    """Scans GCP IAM configuration for security issues.

    Checks service accounts, IAM policies, key rotation, primitive roles,
    domain-wide delegation, and public access bindings.
    """

    SERVICE = "iam"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all IAM security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: Ignored for IAM (global service).

        Returns:
            List of IAM-related security findings.
        """
        findings: list[Finding] = []

        if not HAS_IAM_ADMIN:
            logger.warning(
                "google-cloud-iam not installed. "
                "Install with: pip install google-cloud-iam"
            )
            return findings

        if not HAS_RESOURCE_MANAGER:
            logger.warning(
                "google-cloud-resource-manager not installed. "
                "Install with: pip install google-cloud-resource-manager"
            )

        try:
            findings.extend(self.scan_service_accounts(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning service accounts: %s", e)

        try:
            findings.extend(self.scan_iam_policy(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning IAM policy: %s", e)

        try:
            findings.extend(self.scan_domain_wide_delegation(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning domain-wide delegation: %s", e)

        return findings

    def scan_service_accounts(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan service accounts for security issues.

        Checks for:
        - User-managed keys (should use Workload Identity or impersonation)
        - Key age exceeding 90 days (rotation required)
        - Unused service accounts (no recent activity metadata)
        """
        findings: list[Finding] = []
        client = iam_admin_v1.IAMClient(credentials=credentials)
        now = datetime.now(timezone.utc)

        request = iam_types.ListServiceAccountsRequest(
            name=f"projects/{project_id}",
        )

        try:
            service_accounts = client.list_service_accounts(request=request)
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing service accounts: %s", e)
            return findings
        except NotFound:
            logger.error("Project %s not found", project_id)
            return findings

        for sa in service_accounts:
            resource = CloudResource(
                uid=sa.unique_id,
                name=sa.email,
                resource_type="gcp/iam/service-account",
                region="global",
                arn=sa.name,  # projects/{project}/serviceAccounts/{email}
                tags={},
            )

            # Check if SA is disabled (potentially unused)
            if sa.disabled:
                findings.append(Finding(
                    uid=f"gcp-iam-sa-disabled-{sa.unique_id}",
                    title="Disabled service account exists",
                    description=(
                        f"Service account {sa.email} is disabled. "
                        "Disabled accounts should be reviewed and deleted "
                        "if no longer needed."
                    ),
                    severity=Severity.LOW,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Delete the disabled service account if it is no longer "
                        "required, to reduce attack surface."
                    ),
                ))

            # List user-managed keys for this service account
            try:
                keys_request = iam_types.ListServiceAccountKeysRequest(
                    name=sa.name,
                    key_types=[
                        iam_types.ListServiceAccountKeysRequest.KeyType.USER_MANAGED,
                    ],
                )
                keys_response = client.list_service_account_keys(request=keys_request)
                keys = list(keys_response)
            except (PermissionDenied, NotFound) as e:
                logger.warning("Cannot list keys for %s: %s", sa.email, e)
                continue

            if keys:
                findings.append(Finding(
                    uid=f"gcp-iam-sa-user-managed-keys-{sa.unique_id}",
                    title="Service account has user-managed keys",
                    description=(
                        f"Service account {sa.email} has {len(keys)} "
                        "user-managed key(s). User-managed keys pose a "
                        "credential exposure risk and require manual rotation."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Use Workload Identity Federation, attached service "
                        "accounts, or service account impersonation instead of "
                        "user-managed keys. Delete existing keys after migration."
                    ),
                ))

            # Check key age
            for key in keys:
                if key.valid_after_time:
                    key_created = key.valid_after_time
                    if isinstance(key_created, datetime):
                        key_age = now - key_created
                    else:
                        # Handle protobuf Timestamp
                        key_dt = datetime.fromtimestamp(
                            key_created.seconds + key_created.nanos / 1e9,
                            tz=timezone.utc,
                        )
                        key_age = now - key_dt

                    if key_age > timedelta(days=KEY_MAX_AGE_DAYS):
                        key_id = key.name.split("/")[-1] if key.name else "unknown"
                        findings.append(Finding(
                            uid=f"gcp-iam-sa-key-old-{sa.unique_id}-{key_id}",
                            title="Service account key exceeds rotation period",
                            description=(
                                f"Service account {sa.email} has key {key_id} "
                                f"that is {key_age.days} days old "
                                f"(limit: {KEY_MAX_AGE_DAYS} days). "
                                "Keys should be rotated regularly."
                            ),
                            severity=Severity.HIGH,
                            provider="gcp",
                            service=self.SERVICE,
                            resource=resource,
                            recommendation=(
                                "Rotate the service account key immediately. "
                                "Consider automating key rotation or migrating "
                                "to Workload Identity Federation."
                            ),
                        ))

        return findings

    def scan_iam_policy(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan project IAM policy for security issues.

        Checks for:
        - Primitive roles (Owner/Editor) granted to users
        - allUsers/allAuthenticatedUsers bindings (public access)
        - Overprivileged service accounts
        """
        findings: list[Finding] = []

        if not HAS_RESOURCE_MANAGER:
            logger.warning("Resource Manager SDK not available, skipping IAM policy scan")
            return findings

        client = resourcemanager_v3.ProjectsClient(credentials=credentials)

        try:
            policy = client.get_iam_policy(
                request={"resource": f"projects/{project_id}"}
            )
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied getting IAM policy: %s", e)
            return findings
        except NotFound:
            logger.error("Project %s not found", project_id)
            return findings

        project_resource = CloudResource(
            uid=project_id,
            name=project_id,
            resource_type="gcp/project",
            region="global",
            arn=f"projects/{project_id}",
            tags={},
        )

        for binding in policy.bindings:
            role = binding.role

            # Check for primitive roles
            if role in PRIMITIVE_ROLES:
                for member in binding.members:
                    # Skip Google-managed service agents
                    if member.endswith(".iam.gserviceaccount.com") and (
                        "gserviceaccount.com" in member
                        and any(
                            agent in member
                            for agent in [
                                "cloudservices",
                                "compute-system",
                                "container-engine-robot",
                            ]
                        )
                    ):
                        continue

                    findings.append(Finding(
                        uid=f"gcp-iam-primitive-role-{role.replace('/', '-')}-{hash(member)}",
                        title="Primitive role assigned at project level",
                        description=(
                            f"Member '{member}' has primitive role '{role}' "
                            f"on project {project_id}. Primitive roles grant "
                            "overly broad permissions."
                        ),
                        severity=Severity.HIGH,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=project_resource,
                        recommendation=(
                            f"Replace primitive role '{role}' with predefined "
                            "or custom roles that follow the principle of "
                            "least privilege."
                        ),
                    ))

            # Check for public access bindings
            for member in binding.members:
                if member in PUBLIC_MEMBERS:
                    findings.append(Finding(
                        uid=f"gcp-iam-public-binding-{role.replace('/', '-')}-{member}",
                        title="Public access granted at project level",
                        description=(
                            f"'{member}' has role '{role}' on project "
                            f"{project_id}. This grants access to anyone "
                            "on the internet"
                            + (" with a Google account" if member == "allAuthenticatedUsers" else "")
                            + "."
                        ),
                        severity=Severity.CRITICAL,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=project_resource,
                        recommendation=(
                            f"Remove '{member}' from role '{role}' at the "
                            "project level. Use specific IAM members instead."
                        ),
                    ))

            # Check for overprivileged service accounts
            if role in OVERPRIVILEGED_SA_ROLES:
                for member in binding.members:
                    if (
                        member.startswith("serviceAccount:")
                        and not any(
                            agent in member
                            for agent in [
                                "cloudservices",
                                "compute-system",
                                "container-engine-robot",
                                "cloudbuild",
                            ]
                        )
                    ):
                        findings.append(Finding(
                            uid=f"gcp-iam-overprivileged-sa-{hash(member)}-{role.replace('/', '-')}",
                            title="Overprivileged service account",
                            description=(
                                f"Service account '{member}' has "
                                f"overprivileged role '{role}' on project "
                                f"{project_id}."
                            ),
                            severity=Severity.HIGH,
                            provider="gcp",
                            service=self.SERVICE,
                            resource=project_resource,
                            recommendation=(
                                "Replace the broad role with specific, "
                                "fine-grained roles that only grant the "
                                "permissions the service account needs."
                            ),
                        ))

        return findings

    def scan_domain_wide_delegation(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan for service accounts with domain-wide delegation enabled.

        Domain-wide delegation allows a service account to impersonate
        any user in a Google Workspace domain, which is a significant
        security risk if compromised.
        """
        findings: list[Finding] = []
        client = iam_admin_v1.IAMClient(credentials=credentials)

        request = iam_types.ListServiceAccountsRequest(
            name=f"projects/{project_id}",
        )

        try:
            service_accounts = client.list_service_accounts(request=request)
        except (PermissionDenied, Unauthenticated, NotFound) as e:
            logger.error("Cannot list service accounts for delegation check: %s", e)
            return findings

        for sa in service_accounts:
            # Check oauth2ClientId - presence indicates DWD capability
            if sa.oauth2_client_id:
                resource = CloudResource(
                    uid=sa.unique_id,
                    name=sa.email,
                    resource_type="gcp/iam/service-account",
                    region="global",
                    arn=sa.name,
                    tags={},
                )

                findings.append(Finding(
                    uid=f"gcp-iam-dwd-{sa.unique_id}",
                    title="Service account with domain-wide delegation",
                    description=(
                        f"Service account {sa.email} has an OAuth2 client ID "
                        f"({sa.oauth2_client_id}), indicating domain-wide "
                        "delegation may be configured. This allows the SA to "
                        "impersonate any user in the Workspace domain."
                    ),
                    severity=Severity.HIGH,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=resource,
                    recommendation=(
                        "Review whether domain-wide delegation is necessary. "
                        "If not required, remove the client ID from the "
                        "Google Workspace Admin console. Restrict scopes to "
                        "the minimum required."
                    ),
                ))

        return findings
