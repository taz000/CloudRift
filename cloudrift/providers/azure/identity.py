"""Entra ID (Azure Active Directory) security scanner.

Analyses users, service principals, conditional-access policies, and
privileged-role assignments via the Microsoft Graph API.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

try:
    from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
    from azure.identity import DefaultAzureCredential  # noqa: F401 — type hint

    HAS_AZURE = True
except ImportError:
    HAS_AZURE = False

try:
    from msgraph import GraphServiceClient
    from msgraph.generated.models.o_data_errors.o_data_error import ODataError

    HAS_MSGRAPH = True
except ImportError:
    HAS_MSGRAPH = False

logger = logging.getLogger(__name__)

# Well-known Entra ID built-in role template IDs.
PRIVILEGED_ROLE_TEMPLATES: dict[str, str] = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "f28a1f94-e44e-4e09-b5a7-7c0da8b8dbc8": "SharePoint Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "b0f54661-2d74-4c50-afa3-1ec803f12efe": "Billing Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
}

STALE_THRESHOLD_DAYS = 90
GRAPH_SCOPES = ["https://graph.microsoft.com/.default"]


class IdentityScanner:
    """Entra ID (AAD) security scanner using the Microsoft Graph API."""

    service = "identity"

    def __init__(self) -> None:
        self._credential: Any | None = None
        self._subscription_id: str | None = None
        self._graph_client: Any | None = None
        self._findings: list[Finding] = []
        self._tenant_id: str = "unknown"

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all Entra ID checks and return findings."""
        if not HAS_AZURE:
            raise ImportError(
                "azure-identity is required. Install with: pip install azure-identity"
            )

        self._credential = credential
        self._subscription_id = subscription_id
        self._findings = []

        if HAS_MSGRAPH:
            self._graph_client = GraphServiceClient(
                credentials=credential, scopes=GRAPH_SCOPES
            )
        else:
            self._graph_client = None
            logger.warning(
                "msgraph-sdk not installed — falling back to REST-based Graph calls"
            )

        self._resolve_tenant_id()

        self.scan_users()
        self.scan_service_principals()
        self.scan_conditional_access()
        self.scan_privileged_roles()

        return self._findings

    # ------------------------------------------------------------------
    # Tenant ID helper
    # ------------------------------------------------------------------

    def _resolve_tenant_id(self) -> None:
        """Best-effort resolution of the tenant ID for resource ARNs."""
        try:
            if HAS_MSGRAPH and self._graph_client:
                org = self._graph_client.organization.get().value  # type: ignore[union-attr]
                if org:
                    self._tenant_id = org[0].id or "unknown"
            else:
                self._tenant_id = self._graph_rest_get("/v1.0/organization").get(
                    "value", [{}]
                )[0].get("id", "unknown")
        except Exception:  # noqa: BLE001
            logger.debug("Could not resolve tenant ID", exc_info=True)

    # ------------------------------------------------------------------
    # REST fallback helpers
    # ------------------------------------------------------------------

    def _get_graph_token(self) -> str:
        """Acquire a bearer token for Graph API."""
        token = self._credential.get_token("https://graph.microsoft.com/.default")
        return token.token

    def _graph_rest_get(self, path: str, params: dict[str, str] | None = None) -> Any:
        """Simple GET against the Graph REST API."""
        import requests

        url = f"https://graph.microsoft.com{path}"
        headers = {"Authorization": f"Bearer {self._get_graph_token()}"}
        resp = requests.get(url, headers=headers, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def _graph_rest_get_all(self, path: str, params: dict[str, str] | None = None) -> list[dict]:
        """GET with automatic @odata.nextLink pagination."""
        results: list[dict] = []
        data = self._graph_rest_get(path, params)
        results.extend(data.get("value", []))
        while next_link := data.get("@odata.nextLink"):
            import requests

            headers = {"Authorization": f"Bearer {self._get_graph_token()}"}
            resp = requests.get(next_link, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            results.extend(data.get("value", []))
        return results

    # ------------------------------------------------------------------
    # Resource builder
    # ------------------------------------------------------------------

    def _resource(
        self,
        resource_id: str,
        resource_type: str,
        name: str,
        region: str = "global",
    ) -> CloudResource:
        return CloudResource(
            resource_id=resource_id,
            provider="azure",
            service="identity",
            resource_type=resource_type,
            region=region,
            account_id=self._subscription_id or "",
            name=name,
            tags={},
        )

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def scan_users(self) -> None:
        """Check MFA enrolment, stale accounts, and privileged-role membership."""
        logger.info("Scanning Entra ID users")

        try:
            users = self._graph_rest_get_all(
                "/v1.0/users",
                params={
                    "$select": "id,displayName,userPrincipalName,signInActivity,"
                    "accountEnabled,createdDateTime",
                    "$top": "999",
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list users: %s", exc)
            return

        now = datetime.now(timezone.utc)

        # Fetch MFA registration details (requires Reports.Read.All).
        mfa_registered: set[str] = set()
        try:
            mfa_details = self._graph_rest_get_all(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
                params={"$top": "999"},
            )
            for detail in mfa_details:
                methods = detail.get("methodsRegistered", [])
                if any(
                    m in methods
                    for m in (
                        "microsoftAuthenticator",
                        "phoneAuthentication",
                        "fido2",
                        "windowsHelloForBusiness",
                        "softwareOneTimePasscode",
                    )
                ):
                    mfa_registered.add(detail.get("userPrincipalName", ""))
        except Exception:  # noqa: BLE001
            logger.warning("Could not retrieve MFA registration details", exc_info=True)

        for user in users:
            upn = user.get("userPrincipalName", "unknown")
            user_id = user.get("id", upn)
            display_name = user.get("displayName", upn)
            enabled = user.get("accountEnabled", True)

            resource = self._resource(
                resource_id=f"/tenants/{self._tenant_id}/users/{user_id}",
                resource_type="entra_user",
                name=display_name,
            )

            # --- No MFA ---
            if enabled and upn not in mfa_registered:
                self._findings.append(
                    Finding(
                        finding_id=f"azure-identity-no-mfa-{user_id}",
                        provider="azure",
                        service="identity",
                        resource=resource,
                        severity=Severity.HIGH,
                        title="User without MFA enrolled",
                        description=(
                            f"User {upn} does not have any multi-factor "
                            "authentication method registered in Entra ID."
                        ),
                        recommendation=(
                            "Enrol the user in MFA via Entra ID > Security > "
                            "Authentication methods, or enforce MFA through a "
                            "Conditional Access policy."
                        ),
                        metadata={"userPrincipalName": upn},
                    )
                )

            # --- Stale user ---
            sign_in_activity = user.get("signInActivity", {}) or {}
            last_sign_in = sign_in_activity.get("lastSignInDateTime")
            if enabled and last_sign_in:
                try:
                    last_dt = datetime.fromisoformat(last_sign_in.replace("Z", "+00:00"))
                    days_inactive = (now - last_dt).days
                    if days_inactive > STALE_THRESHOLD_DAYS:
                        self._findings.append(
                            Finding(
                                finding_id=f"azure-identity-stale-user-{user_id}",
                                provider="azure",
                                service="identity",
                                resource=resource,
                                severity=Severity.MEDIUM,
                                title="Stale user account",
                                description=(
                                    f"User {upn} has not signed in for "
                                    f"{days_inactive} days (threshold: "
                                    f"{STALE_THRESHOLD_DAYS} days)."
                                ),
                                recommendation=(
                                    "Review the account. Disable or delete it if "
                                    "the user no longer requires access."
                                ),
                                metadata={
                                    "lastSignIn": last_sign_in,
                                    "daysInactive": days_inactive,
                                },
                            )
                        )
                except (ValueError, TypeError):
                    pass

    # ------------------------------------------------------------------
    # Service principals
    # ------------------------------------------------------------------

    def scan_service_principals(self) -> None:
        """Check for overprivileged apps and expired credentials."""
        logger.info("Scanning Entra ID service principals")

        try:
            apps = self._graph_rest_get_all(
                "/v1.0/applications",
                params={
                    "$select": "id,displayName,appId,passwordCredentials,"
                    "keyCredentials,requiredResourceAccess",
                    "$top": "999",
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list applications: %s", exc)
            return

        now = datetime.now(timezone.utc)

        # Microsoft Graph appId for checking high-privilege app roles.
        MSGRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
        HIGH_PRIV_ROLES = {
            # Directory.ReadWrite.All
            "19dbc75e-c2e2-444c-a770-ec69d8559fc7",
            # RoleManagement.ReadWrite.Directory
            "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8",
            # Application.ReadWrite.All
            "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9",
            # Mail.ReadWrite (all mailboxes)
            "e2a3a72e-5f79-4c64-b1b1-878b674786c9",
        }

        for app in apps:
            app_id = app.get("appId", "unknown")
            obj_id = app.get("id", app_id)
            display_name = app.get("displayName", app_id)

            resource = self._resource(
                resource_id=f"/tenants/{self._tenant_id}/applications/{obj_id}",
                resource_type="entra_application",
                name=display_name,
            )

            # --- Expired password credentials ---
            for cred in app.get("passwordCredentials", []) or []:
                end_dt_str = cred.get("endDateTime")
                if end_dt_str:
                    try:
                        end_dt = datetime.fromisoformat(end_dt_str.replace("Z", "+00:00"))
                        if end_dt < now:
                            self._findings.append(
                                Finding(
                                    finding_id=(
                                        f"azure-identity-expired-secret-{obj_id}-"
                                        f"{cred.get('keyId', 'unknown')}"
                                    ),
                                    provider="azure",
                                    service="identity",
                                    resource=resource,
                                    severity=Severity.MEDIUM,
                                    title="Application with expired client secret",
                                    description=(
                                        f"Application '{display_name}' ({app_id}) has an "
                                        f"expired client secret (expired {end_dt_str})."
                                    ),
                                    recommendation=(
                                        "Rotate the expired secret or remove it. "
                                        "Prefer certificate-based credentials."
                                    ),
                                    metadata={
                                        "appId": app_id,
                                        "keyId": cred.get("keyId"),
                                        "endDateTime": end_dt_str,
                                    },
                                )
                            )
                    except (ValueError, TypeError):
                        pass

            # --- Expired key (certificate) credentials ---
            for cred in app.get("keyCredentials", []) or []:
                end_dt_str = cred.get("endDateTime")
                if end_dt_str:
                    try:
                        end_dt = datetime.fromisoformat(end_dt_str.replace("Z", "+00:00"))
                        if end_dt < now:
                            self._findings.append(
                                Finding(
                                    finding_id=(
                                        f"azure-identity-expired-cert-{obj_id}-"
                                        f"{cred.get('keyId', 'unknown')}"
                                    ),
                                    provider="azure",
                                    service="identity",
                                    resource=resource,
                                    severity=Severity.MEDIUM,
                                    title="Application with expired certificate",
                                    description=(
                                        f"Application '{display_name}' ({app_id}) has an "
                                        f"expired certificate credential (expired {end_dt_str})."
                                    ),
                                    recommendation=(
                                        "Replace the expired certificate with a new one."
                                    ),
                                    metadata={
                                        "appId": app_id,
                                        "keyId": cred.get("keyId"),
                                        "endDateTime": end_dt_str,
                                    },
                                )
                            )
                    except (ValueError, TypeError):
                        pass

            # --- Overprivileged application permissions ---
            for access in app.get("requiredResourceAccess", []) or []:
                if access.get("resourceAppId") == MSGRAPH_APP_ID:
                    for role in access.get("resourceAccess", []) or []:
                        if (
                            role.get("type") == "Role"
                            and role.get("id") in HIGH_PRIV_ROLES
                        ):
                            self._findings.append(
                                Finding(
                                    finding_id=(
                                        f"azure-identity-overpriv-app-{obj_id}-"
                                        f"{role.get('id', 'unknown')}"
                                    ),
                                    provider="azure",
                                    service="identity",
                                    resource=resource,
                                    severity=Severity.HIGH,
                                    title="Overprivileged application registration",
                                    description=(
                                        f"Application '{display_name}' ({app_id}) has "
                                        f"a high-privilege application permission "
                                        f"(role ID {role.get('id')}) on Microsoft Graph."
                                    ),
                                    recommendation=(
                                        "Review whether the application truly requires "
                                        "this permission. Apply least-privilege by "
                                        "replacing broad roles with granular delegated "
                                        "permissions where possible."
                                    ),
                                    metadata={
                                        "appId": app_id,
                                        "roleId": role.get("id"),
                                    },
                                )
                            )

    # ------------------------------------------------------------------
    # Conditional access
    # ------------------------------------------------------------------

    def scan_conditional_access(self) -> None:
        """Detect missing or weak conditional-access policies."""
        logger.info("Scanning Entra ID conditional access policies")

        try:
            policies = self._graph_rest_get_all(
                "/v1.0/identity/conditionalAccess/policies",
                params={"$top": "999"},
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list conditional access policies: %s", exc)
            # If we cannot list, the tenant likely has no CA policies at all.
            self._findings.append(
                Finding(
                    finding_id="azure-identity-no-conditional-access",
                    provider="azure",
                    service="identity",
                    resource=self._resource(
                        resource_id=f"/tenants/{self._tenant_id}/conditionalAccess",
                        resource_type="entra_conditional_access",
                        name="Conditional Access",
                    ),
                    severity=Severity.HIGH,
                    title="No Conditional Access policies detected",
                    description=(
                        "Could not retrieve Conditional Access policies. "
                        "The tenant may have no policies configured, or the "
                        "scanner lacks Policy.Read.All permissions."
                    ),
                    recommendation=(
                        "Create Conditional Access policies to enforce MFA, "
                        "block legacy authentication, and restrict risky sign-ins."
                    ),
                    metadata={"error": str(exc)},
                )
            )
            return

        if not policies:
            self._findings.append(
                Finding(
                    finding_id="azure-identity-no-conditional-access",
                    provider="azure",
                    service="identity",
                    resource=self._resource(
                        resource_id=f"/tenants/{self._tenant_id}/conditionalAccess",
                        resource_type="entra_conditional_access",
                        name="Conditional Access",
                    ),
                    severity=Severity.HIGH,
                    title="No Conditional Access policies configured",
                    description=(
                        "The Entra ID tenant has zero Conditional Access "
                        "policies.  This means no MFA enforcement, no sign-in "
                        "risk policies, and no device-compliance controls."
                    ),
                    recommendation=(
                        "Create baseline CA policies: require MFA for all users, "
                        "block legacy authentication, and require compliant devices."
                    ),
                    metadata={},
                )
            )
            return

        # Check whether any enabled policy requires MFA for all users.
        mfa_enforced_all_users = False
        for policy in policies:
            if policy.get("state") != "enabled":
                continue

            conditions = policy.get("conditions", {}) or {}
            users_cond = conditions.get("users", {}) or {}
            grant = policy.get("grantControls", {}) or {}

            include_users = users_cond.get("includeUsers", []) or []
            exclude_groups = users_cond.get("excludeGroups", []) or []
            built_in_controls = grant.get("builtInControls", []) or []

            if "All" in include_users and "mfa" in built_in_controls:
                mfa_enforced_all_users = True

            # Flag policies that exclude groups from MFA.
            if "mfa" in built_in_controls and exclude_groups:
                policy_name = policy.get("displayName", policy.get("id", "unknown"))
                self._findings.append(
                    Finding(
                        finding_id=f"azure-identity-ca-exclude-{policy.get('id', 'unknown')}",
                        provider="azure",
                        service="identity",
                        resource=self._resource(
                            resource_id=(
                                f"/tenants/{self._tenant_id}/conditionalAccess/"
                                f"policies/{policy.get('id', 'unknown')}"
                            ),
                            resource_type="entra_conditional_access_policy",
                            name=policy_name,
                        ),
                        severity=Severity.MEDIUM,
                        title="Conditional Access policy excludes groups from MFA",
                        description=(
                            f"Policy '{policy_name}' requires MFA but excludes "
                            f"{len(exclude_groups)} group(s).  Attackers who "
                            "compromise accounts in excluded groups bypass MFA."
                        ),
                        recommendation=(
                            "Minimise group exclusions. Use break-glass accounts "
                            "in a dedicated exclusion group with monitoring."
                        ),
                        metadata={
                            "policyId": policy.get("id"),
                            "excludedGroupCount": len(exclude_groups),
                        },
                    )
                )

        if not mfa_enforced_all_users:
            self._findings.append(
                Finding(
                    finding_id="azure-identity-no-mfa-policy",
                    provider="azure",
                    service="identity",
                    resource=self._resource(
                        resource_id=f"/tenants/{self._tenant_id}/conditionalAccess",
                        resource_type="entra_conditional_access",
                        name="Conditional Access",
                    ),
                    severity=Severity.HIGH,
                    title="No Conditional Access policy enforces MFA for all users",
                    description=(
                        "No enabled Conditional Access policy requires MFA for "
                        "all users. Users without individual MFA enrolment are "
                        "unprotected."
                    ),
                    recommendation=(
                        "Create a CA policy that includes all users (with minimal "
                        "exclusions) and requires MFA as a grant control."
                    ),
                    metadata={},
                )
            )

    # ------------------------------------------------------------------
    # Privileged roles
    # ------------------------------------------------------------------

    def scan_privileged_roles(self) -> None:
        """Check for permanent (active) privileged-role assignments."""
        logger.info("Scanning Entra ID privileged role assignments")

        try:
            assignments = self._graph_rest_get_all(
                "/v1.0/roleManagement/directory/roleAssignments",
                params={"$expand": "principal", "$top": "999"},
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list role assignments: %s", exc)
            return

        # Fetch role definitions to map roleDefinitionId -> displayName.
        role_map: dict[str, str] = {}
        try:
            role_defs = self._graph_rest_get_all(
                "/v1.0/roleManagement/directory/roleDefinitions",
                params={"$select": "id,displayName,templateId", "$top": "999"},
            )
            for rd in role_defs:
                role_map[rd.get("id", "")] = rd.get("displayName", "Unknown")
        except Exception:  # noqa: BLE001
            logger.warning("Could not load role definitions", exc_info=True)

        for assignment in assignments:
            role_def_id = assignment.get("roleDefinitionId", "")
            role_name = role_map.get(role_def_id, role_def_id)

            # We only care about privileged built-in roles.
            # Match either by template ID in our dict or by displayName.
            is_privileged = (
                role_def_id in PRIVILEGED_ROLE_TEMPLATES
                or role_name in PRIVILEGED_ROLE_TEMPLATES.values()
            )
            if not is_privileged:
                continue

            principal = assignment.get("principal", {}) or {}
            principal_name = principal.get("displayName") or principal.get(
                "userPrincipalName", assignment.get("principalId", "unknown")
            )
            principal_id = assignment.get("principalId", "unknown")

            # Active (permanent) assignments are those without a schedule
            # (i.e., not PIM-eligible). The roleAssignments endpoint returns
            # only active assignments.
            resource = self._resource(
                resource_id=(
                    f"/tenants/{self._tenant_id}/roleAssignments/"
                    f"{assignment.get('id', 'unknown')}"
                ),
                resource_type="entra_role_assignment",
                name=f"{principal_name} -> {role_name}",
            )

            severity = (
                Severity.CRITICAL
                if role_name == "Global Administrator"
                else Severity.HIGH
            )

            self._findings.append(
                Finding(
                    finding_id=(
                        f"azure-identity-permanent-role-{principal_id}-{role_def_id}"
                    ),
                    provider="azure",
                    service="identity",
                    resource=resource,
                    severity=severity,
                    title=f"Permanent '{role_name}' assignment",
                    description=(
                        f"Principal '{principal_name}' ({principal_id}) has a "
                        f"permanently active '{role_name}' role assignment.  "
                        "Permanent privileged roles increase blast radius if "
                        "the account is compromised."
                    ),
                    recommendation=(
                        "Convert the assignment to a PIM-eligible (just-in-time) "
                        "assignment.  Require MFA and approval for activation.  "
                        "Use time-limited activations with a maximum of 8 hours."
                    ),
                    metadata={
                        "principalId": principal_id,
                        "principalName": principal_name,
                        "roleName": role_name,
                        "roleDefinitionId": role_def_id,
                        "assignmentType": "permanent",
                    },
                )
            )
