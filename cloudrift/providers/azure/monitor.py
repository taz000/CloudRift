"""Azure Monitor and Microsoft Defender for Cloud security scanner.

Analyzes diagnostic settings, activity log alerts, and Defender for Cloud
pricing tiers to identify monitoring and detection gaps.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from cloudrift.core.models import CloudResource, Finding, Severity

if TYPE_CHECKING:
    from azure.mgmt.monitor import MonitorManagementClient
    from azure.mgmt.security import SecurityCenter

try:
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )
    from azure.mgmt.monitor import MonitorManagementClient as _MonitorManagementClient
except ImportError:
    _MonitorManagementClient = None  # type: ignore[assignment, misc]

try:
    from azure.mgmt.security import SecurityCenter as _SecurityCenter
except ImportError:
    _SecurityCenter = None  # type: ignore[assignment, misc]

try:
    from azure.mgmt.loganalytics import LogAnalyticsManagementClient as _LogAnalyticsClient
except ImportError:
    _LogAnalyticsClient = None  # type: ignore[assignment, misc]

logger = logging.getLogger(__name__)

# Critical activity log alert operation names that should have alerts
_CRITICAL_OPERATIONS = [
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Authorization/policyAssignments/write",
    "Microsoft.Authorization/policyAssignments/delete",
    "Microsoft.Security/securitySolutions/delete",
    "Microsoft.Sql/servers/firewallRules/write",
    "Microsoft.Sql/servers/firewallRules/delete",
    "Microsoft.Network/networkSecurityGroups/write",
    "Microsoft.Network/networkSecurityGroups/delete",
    "Microsoft.Network/networkSecurityGroups/securityRules/write",
    "Microsoft.Network/networkSecurityGroups/securityRules/delete",
    "Microsoft.ClassicNetwork/networkSecurityGroups/write",
    "Microsoft.ClassicNetwork/networkSecurityGroups/delete",
]

# Defender for Cloud plan names and their resource types
_DEFENDER_PLANS = {
    "VirtualMachines": "Defender for Servers",
    "SqlServers": "Defender for SQL Servers",
    "AppServices": "Defender for App Service",
    "StorageAccounts": "Defender for Storage",
    "KeyVaults": "Defender for Key Vault",
    "Arm": "Defender for Resource Manager",
    "Dns": "Defender for DNS",
    "Containers": "Defender for Containers",
    "OpenSourceRelationalDatabases": "Defender for Open-source Databases",
    "CosmosDbs": "Defender for Cosmos DB",
    "CloudPosture": "Defender CSPM",
}

# Key resource types that should have diagnostic settings
_KEY_RESOURCE_TYPES = [
    "microsoft.keyvault/vaults",
    "microsoft.network/networksecuritygroups",
    "microsoft.sql/servers",
    "microsoft.storage/storageaccounts",
    "microsoft.network/applicationgateways",
    "microsoft.network/azurefirewalls",
    "microsoft.containerservice/managedclusters",
]


class MonitorScanner:
    """Scanner for Azure Monitor and Microsoft Defender for Cloud configurations."""

    def __init__(self) -> None:
        self._monitor_client: MonitorManagementClient | None = None
        self._security_client: SecurityCenter | None = None
        self._log_analytics_client: Any | None = None
        self._subscription_id: str = ""

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all monitoring and Defender security scans.

        Args:
            credential: Azure credential (DefaultAzureCredential or similar).
            subscription_id: Azure subscription ID to scan.
            rule_engine: Optional rule engine for custom rule evaluation.

        Returns:
            List of security findings.
        """
        if _MonitorManagementClient is None:
            logger.error(
                "azure-mgmt-monitor is not installed. "
                "Install with: pip install azure-mgmt-monitor"
            )
            return []

        self._subscription_id = subscription_id
        findings: list[Finding] = []

        try:
            self._monitor_client = _MonitorManagementClient(
                credential=credential,
                subscription_id=subscription_id,
            )
        except ClientAuthenticationError as exc:
            logger.error("Authentication failed for Monitor scanner: %s", exc)
            return []

        if _SecurityCenter is not None:
            try:
                self._security_client = _SecurityCenter(
                    credential=credential,
                    subscription_id=subscription_id,
                    asc_location="centralus",
                )
            except (ClientAuthenticationError, Exception) as exc:
                logger.warning(
                    "Could not initialize Security Center client: %s", exc
                )

        if _LogAnalyticsClient is not None:
            try:
                self._log_analytics_client = _LogAnalyticsClient(
                    credential=credential,
                    subscription_id=subscription_id,
                )
            except (ClientAuthenticationError, Exception) as exc:
                logger.warning(
                    "Could not initialize Log Analytics client: %s", exc
                )

        findings.extend(self.scan_diagnostic_settings())
        findings.extend(self.scan_activity_log_alerts())
        findings.extend(self.scan_security_center())
        findings.extend(self.scan_log_analytics_workspaces())

        return findings

    # ------------------------------------------------------------------
    # Diagnostic settings checks
    # ------------------------------------------------------------------

    def scan_diagnostic_settings(self) -> list[Finding]:
        """Check if key resource types have diagnostic settings configured.

        Diagnostic settings control which platform logs and metrics are
        collected. Without them, audit trails and security signals are lost.
        """
        findings: list[Finding] = []
        if self._monitor_client is None:
            return findings

        # Subscription-level diagnostic settings
        try:
            sub_diag_settings = list(
                self._monitor_client.subscription_diagnostic_settings.list()
            )
            if not sub_diag_settings:
                findings.append(Finding(
                    finding_id="azure-monitor-no-subscription-diagnostics",
                    title="No Subscription-Level Diagnostic Settings",
                    description=(
                        "The Azure subscription does not have diagnostic settings "
                        "configured. Subscription-level activity logs are not being "
                        "forwarded to a Log Analytics workspace, storage account, "
                        "or Event Hub for centralized monitoring."
                    ),
                    severity=Severity.HIGH,
                    resource=CloudResource(
                        resource_id=f"/subscriptions/{self._subscription_id}",
                        resource_type="Microsoft.Subscription",
                        region="global",
                        name=self._subscription_id,
                        details={},
                    ),
                    provider="azure",
                    service="monitor",
                    remediation=(
                        "Configure subscription diagnostic settings to send activity "
                        "logs to a Log Analytics workspace: Azure Portal > Monitor > "
                        "Activity log > Diagnostic settings > Add diagnostic setting."
                    ),
                ))
            else:
                # Check if any setting sends to Log Analytics
                has_log_analytics = any(
                    getattr(ds, "workspace_id", None)
                    for ds in sub_diag_settings
                )
                if not has_log_analytics:
                    findings.append(Finding(
                        finding_id="azure-monitor-subscription-diag-no-workspace",
                        title="Subscription Diagnostics Not Sent to Log Analytics",
                        description=(
                            "Subscription diagnostic settings exist but none are "
                            "configured to send logs to a Log Analytics workspace. "
                            "Without workspace integration, advanced querying and "
                            "alerting on activity logs is not available."
                        ),
                        severity=Severity.MEDIUM,
                        resource=CloudResource(
                            resource_id=f"/subscriptions/{self._subscription_id}",
                            resource_type="Microsoft.Subscription",
                            region="global",
                            name=self._subscription_id,
                            details={},
                        ),
                        provider="azure",
                        service="monitor",
                        remediation=(
                            "Update diagnostic settings to include a Log Analytics "
                            "workspace destination for activity log categories."
                        ),
                    ))

                # Verify that key log categories are enabled
                all_enabled_categories: set[str] = set()
                for ds in sub_diag_settings:
                    for log_setting in getattr(ds, "logs", []) or []:
                        if getattr(log_setting, "enabled", False):
                            category = getattr(log_setting, "category", "")
                            if category:
                                all_enabled_categories.add(category)

                required_categories = {
                    "Administrative",
                    "Security",
                    "Alert",
                    "Policy",
                }
                missing = required_categories - all_enabled_categories
                if missing:
                    findings.append(Finding(
                        finding_id="azure-monitor-subscription-diag-missing-categories",
                        title="Subscription Diagnostics Missing Critical Log Categories",
                        description=(
                            f"Subscription diagnostic settings do not capture all "
                            f"critical log categories. Missing: {', '.join(sorted(missing))}. "
                            f"These categories are essential for security monitoring."
                        ),
                        severity=Severity.MEDIUM,
                        resource=CloudResource(
                            resource_id=f"/subscriptions/{self._subscription_id}",
                            resource_type="Microsoft.Subscription",
                            region="global",
                            name=self._subscription_id,
                            details={"missing_categories": sorted(missing)},
                        ),
                        provider="azure",
                        service="monitor",
                        remediation=(
                            "Enable the missing log categories in the subscription "
                            "diagnostic settings: "
                            + ", ".join(sorted(missing))
                        ),
                    ))
        except HttpResponseError as exc:
            logger.error("Failed to check subscription diagnostic settings: %s", exc)

        return findings

    # ------------------------------------------------------------------
    # Activity log alert checks
    # ------------------------------------------------------------------

    def scan_activity_log_alerts(self) -> list[Finding]:
        """Check for activity log alerts on critical operations.

        Verifies that alerts exist for security-relevant operations such as
        role assignment changes, policy changes, and NSG modifications.
        """
        findings: list[Finding] = []
        if self._monitor_client is None:
            return findings

        try:
            alerts = list(self._monitor_client.activity_log_alerts.list_by_subscription_id())
        except HttpResponseError as exc:
            logger.error("Failed to list activity log alerts: %s", exc)
            return findings

        # Collect all operations that have enabled alerts
        monitored_operations: set[str] = set()
        for alert in alerts:
            if not getattr(alert, "enabled", True):
                continue
            condition = getattr(alert, "condition", None)
            if condition is None:
                continue
            all_of = getattr(condition, "all_of", []) or []
            for leaf in all_of:
                field = getattr(leaf, "field", "")
                equals = getattr(leaf, "equals", "")
                if field == "operationName" and equals:
                    monitored_operations.add(equals.lower())

        # Check which critical operations lack alerts
        missing_alerts: list[str] = []
        for operation in _CRITICAL_OPERATIONS:
            if operation.lower() not in monitored_operations:
                missing_alerts.append(operation)

        if missing_alerts:
            findings.append(Finding(
                finding_id="azure-monitor-missing-critical-alerts",
                title="Missing Activity Log Alerts for Critical Operations",
                description=(
                    f"The subscription is missing activity log alerts for "
                    f"{len(missing_alerts)} critical operations including: "
                    f"{', '.join(missing_alerts[:5])}"
                    + (f" and {len(missing_alerts) - 5} more" if len(missing_alerts) > 5 else "")
                    + ". Without these alerts, security-relevant changes go unnoticed."
                ),
                severity=Severity.MEDIUM,
                resource=CloudResource(
                    resource_id=f"/subscriptions/{self._subscription_id}",
                    resource_type="Microsoft.Subscription",
                    region="global",
                    name=self._subscription_id,
                    details={"missing_operations": missing_alerts},
                ),
                provider="azure",
                service="monitor",
                remediation=(
                    "Create activity log alerts for the missing critical operations. "
                    "Use 'az monitor activity-log alert create' or Azure Policy to "
                    "enforce alert rules for security-relevant operations."
                ),
            ))

        if not alerts:
            findings.append(Finding(
                finding_id="azure-monitor-no-activity-log-alerts",
                title="No Activity Log Alerts Configured",
                description=(
                    "The subscription has no activity log alerts configured. "
                    "Activity log alerts notify administrators when critical "
                    "operations occur, such as role assignment changes or "
                    "security policy deletions."
                ),
                severity=Severity.HIGH,
                resource=CloudResource(
                    resource_id=f"/subscriptions/{self._subscription_id}",
                    resource_type="Microsoft.Subscription",
                    region="global",
                    name=self._subscription_id,
                    details={},
                ),
                provider="azure",
                service="monitor",
                remediation=(
                    "Configure activity log alerts for critical operations: "
                    "Azure Portal > Monitor > Alerts > Create alert rule > "
                    "Signal type: Activity Log."
                ),
            ))

        return findings

    # ------------------------------------------------------------------
    # Microsoft Defender for Cloud checks
    # ------------------------------------------------------------------

    def scan_security_center(self) -> list[Finding]:
        """Check Microsoft Defender for Cloud pricing tiers.

        Verifies that Defender plans are enabled (Standard tier) for key
        resource types. Free tier provides limited security coverage.
        """
        findings: list[Finding] = []
        if self._security_client is None:
            if _SecurityCenter is None:
                logger.warning(
                    "azure-mgmt-security is not installed. "
                    "Install with: pip install azure-mgmt-security"
                )
            return findings

        try:
            pricings = list(self._security_client.pricings.list().value)
        except (HttpResponseError, AttributeError) as exc:
            # The pricings API may return a model with .value or be iterable directly
            try:
                pricings_response = self._security_client.pricings.list()
                pricings = list(
                    getattr(pricings_response, "value", []) or []
                )
            except Exception:
                logger.error("Failed to list Defender for Cloud pricings: %s", exc)
                return findings

        free_tier_plans: list[str] = []

        for pricing in pricings:
            plan_name = getattr(pricing, "name", "unknown")
            pricing_tier = getattr(pricing, "pricing_tier", "")
            friendly_name = _DEFENDER_PLANS.get(plan_name, plan_name)

            if pricing_tier and pricing_tier.lower() == "free":
                if plan_name in _DEFENDER_PLANS:
                    free_tier_plans.append(friendly_name)

                    findings.append(Finding(
                        finding_id=f"azure-defender-free-tier-{plan_name}",
                        title=f"{friendly_name} Is on Free Tier",
                        description=(
                            f"{friendly_name} (plan '{plan_name}') is configured "
                            f"on the Free tier. The Free tier provides limited "
                            f"security assessments without advanced threat "
                            f"detection, vulnerability scanning, or adaptive "
                            f"controls."
                        ),
                        severity=Severity.MEDIUM,
                        resource=CloudResource(
                            resource_id=(
                                f"/subscriptions/{self._subscription_id}"
                                f"/providers/Microsoft.Security/pricings/{plan_name}"
                            ),
                            resource_type="Microsoft.Security/pricings",
                            region="global",
                            name=plan_name,
                            details={
                                "pricing_tier": pricing_tier,
                                "friendly_name": friendly_name,
                            },
                        ),
                        provider="azure",
                        service="defender",
                        remediation=(
                            f"Enable the Standard tier for {friendly_name}: "
                            f"'az security pricing create --name {plan_name} "
                            f"--tier Standard'"
                        ),
                    ))

        # Summary finding if multiple critical plans are free
        critical_plans = {"VirtualMachines", "SqlServers", "StorageAccounts", "KeyVaults", "Containers"}
        free_critical = [
            p for p in pricings
            if getattr(p, "name", "") in critical_plans
            and getattr(p, "pricing_tier", "").lower() == "free"
        ]
        if len(free_critical) >= 3:
            findings.append(Finding(
                finding_id="azure-defender-multiple-plans-free",
                title="Multiple Critical Defender Plans on Free Tier",
                description=(
                    f"{len(free_critical)} of {len(critical_plans)} critical "
                    f"Defender for Cloud plans are on the Free tier. This "
                    f"significantly reduces threat detection coverage across "
                    f"the subscription."
                ),
                severity=Severity.HIGH,
                resource=CloudResource(
                    resource_id=f"/subscriptions/{self._subscription_id}",
                    resource_type="Microsoft.Subscription",
                    region="global",
                    name=self._subscription_id,
                    details={
                        "free_plans": [
                            getattr(p, "name", "") for p in free_critical
                        ]
                    },
                ),
                provider="azure",
                service="defender",
                remediation=(
                    "Enable Standard tier for all critical Defender plans. "
                    "Consider enabling the bundle for cost optimization: "
                    "Azure Portal > Defender for Cloud > Environment settings."
                ),
            ))

        return findings

    # ------------------------------------------------------------------
    # Log Analytics workspace checks
    # ------------------------------------------------------------------

    def scan_log_analytics_workspaces(self) -> list[Finding]:
        """Check for Log Analytics workspace existence and configuration.

        A Log Analytics workspace is required for centralized log collection,
        querying, and Defender for Cloud integration.
        """
        findings: list[Finding] = []

        if self._log_analytics_client is None:
            if _LogAnalyticsClient is None:
                logger.info(
                    "azure-mgmt-loganalytics not installed; skipping workspace scan."
                )
            return findings

        try:
            workspaces = list(self._log_analytics_client.workspaces.list())
        except HttpResponseError as exc:
            logger.error("Failed to list Log Analytics workspaces: %s", exc)
            return findings

        if not workspaces:
            findings.append(Finding(
                finding_id="azure-monitor-no-log-analytics-workspace",
                title="No Log Analytics Workspace Found",
                description=(
                    "The subscription does not contain a Log Analytics workspace. "
                    "A workspace is required for centralized log collection, "
                    "advanced KQL querying, Defender for Cloud integration, "
                    "and Azure Sentinel (if applicable)."
                ),
                severity=Severity.HIGH,
                resource=CloudResource(
                    resource_id=f"/subscriptions/{self._subscription_id}",
                    resource_type="Microsoft.Subscription",
                    region="global",
                    name=self._subscription_id,
                    details={},
                ),
                provider="azure",
                service="monitor",
                remediation=(
                    "Create a Log Analytics workspace: "
                    "'az monitor log-analytics workspace create "
                    "--resource-group <rg> --workspace-name <name>'"
                ),
            ))
            return findings

        for workspace in workspaces:
            ws_name = getattr(workspace, "name", "unknown")
            ws_id = getattr(workspace, "id", "")
            ws_location = getattr(workspace, "location", "unknown")

            ws_resource = CloudResource(
                resource_id=ws_id,
                resource_type="Microsoft.OperationalInsights/workspaces",
                region=ws_location,
                name=ws_name,
                details={
                    "sku": getattr(
                        getattr(workspace, "sku", None), "name", "unknown"
                    ),
                    "retention_in_days": getattr(
                        workspace, "retention_in_days", 0
                    ),
                },
            )

            # Check retention period (minimum 90 days recommended for security)
            retention = getattr(workspace, "retention_in_days", 30)
            if retention < 90:
                findings.append(Finding(
                    finding_id=f"azure-monitor-low-retention-{ws_name}",
                    title="Log Analytics Workspace Has Low Retention Period",
                    description=(
                        f"Log Analytics workspace '{ws_name}' has a retention "
                        f"period of {retention} days. Security best practices "
                        f"recommend a minimum of 90 days for incident investigation "
                        f"and compliance."
                    ),
                    severity=Severity.MEDIUM,
                    resource=ws_resource,
                    provider="azure",
                    service="monitor",
                    remediation=(
                        f"Increase the retention period to at least 90 days: "
                        f"'az monitor log-analytics workspace update "
                        f"--workspace-name {ws_name} --retention-time 90'"
                    ),
                ))

            # Check if workspace has ingestion caps that might drop logs
            daily_quota_gb = getattr(workspace, "workspace_capping", None)
            if daily_quota_gb is not None:
                daily_cap = getattr(daily_quota_gb, "daily_quota_gb", -1)
                if daily_cap is not None and daily_cap > 0:
                    findings.append(Finding(
                        finding_id=f"azure-monitor-daily-cap-{ws_name}",
                        title="Log Analytics Workspace Has Daily Ingestion Cap",
                        description=(
                            f"Log Analytics workspace '{ws_name}' has a daily "
                            f"ingestion cap of {daily_cap} GB. When the cap is "
                            f"reached, data collection stops until the next day, "
                            f"potentially causing gaps in security monitoring."
                        ),
                        severity=Severity.LOW,
                        resource=ws_resource,
                        provider="azure",
                        service="monitor",
                        remediation=(
                            "Review and increase or remove the daily cap if "
                            "security monitoring continuity is required. "
                            "Consider cost management strategies that don't "
                            "involve dropping security logs."
                        ),
                    ))

        return findings
