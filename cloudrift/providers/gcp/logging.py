"""GCP Cloud Audit Logs security scanner - audit config, sinks, and metrics."""

from __future__ import annotations

import logging as stdlib_logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = stdlib_logging.getLogger(__name__)

try:
    from google.cloud import logging_v2
    from google.cloud.logging_v2 import types as logging_types
    HAS_LOGGING = True
except ImportError:
    HAS_LOGGING = False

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

# Required audit log types
REQUIRED_AUDIT_LOG_TYPES = frozenset({
    "ADMIN_READ",
    "DATA_READ",
    "DATA_WRITE",
})

# Security-critical log filters that should NOT be excluded
SECURITY_LOG_PATTERNS = [
    "protoPayload.methodName=",
    "SetIamPolicy",
    "CreateServiceAccount",
    "DeleteServiceAccount",
    "CreateServiceAccountKey",
    "SetFirewallRule",
    "InsertFirewallRule",
    "DeleteFirewallRule",
    "compute.instances.setMetadata",
    "storage.setIamPermissions",
    "cloudsql.instances",
]

# Key security metrics that should exist
RECOMMENDED_METRICS = [
    {
        "name": "iam-policy-changes",
        "pattern": "SetIamPolicy",
        "description": "IAM policy changes",
    },
    {
        "name": "audit-config-changes",
        "pattern": "SetAuditConfig",
        "description": "Audit configuration changes",
    },
    {
        "name": "custom-role-changes",
        "pattern": "CreateRole OR UpdateRole OR DeleteRole",
        "description": "Custom IAM role changes",
    },
    {
        "name": "firewall-rule-changes",
        "pattern": "compute.firewalls",
        "description": "Firewall rule changes",
    },
    {
        "name": "network-route-changes",
        "pattern": "compute.routes",
        "description": "VPC network route changes",
    },
    {
        "name": "network-changes",
        "pattern": "compute.networks",
        "description": "VPC network changes",
    },
    {
        "name": "storage-iam-changes",
        "pattern": "storage.setIamPermissions",
        "description": "Cloud Storage IAM changes",
    },
    {
        "name": "sql-config-changes",
        "pattern": "cloudsql.instances.update",
        "description": "Cloud SQL configuration changes",
    },
]


class LoggingScanner:
    """Scans Cloud Audit Logs configuration for security issues.

    Checks audit log enablement, log sinks, exclusion filters,
    and log-based alerting metrics.
    """

    SERVICE = "logging"

    def scan(
        self,
        project_id: str,
        credentials: Any,
        rule_engine: Any | None = None,
        regions: list[str] | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all logging and audit security checks.

        Args:
            project_id: GCP project ID to scan.
            credentials: Authenticated Google credentials.
            rule_engine: Optional rule engine for custom evaluations.
            regions: Ignored for logging (global service).

        Returns:
            List of logging-related security findings.
        """
        if not HAS_LOGGING:
            logger.warning(
                "google-cloud-logging not installed. "
                "Install with: pip install google-cloud-logging"
            )
            return []

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_audit_config(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning audit config: %s", e)

        try:
            findings.extend(self.scan_sinks(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning log sinks: %s", e)

        try:
            findings.extend(self.scan_metrics(project_id, credentials))
        except Exception as e:
            logger.error("Error scanning log metrics: %s", e)

        return findings

    def scan_audit_config(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan project audit log configuration.

        Checks:
        - Whether all audit log types are enabled (ADMIN_READ, DATA_READ, DATA_WRITE)
        - Exempted members from audit logging
        """
        findings: list[Finding] = []

        if not HAS_RESOURCE_MANAGER:
            logger.warning("Resource Manager SDK not available, skipping audit config scan")
            return findings

        client = resourcemanager_v3.ProjectsClient(credentials=credentials)

        try:
            policy = client.get_iam_policy(
                request={"resource": f"projects/{project_id}"}
            )
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied getting IAM policy for audit config: %s", e)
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

        # Check audit configs from IAM policy
        audit_configs = policy.audit_configs or []

        if not audit_configs:
            findings.append(Finding(
                uid=f"gcp-logging-no-audit-config-{project_id}",
                title="No audit logging configuration found",
                description=(
                    f"Project {project_id} has no audit logging configuration. "
                    "Data access audit logs may not be enabled, leaving gaps "
                    "in visibility."
                ),
                severity=Severity.HIGH,
                provider="gcp",
                service=self.SERVICE,
                resource=project_resource,
                recommendation=(
                    "Configure audit logging for all services with "
                    "ADMIN_READ, DATA_READ, and DATA_WRITE log types enabled."
                ),
            ))
            return findings

        # Check for allServices default config
        has_default_config = False
        for audit_config in audit_configs:
            service = audit_config.service

            if service == "allServices":
                has_default_config = True

            # Check which log types are enabled
            enabled_types: set[str] = set()
            for log_config in audit_config.audit_log_configs or []:
                log_type = log_config.log_type
                # Map enum values to string names
                type_name = str(log_type).split(".")[-1] if "." in str(log_type) else str(log_type)
                enabled_types.add(type_name)

                # Check for exempted members
                exempted = list(log_config.exempted_members) if log_config.exempted_members else []
                if exempted:
                    findings.append(Finding(
                        uid=f"gcp-logging-exempt-members-{service}-{type_name}",
                        title="Members exempted from audit logging",
                        description=(
                            f"Service '{service}' has {len(exempted)} "
                            f"member(s) exempted from {type_name} audit "
                            f"logging: {', '.join(exempted[:3])}"
                            + (f" and {len(exempted) - 3} more" if len(exempted) > 3 else "")
                            + ". Exempted members' actions are not logged."
                        ),
                        severity=Severity.MEDIUM,
                        provider="gcp",
                        service=self.SERVICE,
                        resource=project_resource,
                        recommendation=(
                            "Remove audit log exemptions unless absolutely "
                            "necessary. All actions should be logged for "
                            "security monitoring."
                        ),
                    ))

            # Check for missing log types
            missing_types = REQUIRED_AUDIT_LOG_TYPES - enabled_types
            if missing_types and service == "allServices":
                findings.append(Finding(
                    uid=f"gcp-logging-missing-types-{service}",
                    title="Audit log types not fully enabled",
                    description=(
                        f"Service '{service}' is missing audit log types: "
                        f"{', '.join(sorted(missing_types))}. Incomplete "
                        "audit logging reduces security visibility."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=project_resource,
                    recommendation=(
                        "Enable all audit log types (ADMIN_READ, DATA_READ, "
                        "DATA_WRITE) for comprehensive audit coverage."
                    ),
                ))

        if not has_default_config:
            findings.append(Finding(
                uid=f"gcp-logging-no-default-audit-{project_id}",
                title="No default audit config for all services",
                description=(
                    f"Project {project_id} does not have a default audit "
                    "configuration covering 'allServices'. Only individually "
                    "configured services have audit logging."
                ),
                severity=Severity.MEDIUM,
                provider="gcp",
                service=self.SERVICE,
                resource=project_resource,
                recommendation=(
                    "Add an audit configuration for 'allServices' to ensure "
                    "all GCP services have audit logging enabled by default."
                ),
            ))

        return findings

    def scan_sinks(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan log sinks for security issues.

        Checks:
        - Existence of log sinks (for log export/retention)
        - Sink destinations are configured
        - Exclusion filters that may remove security-relevant logs
        """
        findings: list[Finding] = []
        client = logging_v2.ConfigServiceV2Client(credentials=credentials)
        parent = f"projects/{project_id}"

        project_resource = CloudResource(
            uid=project_id,
            name=project_id,
            resource_type="gcp/project",
            region="global",
            arn=f"projects/{project_id}",
            tags={},
        )

        try:
            request = logging_types.ListSinksRequest(parent=parent)
            sinks = list(client.list_sinks(request=request))
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing log sinks: %s", e)
            return findings

        # Filter out the default _Default and _Required sinks
        custom_sinks = [
            s for s in sinks
            if s.name not in ("_Default", "_Required")
        ]

        if not custom_sinks:
            findings.append(Finding(
                uid=f"gcp-logging-no-custom-sinks-{project_id}",
                title="No custom log sinks configured",
                description=(
                    f"Project {project_id} has no custom log sinks. "
                    "Logs are only retained in Cloud Logging with default "
                    "retention. Consider exporting to Cloud Storage, "
                    "BigQuery, or Pub/Sub for long-term retention."
                ),
                severity=Severity.MEDIUM,
                provider="gcp",
                service=self.SERVICE,
                resource=project_resource,
                recommendation=(
                    "Create log sinks to export security-relevant logs "
                    "to Cloud Storage (long-term), BigQuery (analysis), "
                    "or Pub/Sub (real-time processing)."
                ),
            ))

        # Check all sinks for exclusion filters
        for sink in sinks:
            if not sink.exclusions:
                continue

            for exclusion in sink.exclusions:
                if exclusion.disabled:
                    continue

                exclusion_filter = exclusion.filter or ""
                # Check if exclusion might remove security events
                for pattern in SECURITY_LOG_PATTERNS:
                    if pattern.lower() in exclusion_filter.lower():
                        sink_resource = CloudResource(
                            uid=f"{project_id}-sink-{sink.name}",
                            name=sink.name,
                            resource_type="gcp/logging/sink",
                            region="global",
                            arn=f"projects/{project_id}/sinks/{sink.name}",
                            tags={},
                        )

                        findings.append(Finding(
                            uid=f"gcp-logging-exclusion-security-{sink.name}-{exclusion.name}",
                            title="Log exclusion may filter security events",
                            description=(
                                f"Sink '{sink.name}' has exclusion "
                                f"'{exclusion.name}' with filter that "
                                f"matches security pattern '{pattern}'. "
                                "This may prevent security-critical events "
                                "from being logged."
                            ),
                            severity=Severity.HIGH,
                            provider="gcp",
                            service=self.SERVICE,
                            resource=sink_resource,
                            recommendation=(
                                "Review and modify the exclusion filter to "
                                "ensure security-relevant log entries are "
                                "not being excluded."
                            ),
                        ))
                        break  # One finding per exclusion is enough

        return findings

    def scan_metrics(
        self, project_id: str, credentials: Any
    ) -> list[Finding]:
        """Scan for log-based metrics covering key security events.

        Checks for the existence of metrics that monitor critical
        security events like IAM changes, firewall modifications, etc.
        """
        findings: list[Finding] = []
        client = logging_v2.MetricsServiceV2Client(credentials=credentials)
        parent = f"projects/{project_id}"

        project_resource = CloudResource(
            uid=project_id,
            name=project_id,
            resource_type="gcp/project",
            region="global",
            arn=f"projects/{project_id}",
            tags={},
        )

        try:
            request = logging_types.ListLogMetricsRequest(parent=parent)
            metrics = list(client.list_log_metrics(request=request))
        except (PermissionDenied, Unauthenticated) as e:
            logger.error("Permission denied listing log metrics: %s", e)
            return findings

        # Build a set of all metric filter patterns for quick lookup
        existing_filters = set()
        for metric in metrics:
            if metric.filter:
                existing_filters.add(metric.filter.lower())

        # Check for recommended security metrics
        for recommended in RECOMMENDED_METRICS:
            pattern = recommended["pattern"].lower()
            # Check if any existing metric covers this pattern
            has_metric = any(
                pattern in existing_filter
                for existing_filter in existing_filters
            )

            if not has_metric:
                findings.append(Finding(
                    uid=f"gcp-logging-no-metric-{recommended['name']}",
                    title=f"No log metric for {recommended['description']}",
                    description=(
                        f"No log-based metric exists to monitor "
                        f"{recommended['description']} in project "
                        f"{project_id}. Without metrics, alerting on "
                        "these security events is not possible."
                    ),
                    severity=Severity.MEDIUM,
                    provider="gcp",
                    service=self.SERVICE,
                    resource=project_resource,
                    recommendation=(
                        f"Create a log-based metric with filter matching "
                        f"'{recommended['pattern']}' and configure an "
                        "alerting policy to notify on these events."
                    ),
                ))

        return findings
