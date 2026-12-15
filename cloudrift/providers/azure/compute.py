"""Azure Compute scanner — VMs, disks, and scale sets security analysis."""

from __future__ import annotations

import logging
from typing import Any

from cloudrift.core.models import CloudResource, Finding, Severity

logger = logging.getLogger(__name__)

try:
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.network import NetworkManagementClient
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )

    HAS_AZURE_COMPUTE = True
except ImportError:
    HAS_AZURE_COMPUTE = False

# Extensions that may expose sensitive data or provide RCE vectors
SENSITIVE_EXTENSIONS = {
    "vmaccess",
    "vmAccessForLinux",
    "customscript",
    "customscriptextension",
    "customscriptforlinux",
    "bginfo",
    "diagnosticsettings",
    "managedidentityextensionforlinux",
    "managedidentityextensionforwindows",
    "resetaccess",
}


class ComputeScanner:
    """Scans Azure compute resources for security misconfigurations."""

    def __init__(self) -> None:
        self._compute_client: ComputeManagementClient | None = None
        self._network_client: NetworkManagementClient | None = None
        self._subscription_id: str = ""

    def scan(
        self,
        credential: Any,
        subscription_id: str,
        rule_engine: Any | None = None,
        **kwargs: Any,
    ) -> list[Finding]:
        """Run all compute security scans and return findings."""
        if not HAS_AZURE_COMPUTE:
            logger.error(
                "azure-mgmt-compute or azure-mgmt-network SDK not installed. "
                "Install with: pip install azure-mgmt-compute azure-mgmt-network"
            )
            return []

        self._subscription_id = subscription_id
        self._compute_client = ComputeManagementClient(credential, subscription_id)
        self._network_client = NetworkManagementClient(credential, subscription_id)

        findings: list[Finding] = []

        try:
            findings.extend(self.scan_virtual_machines())
        except ClientAuthenticationError:
            logger.error("Authentication failed for VM scan")
        except HttpResponseError as exc:
            logger.error("API error scanning VMs: %s", exc.message)

        try:
            findings.extend(self.scan_disks())
        except ClientAuthenticationError:
            logger.error("Authentication failed for disk scan")
        except HttpResponseError as exc:
            logger.error("API error scanning disks: %s", exc.message)

        try:
            findings.extend(self.scan_scale_sets())
        except ClientAuthenticationError:
            logger.error("Authentication failed for VMSS scan")
        except HttpResponseError as exc:
            logger.error("API error scanning scale sets: %s", exc.message)

        return findings

    # ------------------------------------------------------------------
    # Virtual Machines
    # ------------------------------------------------------------------

    def scan_virtual_machines(self) -> list[Finding]:
        """List all VMs and check for security misconfigurations."""
        assert self._compute_client is not None
        assert self._network_client is not None

        findings: list[Finding] = []

        for vm in self._compute_client.virtual_machines.list_all():
            resource_group = _resource_group_from_id(vm.id)
            resource = CloudResource(
                resource_id=vm.id,
                resource_type="azure.compute.virtual_machine",
                name=vm.name,
                region=vm.location,
                metadata={
                    "resource_group": resource_group,
                    "vm_size": vm.hardware_profile.vm_size if vm.hardware_profile else None,
                    "os_type": (
                        vm.storage_profile.os_disk.os_type.value
                        if vm.storage_profile and vm.storage_profile.os_disk and vm.storage_profile.os_disk.os_type
                        else None
                    ),
                },
            )

            # --- Check for public IP addresses ---
            if vm.network_profile and vm.network_profile.network_interfaces:
                for nic_ref in vm.network_profile.network_interfaces:
                    nic_rg = _resource_group_from_id(nic_ref.id)
                    nic_name = _resource_name_from_id(nic_ref.id)
                    try:
                        nic = self._network_client.network_interfaces.get(
                            nic_rg, nic_name
                        )
                    except (HttpResponseError, ResourceNotFoundError):
                        continue

                    # Check NSG association
                    if nic.network_security_group is None:
                        findings.append(
                            Finding(
                                finding_id=f"azure-compute-no-nsg-{vm.name}-{nic_name}",
                                title=f"VM NIC '{nic_name}' has no NSG attached",
                                description=(
                                    f"Network interface '{nic_name}' on VM '{vm.name}' "
                                    f"in resource group '{resource_group}' has no Network "
                                    "Security Group associated. All traffic is allowed."
                                ),
                                severity=Severity.HIGH,
                                resource=resource,
                                recommendation=(
                                    "Associate a Network Security Group with the NIC "
                                    "to restrict inbound and outbound traffic."
                                ),
                            )
                        )

                    # Check public IP on each IP configuration
                    if nic.ip_configurations:
                        for ip_config in nic.ip_configurations:
                            if ip_config.public_ip_address is not None:
                                findings.append(
                                    Finding(
                                        finding_id=f"azure-compute-public-ip-{vm.name}-{nic_name}",
                                        title=f"VM '{vm.name}' has a public IP address",
                                        description=(
                                            f"VM '{vm.name}' in resource group '{resource_group}' "
                                            f"has a public IP attached via NIC '{nic_name}'. "
                                            "Public IPs increase the attack surface."
                                        ),
                                        severity=Severity.MEDIUM,
                                        resource=resource,
                                        recommendation=(
                                            "Remove the public IP and use Azure Bastion, "
                                            "VPN Gateway, or a load balancer for access."
                                        ),
                                    )
                                )

            # --- Disk encryption ---
            if vm.storage_profile:
                os_disk = vm.storage_profile.os_disk
                if os_disk and os_disk.managed_disk:
                    encryption = os_disk.managed_disk.disk_encryption_set
                    if encryption is None:
                        # Also check the disk-level encryption settings
                        disk_name = os_disk.name
                        try:
                            disk = self._compute_client.disks.get(
                                resource_group, disk_name
                            )
                            if disk.encryption and disk.encryption.type:
                                enc_type = disk.encryption.type.value if hasattr(disk.encryption.type, "value") else str(disk.encryption.type)
                                if enc_type == "EncryptionAtRestWithPlatformKey":
                                    # Platform-managed key only — no customer-managed key
                                    pass  # Acceptable baseline; customer-managed keys are stronger
                            elif not disk.encryption:
                                findings.append(
                                    Finding(
                                        finding_id=f"azure-compute-unencrypted-os-disk-{vm.name}",
                                        title=f"VM '{vm.name}' OS disk lacks encryption settings",
                                        description=(
                                            f"The OS disk '{disk_name}' on VM '{vm.name}' "
                                            f"in resource group '{resource_group}' has no "
                                            "encryption configuration set."
                                        ),
                                        severity=Severity.HIGH,
                                        resource=resource,
                                        recommendation=(
                                            "Enable Azure Disk Encryption (ADE) or server-side "
                                            "encryption with customer-managed keys."
                                        ),
                                    )
                                )
                        except (HttpResponseError, ResourceNotFoundError):
                            pass

                # Data disks
                if vm.storage_profile.data_disks:
                    for data_disk in vm.storage_profile.data_disks:
                        if data_disk.managed_disk and not data_disk.managed_disk.disk_encryption_set:
                            findings.append(
                                Finding(
                                    finding_id=f"azure-compute-unencrypted-data-disk-{vm.name}-{data_disk.name}",
                                    title=f"VM '{vm.name}' data disk '{data_disk.name}' has no customer-managed encryption",
                                    description=(
                                        f"Data disk '{data_disk.name}' on VM '{vm.name}' "
                                        f"in resource group '{resource_group}' does not use "
                                        "a DiskEncryptionSet with customer-managed keys."
                                    ),
                                    severity=Severity.MEDIUM,
                                    resource=resource,
                                    recommendation=(
                                        "Configure server-side encryption with customer-managed "
                                        "keys for data disks."
                                    ),
                                )
                            )

            # --- Managed identity ---
            if vm.identity is None:
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-no-managed-identity-{vm.name}",
                        title=f"VM '{vm.name}' has no managed identity",
                        description=(
                            f"VM '{vm.name}' in resource group '{resource_group}' does not "
                            "have a managed identity assigned. Without managed identities, "
                            "credentials must be stored in code or configuration."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Assign a system-assigned or user-assigned managed identity "
                            "to avoid storing credentials on the VM."
                        ),
                    )
                )

            # --- Sensitive extensions ---
            try:
                extensions = self._compute_client.virtual_machine_extensions.list(
                    resource_group, vm.name
                )
                if extensions.value:
                    for ext in extensions.value:
                        ext_type = (ext.type_properties_type or "").lower()
                        if ext_type in SENSITIVE_EXTENSIONS:
                            findings.append(
                                Finding(
                                    finding_id=f"azure-compute-sensitive-extension-{vm.name}-{ext.name}",
                                    title=f"VM '{vm.name}' has sensitive extension '{ext.name}'",
                                    description=(
                                        f"VM '{vm.name}' in resource group '{resource_group}' "
                                        f"has the '{ext.name}' extension (type: {ext_type}) "
                                        "installed. This extension may expose sensitive data "
                                        "or allow remote code execution."
                                    ),
                                    severity=Severity.MEDIUM,
                                    resource=resource,
                                    recommendation=(
                                        "Review whether this extension is required. Remove "
                                        "unnecessary extensions to reduce the attack surface."
                                    ),
                                )
                            )
            except (HttpResponseError, ResourceNotFoundError):
                logger.debug("Could not list extensions for VM %s", vm.name)

            # --- Boot diagnostics / serial console ---
            if (
                vm.diagnostics_profile
                and vm.diagnostics_profile.boot_diagnostics
                and vm.diagnostics_profile.boot_diagnostics.enabled
            ):
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-serial-console-{vm.name}",
                        title=f"VM '{vm.name}' has boot diagnostics / serial console enabled",
                        description=(
                            f"VM '{vm.name}' in resource group '{resource_group}' has boot "
                            "diagnostics enabled, which also enables serial console access. "
                            "Serial console can be used for password resets and gaining shell access."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Disable boot diagnostics if not needed, or restrict serial "
                            "console access via Azure RBAC."
                        ),
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Managed disks (standalone)
    # ------------------------------------------------------------------

    def scan_disks(self) -> list[Finding]:
        """List all managed disks and check encryption settings."""
        assert self._compute_client is not None

        findings: list[Finding] = []

        for disk in self._compute_client.disks.list():
            resource_group = _resource_group_from_id(disk.id)
            resource = CloudResource(
                resource_id=disk.id,
                resource_type="azure.compute.disk",
                name=disk.name,
                region=disk.location,
                metadata={
                    "resource_group": resource_group,
                    "disk_size_gb": disk.disk_size_gb,
                    "os_type": disk.os_type.value if disk.os_type else None,
                    "disk_state": disk.disk_state.value if disk.disk_state else None,
                },
            )

            # Check encryption type
            if disk.encryption:
                enc_type = disk.encryption.type
                if enc_type and hasattr(enc_type, "value"):
                    enc_type = enc_type.value

                if enc_type == "EncryptionAtRestWithPlatformKey" and not disk.encryption.disk_encryption_set_id:
                    # Using only platform-managed keys — acceptable but not ideal
                    pass
            else:
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-disk-no-encryption-{disk.name}",
                        title=f"Managed disk '{disk.name}' has no encryption configuration",
                        description=(
                            f"Managed disk '{disk.name}' in resource group '{resource_group}' "
                            "has no encryption settings configured."
                        ),
                        severity=Severity.HIGH,
                        resource=resource,
                        recommendation=(
                            "Enable server-side encryption with platform-managed or "
                            "customer-managed keys."
                        ),
                    )
                )

            # Check for unattached disks (data exposure risk)
            if disk.disk_state and hasattr(disk.disk_state, "value"):
                state = disk.disk_state.value
            else:
                state = str(disk.disk_state) if disk.disk_state else None

            if state == "Unattached":
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-disk-unattached-{disk.name}",
                        title=f"Managed disk '{disk.name}' is unattached",
                        description=(
                            f"Managed disk '{disk.name}' in resource group '{resource_group}' "
                            "is not attached to any VM. Unattached disks may contain "
                            "sensitive data and incur unnecessary costs."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Delete unattached disks if no longer needed, or attach "
                            "them to a VM. Snapshot before deleting if data recovery "
                            "may be needed."
                        ),
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Virtual Machine Scale Sets
    # ------------------------------------------------------------------

    def scan_scale_sets(self) -> list[Finding]:
        """List all VMSS and check configuration."""
        assert self._compute_client is not None

        findings: list[Finding] = []

        for vmss in self._compute_client.virtual_machine_scale_sets.list_all():
            resource_group = _resource_group_from_id(vmss.id)
            resource = CloudResource(
                resource_id=vmss.id,
                resource_type="azure.compute.virtual_machine_scale_set",
                name=vmss.name,
                region=vmss.location,
                metadata={
                    "resource_group": resource_group,
                    "sku": vmss.sku.name if vmss.sku else None,
                    "capacity": vmss.sku.capacity if vmss.sku else None,
                },
            )

            # Check managed identity
            if vmss.identity is None:
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-vmss-no-identity-{vmss.name}",
                        title=f"VMSS '{vmss.name}' has no managed identity",
                        description=(
                            f"Virtual Machine Scale Set '{vmss.name}' in resource group "
                            f"'{resource_group}' does not have a managed identity. "
                            "Credentials may be embedded in the VMSS configuration."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Assign a system-assigned or user-assigned managed identity "
                            "to the VMSS."
                        ),
                    )
                )

            # Check automatic OS upgrade policy
            if vmss.upgrade_policy:
                mode = vmss.upgrade_policy.mode
                if mode and hasattr(mode, "value"):
                    mode = mode.value
                if mode == "Manual":
                    findings.append(
                        Finding(
                            finding_id=f"azure-compute-vmss-manual-upgrade-{vmss.name}",
                            title=f"VMSS '{vmss.name}' uses manual upgrade policy",
                            description=(
                                f"VMSS '{vmss.name}' in resource group '{resource_group}' "
                                "has a manual upgrade policy. Security patches require "
                                "manual intervention to deploy."
                            ),
                            severity=Severity.MEDIUM,
                            resource=resource,
                            recommendation=(
                                "Enable automatic OS upgrades or use the Rolling upgrade "
                                "policy to ensure timely patch application."
                            ),
                        )
                    )

            # Check virtual machine profile for OS disk encryption
            if vmss.virtual_machine_profile and vmss.virtual_machine_profile.storage_profile:
                storage = vmss.virtual_machine_profile.storage_profile
                if storage.os_disk and storage.os_disk.managed_disk:
                    if not storage.os_disk.managed_disk.disk_encryption_set:
                        findings.append(
                            Finding(
                                finding_id=f"azure-compute-vmss-no-disk-encryption-{vmss.name}",
                                title=f"VMSS '{vmss.name}' OS disk has no customer-managed encryption",
                                description=(
                                    f"VMSS '{vmss.name}' in resource group '{resource_group}' "
                                    "does not use a DiskEncryptionSet with customer-managed "
                                    "keys for OS disks."
                                ),
                                severity=Severity.MEDIUM,
                                resource=resource,
                                recommendation=(
                                    "Configure server-side encryption with customer-managed "
                                    "keys for the VMSS OS disk."
                                ),
                            )
                        )

            # Check for overprovision (may expose more instances than needed)
            if vmss.overprovision is True:
                findings.append(
                    Finding(
                        finding_id=f"azure-compute-vmss-overprovision-{vmss.name}",
                        title=f"VMSS '{vmss.name}' has overprovisioning enabled",
                        description=(
                            f"VMSS '{vmss.name}' in resource group '{resource_group}' "
                            "has overprovisioning enabled. Extra instances are created "
                            "during scale-out and then deleted, which briefly increases "
                            "the attack surface."
                        ),
                        severity=Severity.LOW,
                        resource=resource,
                        recommendation=(
                            "Evaluate whether overprovisioning is necessary. Disable it "
                            "if the brief increase in running instances is unacceptable."
                        ),
                    )
                )

        return findings


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------


def _resource_group_from_id(resource_id: str) -> str:
    """Extract the resource group name from an Azure resource ID."""
    # Format: /subscriptions/{sub}/resourceGroups/{rg}/providers/...
    parts = resource_id.split("/")
    try:
        idx = [p.lower() for p in parts].index("resourcegroups")
        return parts[idx + 1]
    except (ValueError, IndexError):
        return ""


def _resource_name_from_id(resource_id: str) -> str:
    """Extract the resource name (last segment) from an Azure resource ID."""
    parts = resource_id.rstrip("/").split("/")
    return parts[-1] if parts else ""
