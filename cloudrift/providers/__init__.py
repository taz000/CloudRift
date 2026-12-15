"""CloudRift provider registry and base scanner interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseScanner(ABC):
    """Base class for cloud provider scanners.

    All provider implementations must subclass this and implement
    the core scanning interface.
    """

    @abstractmethod
    def scan(self, services: list[str], regions: list[str], **kwargs: Any) -> list:
        """Scan specified services across given regions.

        Args:
            services: List of service names to scan (e.g., ['iam', 's3', 'ec2']).
            regions: List of AWS regions or ['all'] for all available regions.
            **kwargs: Additional scan options.

        Returns:
            List of Finding objects from the scan.
        """
        ...

    @abstractmethod
    def authenticate(self, profile: str | None = None) -> bool:
        """Authenticate with the cloud provider.

        Args:
            profile: Optional named credential profile.

        Returns:
            True if authentication succeeded.
        """
        ...

    @abstractmethod
    def get_account_id(self) -> str:
        """Return the authenticated account/project/subscription ID."""
        ...


PROVIDER_REGISTRY: dict[str, type[BaseScanner]] = {}


def register_provider(name: str):
    """Decorator to register a provider scanner class.

    Usage:
        @register_provider("aws")
        class AWSScanner(BaseScanner):
            ...
    """
    def decorator(cls: type[BaseScanner]) -> type[BaseScanner]:
        PROVIDER_REGISTRY[name.lower()] = cls
        return cls
    return decorator


def get_provider(name: str) -> type[BaseScanner]:
    """Retrieve a registered provider scanner class by name.

    Args:
        name: Provider name (case-insensitive).

    Returns:
        The scanner class registered under that name.

    Raises:
        KeyError: If no provider is registered with the given name.
    """
    key = name.lower()
    if key not in PROVIDER_REGISTRY:
        available = ", ".join(sorted(PROVIDER_REGISTRY.keys())) or "(none)"
        raise KeyError(
            f"Unknown provider '{name}'. Available providers: {available}"
        )
    return PROVIDER_REGISTRY[key]
