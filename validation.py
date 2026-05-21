"""Validation helpers for firewall rule generation."""

from __future__ import annotations

import ipaddress


VALID_ACTIONS = {"allow", "deny"}
VALID_PROTOCOLS = {"tcp", "udp"}
VALID_DIRECTIONS = {"inbound", "outbound", "both"}
VALID_BACKENDS = {"ufw", "nftables"}


class ValidationError(ValueError):
    """Raised when user input fails validation."""


def validate_action(action: str) -> str:
    value = (action or "").strip().lower()
    if value not in VALID_ACTIONS:
        raise ValidationError("Action must be 'allow' or 'deny'.")
    return value


def validate_protocol(protocol: str) -> str:
    value = (protocol or "").strip().lower()
    if value not in VALID_PROTOCOLS:
        raise ValidationError("Protocol must be 'tcp' or 'udp'.")
    return value


def validate_direction(direction: str) -> str:
    value = (direction or "").strip().lower()
    if value not in VALID_DIRECTIONS:
        raise ValidationError("Direction must be 'inbound', 'outbound', or 'both'.")
    return value


def validate_backend(backend: str) -> str:
    value = (backend or "").strip().lower()
    if value not in VALID_BACKENDS:
        raise ValidationError("Backend must be 'ufw' or 'nftables'.")
    return value


def validate_port(port_value: str) -> str:
    """Validate single port, range, or comma-separated list.
    
    Examples:
    - '22' (single)
    - '80:443' (range)
    - '22,80,443' (comma-separated)
    - '22,80:443,8080' (mixed)
    """
    raw = (port_value or "").strip()
    if not raw:
        raise ValidationError("Port is required.")

    if "," in raw:
        for item in raw.split(","):
            item = item.strip()
            if ":" in item:
                _validate_port_range(item)
            else:
                _validate_single_port(item)
        return raw
    elif ":" in raw:
        _validate_port_range(raw)
        return raw
    else:
        _validate_single_port(raw)
        return raw


def _validate_single_port(port_str: str) -> int:
    """Validate and return a single port number."""
    if not port_str.isdigit():
        raise ValidationError("Port must be a number between 1 and 65535.")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValidationError("Port must be between 1 and 65535.")
    return port


def _validate_port_range(range_str: str) -> tuple[int, int]:
    """Validate and return a port range."""
    parts = range_str.split(":")
    if len(parts) != 2:
        raise ValidationError("Port range must be in the format 'start:end' (e.g. 80:443).")
    try:
        start = int(parts[0].strip())
        end = int(parts[1].strip())
        if start < 1 or start > 65535 or end < 1 or end > 65535 or start > end:
            raise ValueError
        return (start, end)
    except ValueError as exc:
        raise ValidationError(
            "Invalid port range. Both ports must be between 1 and 65535 and start <= end."
        ) from exc


def validate_ip_or_empty(value: str, field_name: str) -> str | None:
    raw = (value or "").strip()
    if not raw:
        return None

    try:
        ipaddress.ip_network(raw, strict=False)
        return raw
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid IP/CIDR.") from exc


def validate_interface_or_empty(value: str) -> str | None:
    """Validate interface name (e.g., eth0, wlan0) or return None if empty."""
    raw = (value or "").strip()
    if not raw:
        return None
    if not all(c.isalnum() or c in ("-", "_") for c in raw):
        raise ValidationError("Interface name must be alphanumeric (e.g. eth0, wlan0).")
    return raw
