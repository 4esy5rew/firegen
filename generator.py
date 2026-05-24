"""Command generation for firewall rules."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class RuleInput:
    action: str
    protocol: str
    port: str
    direction: str
    source_ip: str | None
    destination_ip: str | None
    interface: str | None = None


@dataclass(frozen=True)
class SecurityPolicy:
    """Configuration for firewall security policies."""
    default_deny_inbound: bool
    default_allow_outbound: bool
    allow_loopback: bool
    allow_established_related: bool
    drop_invalid: bool
    allow_icmp: bool
    ipv6_enabled: bool


def generate_command(rule: RuleInput) -> str:
    """Generate nftables command(s) for a given `RuleInput`.

    Returns a single string; multiple commands (for both directions) are
    joined with ' ; ' so they can be executed sequentially in a shell.
    For port ranges, the user may specify ranges like '80:443' which are
    normalized before being inserted into the command.
    """
    action = "accept" if rule.action == "allow" else "drop"

    # nftables expects ranges with a hyphen (e.g. 80-443). Normalize user input
    # '80:443' -> '80-443' and remove whitespace so lists/ranges work inside braces.
    port_spec = rule.port.replace(" ", "").replace(":", "-")
    directions = ["inbound", "outbound"] if rule.direction == "both" else [rule.direction]
    commands = []

    for direction in directions:
        chain = "input" if direction == "inbound" else "output"
        parts = ["sudo", "nft", "add", "rule", "inet", "filter", chain]

        if rule.interface:
            parts.extend(["iif" if direction == "inbound" else "oif", rule.interface])

        if rule.source_ip:
            source_family = _ip_family_keyword(rule.source_ip)
            parts.extend([source_family, "saddr", rule.source_ip])
        if rule.destination_ip:
            destination_family = _ip_family_keyword(rule.destination_ip)
            parts.extend([destination_family, "daddr", rule.destination_ip])

        parts.extend([rule.protocol, "dport", "{" + port_spec + "}", action])
        commands.append(" ".join(parts))

    return " ; ".join(commands)


def _ip_family_keyword(address_or_cidr: str) -> str:
    """Return 'ip' or 'ip6' depending on the provided address/CIDR."""

    network = ipaddress.ip_network(address_or_cidr, strict=False)
    return "ip6" if network.version == 6 else "ip"


def generate_security_policy(policy: SecurityPolicy) -> str:
    """Generate nftables commands for the provided `SecurityPolicy`.

    Returns commands joined by ' ; ' suitable for shell execution.
    """
    commands = []

    commands.append("sudo nft add table inet filter 2>/dev/null || true")

    input_policy = "drop" if policy.default_deny_inbound else "accept"
    commands.append(f"sudo nft add chain inet filter input {{ type filter hook input priority 0\\; policy {input_policy}\\; }}")

    out_policy = "accept" if policy.default_allow_outbound else "drop"
    commands.append(f"sudo nft add chain inet filter output {{ type filter hook output priority 0\\; policy {out_policy}\\; }}")

    if policy.allow_loopback:
        commands.append("sudo nft add rule inet filter input iif lo accept")
        commands.append("sudo nft add rule inet filter output oif lo accept")

    if policy.allow_established_related:
        commands.append("sudo nft add rule inet filter input ct state established,related accept")

    if policy.allow_icmp:
        commands.append("sudo nft add rule inet filter input ip protocol icmp accept")
        if policy.ipv6_enabled:
            commands.append("sudo nft add rule inet filter input ip6 nexthdr icmpv6 accept")

    if policy.drop_invalid:
        commands.append("sudo nft add rule inet filter input ct state invalid drop")

    return " ; ".join(commands)
