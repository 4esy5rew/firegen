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
    backend: str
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
    backend: str


def generate_command(rule: RuleInput) -> str:
    if rule.backend == "ufw":
        return _generate_ufw(rule)
    return _generate_nftables(rule)


def _generate_ufw(rule: RuleInput) -> str:
    """Generate UFW command. For multiple ports, generate semicolon-separated commands."""
    action = "allow" if rule.action == "allow" else "deny"
    directions = ["in", "out"] if rule.direction == "both" else (["in"] if rule.direction == "inbound" else ["out"])

    ports = _parse_ports(rule.port)
    commands = []

    for direction in directions:
        for port in ports:
            parts = ["sudo", "ufw", action, direction, "proto", rule.protocol]
            parts.extend(["from", rule.source_ip if rule.source_ip else "any"])
            parts.extend(["to", rule.destination_ip if rule.destination_ip else "any"])
            parts.extend(["port", port])

            if rule.interface:
                parts.extend(["on", rule.interface])

            commands.append(" ".join(parts))

    return " ; ".join(commands)


def _generate_nftables(rule: RuleInput) -> str:
    """Generate nftables command. For port ranges, includes them directly in one command."""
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
    network = ipaddress.ip_network(address_or_cidr, strict=False)
    return "ip6" if network.version == 6 else "ip"


def _parse_ports(port_spec: str) -> list[str]:
    """Parse port specification into individual port strings for UFW.
    
    - Single: '22' -> ['22']
    - Range: '80:443' -> ['80:443']
    - List: '22,80,443' -> ['22', '80', '443']
    - Mixed: '22,80:443,8080' -> ['22', '80:443', '8080']
    """
    if "," not in port_spec:
        return [port_spec.strip()]
    
    return [item.strip() for item in port_spec.split(",")]


def generate_security_policy(policy: SecurityPolicy) -> str:
    """Generate firewall policy configuration commands."""
    if policy.backend == "ufw":
        return _generate_ufw_policy(policy)
    return _generate_nftables_policy(policy)


def _generate_ufw_policy(policy: SecurityPolicy) -> str:
    """Generate UFW firewall security policy commands."""
    commands = []

    if policy.default_deny_inbound:
        commands.append("sudo ufw default deny incoming")
    else:
        commands.append("sudo ufw default allow incoming")
    if policy.default_allow_outbound:
        commands.append("sudo ufw default allow outgoing")
    else:
        commands.append("sudo ufw default deny outgoing")

    if policy.allow_loopback:
        commands.append("sudo ufw allow in on lo")
        commands.append("sudo ufw allow out on lo")

    if policy.allow_icmp:
        commands.append("sudo ufw allow proto icmp --in any --out any comment 'ICMP/ping'")
        commands.append("sudo ufw allow proto ipv6-icmp --in any --out any comment 'ICMPv6'")

    # Note: disabling IPv6 in UFW is handled via configuration (e.g. /etc/default/ufw).
    # The tool does not attempt to modify system config files; skip emitting a
    # direct `ufw disable ipv6` command which is not a valid ufw subcommand.

    commands.append("sudo ufw enable")
    
    return " ; ".join(commands)


def _generate_nftables_policy(policy: SecurityPolicy) -> str:
    """Generate nftables firewall security policy commands."""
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
