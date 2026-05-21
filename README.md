# Firewall Rule Generator (Tkinter)

Small GUI tool to generate Linux firewall commands for:

- `ufw`
- `nftables`

This tool does NOT apply rules. It only generates commands which you can review and run manually.

## Features

- Input fields for action, protocol, port, direction, source/destination IP and backend
- Validation of:
  - Port (`1..65535`)
  - IP/CIDR (`ipaddress`)
  - Action (`allow|deny`)
  - Protocol (`tcp|udp`)
- Security presets:
  - Default deny incoming
  - Default allow outgoing
  - Loopback
  - Established/Related
  - Drop invalid
  - ICMP/ICMPv6

## Project structure

- `main.py` - Tkinter GUI
- `generator.py` - Command generator
- `validation.py` - Input validation
- `README.md` - Documentation

## Run

```bash
python3 main.py
```

## Input fields

Describes the valid inputs in the GUI:

- **Action:** `allow` or `deny`.
- **Protocol:** `tcp` or `udp`.
- **Port:** Single port (`22`), port range with colon (`80:443`) or comma-separated list (`22,80,443`). (The tool validates numeric values; for nftables ranges are converted to `-` internally.)
- **Direction:** `inbound`, `outbound` or `both`.
- **Source / Destination IP:** IPv4 or IPv6 address or CIDR (e.g. `192.168.1.0/24` or `2001:db8::/32`). Field may be empty.
- **Interface:** Interface name (alphanumeric plus `-` or `_`, e.g. `eth0`). Field may be empty and the UI provides a dropdown of system interfaces.
- **Backend:** `ufw` or `nftables`.
- **Security options:** Default policy (Inbound/Outbound) and checkboxes: Loopback, Established/Related, Drop invalid, ICMP, Include IPv6.

When you generate rules, the resulting commands are shown in the output field — copy them manually or redirect them to a file as needed.

## Example outputs

UFW:

```bash
sudo ufw allow in proto tcp from 192.168.1.10 to any port 22
```

NFTables:

```bash
sudo nft add rule inet filter input ct state established,related accept
```

## Notes

- For `nftables` the tool uses `inet filter input|output` table/chains by default.
- Advanced hardening rules are fully representable for `nftables`; for `ufw` the tool emits convenient CLI commands.
