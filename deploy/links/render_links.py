"""Render one standalone link config from a JSON plan, offline.

Usage: python3 -I -B render_links.py gateway|milepost|safeharbor plan.json
Every role supplies gateway_port, local_port, go_port, server_name and the
lowercase SHA-256 of its client leaf certificate DER (client_sha256).
The plan also supplies gateway_ip and gateway_tls_dir, milepost_tls_dir,
safeharbor_tls_dir. Use the certificate filenames in the templates. Each
*-server.pem or *-client.pem is the corresponding certificate and private
key in PEM. Only the role's own host needs its private keys.
"""

import ipaddress
import json
from pathlib import Path
import re
import sys


ROLES = ("admin", "staff", "employee")
TLS_DIRS = ("gateway_tls_dir", "milepost_tls_dir", "safeharbor_tls_dir")
COMPONENTS = ("gateway", "milepost", "safeharbor")
PORT_KEYS = ("gateway_port", "local_port", "go_port")
ROLE_KEYS = {*PORT_KEYS, "server_name", "client_sha256"}
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
HEX_PIN = re.compile(r"[0-9a-f]{64}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")


def unique_members(members):
    result = {}
    for key, value in members:
        if key in result:
            raise ValueError("duplicate plan member")
        result[key] = value
    return result


def require(condition, label):
    if not condition:
        raise ValueError(label)


def literal_directory(value):
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    return all(part not in (".", "..") and PATH_PART.fullmatch(part) for part in value[1:].split("/"))


def dns_name(value):
    return (isinstance(value, str) and 0 < len(value) <= 253 and "." in value
            and all(DNS_LABEL.fullmatch(label) for label in value.split("."))
            and not value.split(".")[-1].isdigit())


def render_links(component, plan):
    require(component in COMPONENTS, "unknown link component")
    require(isinstance(plan, dict) and plan.keys() == {"gateway_ip", "roles", *TLS_DIRS}, "unexpected top-level plan members")
    address = plan["gateway_ip"]
    require(isinstance(address, str), "expected a canonical Tailscale IPv4 address")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("expected a canonical Tailscale IPv4 address") from None
    require(str(ip) == address and ip in TAILNET and ip not in (TAILNET.network_address, TAILNET.broadcast_address),
            "expected a canonical Tailscale IPv4 address")
    require(all(literal_directory(plan[key]) for key in TLS_DIRS), "TLS directories must be absolute literal paths")
    roles = plan["roles"]
    require(isinstance(roles, dict) and roles.keys() == set(ROLES), "expected exactly the admin, staff and employee roles")
    values = {"GATEWAY_IP": address, **{key.upper(): plan[key] for key in TLS_DIRS}}
    for role in ROLES:
        fields = roles[role]
        require(isinstance(fields, dict) and fields.keys() == ROLE_KEYS, "unexpected role plan members")
        require(all(type(fields[key]) is int and 1 <= fields[key] <= 65535 for key in PORT_KEYS),
                "role ports must be integers from 1 to 65535")
        require(dns_name(fields["server_name"]), "invalid canonical TLS server name")
        pin = fields["client_sha256"]
        require(isinstance(pin, str) and HEX_PIN.fullmatch(pin) and pin != "0" * 64,
                "invalid lowercase role certificate SHA-256")
        values.update({f"{role.upper()}_{key.upper()}": str(value) for key, value in fields.items()})
    for key in (*PORT_KEYS, "server_name", "client_sha256"):
        require(len({roles[role][key] for role in ROLES}) == len(ROLES),
                f"roles must have distinct {key}")

    template = Path(__file__).with_name(f"{component}.cfg.in").read_text(encoding="ascii")
    return re.sub(r"@([A-Z0-9_]+)@", lambda match: values[match[1]], template)


def main():
    require(len(sys.argv) == 3, "usage: python3 -I -B render_links.py gateway|milepost|safeharbor plan.json")
    component, path = sys.argv[1:]
    with Path(path).open(encoding="utf-8") as source:
        plan = json.load(source, object_pairs_hook=unique_members)
    sys.stdout.write(render_links(component, plan))


if __name__ == "__main__":
    try:
        main()
    except json.JSONDecodeError:
        sys.exit("FAIL invalid JSON plan")
    except ValueError as error:
        sys.exit(f"FAIL {error}")
    except (OSError, KeyError):
        sys.exit("FAIL cannot read the link plan or template")
