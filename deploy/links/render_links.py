"""Render one standalone link config from a JSON plan, offline.

Usage: python3 -I -B render_links.py gateway|milepost|safeharbor plan.json
       python3 -I -B render_links.py bind /abs/links.json /abs/pilot.json
       python3 -I -B render_links.py gateway-staff|milepost-staff plan.json
       python3 -I -B render_links.py bind-staff /abs/links.json /abs/pilot.json
Every role supplies gateway_port, local_port, go_port, server_name and the
lowercase SHA-256 of its client leaf certificate DER (client_sha256).
The plan also supplies gateway_ip and gateway_tls_dir, milepost_tls_dir,
safeharbor_tls_dir. Staff-only plans have only admin and staff roles, the
fixed admin.frontera.internal and staff.frontera.internal TLS names, and the
gateway and Milepost TLS directories. Use the certificate filenames in the templates. Each
*-server.pem or *-client.pem is the corresponding certificate and private
key in PEM. Only the role's own host needs its private keys.
"""

from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


STAFF_ROLES = ("admin", "staff")
ROLES = (*STAFF_ROLES, "employee")
STAFF_TLS_DIRS = ("gateway_tls_dir", "milepost_tls_dir")
TLS_DIRS = (*STAFF_TLS_DIRS, "safeharbor_tls_dir")
COMPONENTS = ("gateway", "milepost", "safeharbor")
STAFF_COMPONENTS = {"gateway-staff": "gateway", "milepost-staff": "milepost"}
PORT_KEYS = ("gateway_port", "local_port", "go_port")
ROLE_KEYS = {*PORT_KEYS, "server_name", "client_sha256"}
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
HEX_PIN = re.compile(r"[0-9a-f]{64}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
LISTEN_KEYS = ("admin_listen", "signal_listen", "employee_signal_listen", "host_signal_listen")
SCOPE_KEYS = {"tenant_id", "client_id", "agent_id", "staff_user_id"}
PILOT_STRINGS = {
    *LISTEN_KEYS, "viewer_origin", "employee_origin", "host_origin", "secret_file", "viewer_ip", "host_ip", "relay_ip",
}
LOOPBACK_LISTEN = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})")
JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"[ \t\r\n]*(:)?')
PILOT_LIMIT = 8 << 10
PLAN_LIMIT = 64 << 10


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


def role_entries(plan, names):
    roles = plan["roles"]
    label = "admin and staff" if names == STAFF_ROLES else "admin, staff and employee"
    require(isinstance(roles, dict) and roles.keys() == set(names), f"expected exactly the {label} roles")
    return roles


def plan_values(plan, *, staff_only=False):
    names = STAFF_ROLES if staff_only else ROLES
    tls_dirs = STAFF_TLS_DIRS if staff_only else TLS_DIRS
    require(isinstance(plan, dict) and plan.keys() == {"gateway_ip", "roles", *tls_dirs}, "unexpected top-level plan members")
    address = plan["gateway_ip"]
    require(isinstance(address, str), "expected a canonical Tailscale IPv4 address")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("expected a canonical Tailscale IPv4 address") from None
    require(str(ip) == address and ip in TAILNET and ip not in (TAILNET.network_address, TAILNET.broadcast_address),
            "expected a canonical Tailscale IPv4 address")
    require(all(literal_directory(plan[key]) for key in tls_dirs), "TLS directories must be absolute literal paths")
    roles = role_entries(plan, names)
    values = {"GATEWAY_IP": address, **{key.upper(): plan[key] for key in tls_dirs}}
    for role in names:
        fields = roles[role]
        require(isinstance(fields, dict) and fields.keys() == ROLE_KEYS, "unexpected role plan members")
        require(all(type(fields[key]) is int and 1 <= fields[key] <= 65535 for key in PORT_KEYS),
                "role ports must be integers from 1 to 65535")
        require(dns_name(fields["server_name"]), "invalid canonical TLS server name")
        if staff_only:
            require(fields["server_name"] == f"{role}.frontera.internal", "staff link TLS server names must match their approved roles")
        pin = fields["client_sha256"]
        require(isinstance(pin, str) and HEX_PIN.fullmatch(pin) and pin != "0" * 64,
                "invalid lowercase role certificate SHA-256")
        values.update({f"{role.upper()}_{key.upper()}": str(value) for key, value in fields.items()})
    for key in (*PORT_KEYS, "server_name", "client_sha256"):
        require(len({roles[role][key] for role in names}) == len(names),
                f"roles must have distinct {key}")
    return values


def render_links(component, plan):
    staff_only = component in STAFF_COMPONENTS
    require(staff_only or component in COMPONENTS, "unknown link component")
    values = plan_values(plan, staff_only=staff_only)
    template_name = STAFF_COMPONENTS.get(component, component)
    template = Path(__file__).with_name(f"{template_name}.cfg.in").read_text(encoding="ascii")
    if staff_only:
        preamble, *sections = re.split(r"(?m)(?=^[ \t]*(?:listen|frontend|backend)[ \t])", template)
        names = ROLES if template_name == "gateway" else STAFF_ROLES
        require([section.partition("\n")[0] for section in sections] == [f"listen {role}" for role in names],
                "unexpected staff link template layout")
        retained = sections[:len(STAFF_ROLES)]
        bind_lines = re.compile(r"(?m)^[ \t]*bind(?=[ \t]|$)(.*)$")
        require(not bind_lines.search(preamble), "unexpected bind in the staff link template preamble")
        for role, section in zip(STAFF_ROLES, retained):
            address = (f"@GATEWAY_IP@:@{role.upper()}_GATEWAY_PORT@" if template_name == "gateway"
                       else f"127.0.0.1:@{role.upper()}_LOCAL_PORT@")
            binds = bind_lines.findall(section)
            require(len(binds) == 1 and binds[0].split(maxsplit=1)[:1] == [address],
                    "each staff link listener must bind only its assigned address")
        # Retain the original directive text for the preamble and both selected listeners.
        template = preamble + "".join(retained)
    return re.sub(r"@([A-Z0-9_]+)@", lambda match: values[match[1]], template)


def canonical_parts(path):
    label = "bind paths must be canonical absolute local paths"
    parts = path[1:].split("/")
    require(path.startswith("/") and "\x00" not in path and all(part not in ("", ".", "..") for part in parts), label)
    try:
        path.encode("utf-8")
    except UnicodeError:
        raise ValueError(label) from None
    return parts


def read_bind_file(path, limit, *, protected):
    def held_open(stack, name, flags, parent=None):
        fd = os.open(name, flags | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        return fd

    def inspect(info):
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "expected a bounded regular bind input")
        if protected:
            require(info.st_uid == os.geteuid() and info.st_mode & 0o400 and not info.st_mode & 0o077,
                    "the pilot profile must be an owner-readable owner-only file")
        else:
            require(info.st_nlink == 1, "the links input must not be a hard-link alias")

    def state(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    parts = canonical_parts(path)
    with ExitStack() as stack:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY
        directory = held_open(stack, "/", dir_flags)
        ancestors = []
        for part in parts[:-1]:
            child = held_open(stack, part, dir_flags, directory)
            ancestors.append((directory, part, child))
            directory = child
        name = parts[-1]
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        inspect(before)
        fd = held_open(stack, name, os.O_RDONLY | os.O_NONBLOCK, directory)
        require(state(os.fstat(fd)) == state(before), "a bind input changed while opening")
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(limit + 1)
        require(len(data) == before.st_size and state(os.fstat(fd)) == state(before)
                and state(os.stat(name, dir_fd=directory, follow_symlinks=False)) == state(before),
                "a bind input changed while reading")
        for parent, part, child in ancestors:
            require(os.path.samestat(os.stat(part, dir_fd=parent, follow_symlinks=False), os.fstat(child)),
                    "a bind input directory changed while reading")
        return data


def read_bind_json(data):
    try:
        text = data.decode("utf-8")
        return text, json.loads(text, object_pairs_hook=unique_members)
    except (ValueError, RecursionError):
        raise ValueError("invalid or duplicate JSON in a bind input") from None


def pilot_binding(data, *, staff_only=False):
    text, pilot = read_bind_json(data)
    require(isinstance(pilot, dict) and pilot.keys() == {"scope", *PILOT_STRINGS}
            and all(isinstance(pilot[key], str) and pilot[key] for key in PILOT_STRINGS),
            "unexpected private pilot profile members")
    scope = pilot["scope"]
    require(isinstance(scope, dict) and scope.keys() == SCOPE_KEYS and all(type(value) is int for value in scope.values()),
            "unexpected private pilot scope shape")
    require(all(not match[1] or "\\" not in match[0] for match in JSON_STRING.finditer(text)),
            "pilot JSON member names must be literal")
    ports = []
    for key in LISTEN_KEYS:
        listen = LOOPBACK_LISTEN.fullmatch(pilot[key])
        require(listen and int(listen[1]) <= 65535, "expected exact private pilot loopback listeners")
        ports.append(int(listen[1]))
    require(len(set(ports)) == len(LISTEN_KEYS), "private pilot loopback listeners must be distinct")
    names = STAFF_ROLES if staff_only else ROLES
    return pilot["relay_ip"], dict(zip(names, ports)), pilot["secret_file"]


def bind_plan(plan, address, ports, *, staff_only=False):
    names = STAFF_ROLES if staff_only else ROLES
    tls_dirs = STAFF_TLS_DIRS if staff_only else TLS_DIRS
    require(isinstance(plan, dict), "expected a links plan or blueprint")
    if "gateway_ip" in plan:
        plan_values(plan, staff_only=staff_only)
        require(plan["gateway_ip"] == address and all(plan["roles"][role]["go_port"] == ports[role] for role in names),
                "existing links plan does not match the private pilot")
        return plan

    require(plan.keys() == {"roles", *tls_dirs}, "unexpected links blueprint members")
    roles = role_entries(plan, names)
    require(all(isinstance(fields, dict) and fields.keys() == ROLE_KEYS - {"go_port"} for fields in roles.values()),
            "a links blueprint must omit every Go backend port")
    bound = {**plan, "gateway_ip": address,
             "roles": {role: {**roles[role], "go_port": ports[role]} for role in names}}
    plan_values(bound, staff_only=staff_only)
    return bound


def bind_files(links_path, pilot_path, *, staff_only=False):
    require(sys.platform == "linux" and os.geteuid() != 0, "bind requires non-root Linux")
    canonical_parts(links_path)
    try:
        address, ports, secret_path = pilot_binding(read_bind_file(pilot_path, PILOT_LIMIT, protected=True), staff_only=staff_only)
        canonical_parts(secret_path)
        require(secret_path not in (links_path, pilot_path), "bind inputs cannot be the broker secret")
        _, plan = read_bind_json(read_bind_file(links_path, PLAN_LIMIT, protected=False))
    except OSError:
        raise ValueError("could not read both local bind inputs") from None
    return bind_plan(plan, address, ports, staff_only=staff_only)


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command in ("bind", "bind-staff"):
        require(len(sys.argv) == 4, f"usage: python3 -I -B render_links.py {command} /abs/links.json /abs/pilot.json")
        plan = bind_files(*sys.argv[2:], staff_only=command == "bind-staff")
        sys.stdout.write(json.dumps(plan, sort_keys=True, separators=(",", ":")) + "\n")
        return
    modes = "|".join((*COMPONENTS, *STAFF_COMPONENTS))
    require(len(sys.argv) == 3, f"usage: python3 -I -B render_links.py {modes} plan.json")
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
