"""Offline renderer for staff v2 HAProxy and Apache link configurations.

Usage: python3 -IB render_staff_v2.py gateway|milepost|apache /abs/links.json /abs/config.json
"""

from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


COMPONENTS = {
    "gateway": "gateway-v2.cfg.in",
    "milepost": "milepost-v2.cfg.in",
    "apache": "apache-v2.conf.in",
}
STAFF_ROLES = ("admin", "staff")
TLS_DIRS = ("gateway_tls_dir", "milepost_tls_dir")
ROLE_PORTS = ("gateway_port", "local_port")
BASE_ROLE_KEYS = {*ROLE_PORTS, "server_name", "client_sha256"}
OVERLAP_ROLE_KEYS = {*BASE_ROLE_KEYS, "previous_client_sha256"}
LINKS_KEYS = {"gateway_ip", "host_ingress_port", "roles", *TLS_DIRS}
LISTEN_KEYS = ("admin_listen", "viewer_listen", "host_listen")
SCOPE_KEYS = ("tenant_id", "client_id", "agent_id", "staff_user_id")
CONFIG_KEYS = {*LISTEN_KEYS, "viewer_origin", "host_socket_target", "secret_file", *SCOPE_KEYS}
HOST_ORIGIN = "https://frontera-host.invalid"
RESERVED_HOSTS = {"frontera-host.invalid", "admin.frontera.internal", "staff.frontera.internal"}
INFRA_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)
FORBIDDEN_TLDS = {"invalid", "localhost"}
HEX_PIN = re.compile(r"[0-9a-f]{64}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_TLD = re.compile(r"[a-z]{2,63}")
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
PORT_TEXT = re.compile(r"[1-9][0-9]{0,4}")
LOOPBACK_LISTEN = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})")
JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"[ \t\r\n]*(:)?')
SAFE_VALUE = re.compile(r"[A-Za-z0-9_.:/-]+(?: [0-9a-f]{64})?")
PROXY_RULE = re.compile(r'(?m)^[ \t]*RewriteRule[ \t]+.*[ \t]+"((?:ws|wss|http|https)://[^"]+)"[ \t]+\[P,L,QSD\][ \t]*$')
MAX_INT64 = (1 << 63) - 1
CONFIG_LIMIT = 8 << 10
PLAN_LIMIT = 64 << 10


class RenderError(ValueError):
    """Static validation error containing no runtime paths or sensitive values."""


def require(condition, label):
    if not condition:
        raise RenderError(label)


def unique_members(members):
    result = {}
    for key, value in members:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def reject_constant(_token):
    raise RenderError("non-standard JSON constant")


def literal_directory(value):
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    return all(part not in (".", "..") and PATH_PART.fullmatch(part) for part in value[1:].split("/"))


def canonical_parts(path):
    label = "expected canonical absolute local path"
    require(isinstance(path, str) and path.startswith("/"), label)
    require(not any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in path), label)
    parts = path[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), label)
    try:
        path.encode("utf-8")
    except UnicodeError:
        raise RenderError(label) from None
    return parts


def dns_name(value):
    if not isinstance(value, str) or not 0 < len(value) <= 253 or "." not in value:
        return False
    labels = value.split(".")
    return (
        all(DNS_LABEL.fullmatch(label) and "xn--" not in label for label in labels)
        and DNS_TLD.fullmatch(labels[-1]) is not None
        and labels[-1] not in FORBIDDEN_TLDS
    )


def valid_pin(value):
    return isinstance(value, str) and HEX_PIN.fullmatch(value) is not None and value != "0" * 64


def valid_infra_ip(value):
    require(isinstance(value, str), "invalid gateway IPv4 address")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise RenderError("invalid gateway IPv4 address") from None
    require(str(ip) == value, "invalid gateway IPv4 address")
    require(
        any(ip in net and ip not in (net.network_address, net.broadcast_address) for net in INFRA_NETWORKS),
        "gateway IPv4 address must be private infrastructure or synthetic loopback",
    )
    return value


def parse_endpoint(value, scheme):
    prefix = f"{scheme}://"
    require(isinstance(value, str) and value.startswith(prefix), "invalid endpoint URL")
    authority = value[len(prefix):]
    require(authority and not any(ch in authority for ch in "/?#@\\ \t\r\n"), "invalid endpoint authority")
    loopback = LOOPBACK_LISTEN.fullmatch(authority)
    if loopback:
        port = int(loopback[1])
        require(1024 <= port <= 65535, "invalid synthetic loopback endpoint port")
        return authority, port
    if ":" in authority:
        host, _, port_text = authority.partition(":")
        require(PORT_TEXT.fullmatch(port_text) is not None, "invalid endpoint port")
        port = int(port_text)
        require(1 <= port <= 65535 and port != 443, "endpoint port must be canonical non-default")
    else:
        host, port = authority, 443
    require(dns_name(host) and host not in RESERVED_HOSTS, "invalid endpoint DNS host")
    return authority, port


def links_values(links):
    require(isinstance(links, dict) and links.keys() == LINKS_KEYS, "unexpected links plan members")
    gateway_ip = valid_infra_ip(links["gateway_ip"])
    require(all(literal_directory(links[key]) for key in TLS_DIRS), "TLS directories must be literal absolute paths")
    host_ingress = links["host_ingress_port"]
    require(type(host_ingress) is int and 1024 <= host_ingress <= 65535, "host_ingress_port must be an unprivileged port")

    roles = links["roles"]
    require(isinstance(roles, dict) and roles.keys() == set(STAFF_ROLES), "expected exactly admin and staff roles")
    require(all(isinstance(roles[role], dict) for role in STAFF_ROLES), "unexpected role entry shape")
    overlap_flags = ["previous_client_sha256" in roles[role] for role in STAFF_ROLES]
    require(overlap_flags in ([False, False], [True, True]), "previous_client_sha256 requires a complete overlap pair")
    expected_role_keys = OVERLAP_ROLE_KEYS if overlap_flags[0] else BASE_ROLE_KEYS

    tokens = {
        "GATEWAY_IP": gateway_ip,
        "GATEWAY_TLS_DIR": links["gateway_tls_dir"],
        "MILEPOST_TLS_DIR": links["milepost_tls_dir"],
        "HOST_INGRESS_PORT": str(host_ingress),
    }
    pins = []
    ports = [host_ingress]
    for role in STAFF_ROLES:
        fields = roles[role]
        require(fields.keys() == expected_role_keys, "unexpected role plan members")
        for key in ROLE_PORTS:
            port = fields[key]
            require(type(port) is int and 1024 <= port <= 65535, "role ports must be unprivileged integers from 1024 to 65535")
            ports.append(port)
            tokens[f"{role.upper()}_{key.upper()}"] = str(port)
        server_name = fields["server_name"]
        require(server_name == f"{role}.frontera.internal", "role TLS server_name must match fixed staff identity")
        tokens[f"{role.upper()}_SERVER_NAME"] = server_name
        current_pin = fields["client_sha256"]
        require(valid_pin(current_pin), "invalid lowercase role certificate SHA-256")
        pins.append(current_pin)
        if overlap_flags[0]:
            previous_pin = fields["previous_client_sha256"]
            require(valid_pin(previous_pin), "invalid lowercase previous certificate SHA-256")
            pins.append(previous_pin)
            tokens[f"{role.upper()}_CLIENT_PINS"] = f"{current_pin} {previous_pin}"
        else:
            tokens[f"{role.upper()}_CLIENT_PINS"] = current_pin

    require(len(set(pins)) == len(pins), "certificate SHA-256 pins must be distinct across roles and overlap")
    require(len(set(ports)) == len(ports), "links ports must be distinct")
    return tokens, ports


def config_values(config):
    require(isinstance(config, dict) and (config.keys() == CONFIG_KEYS or (
        config.keys() == CONFIG_KEYS | {"dynamic_fleet"} and type(config["dynamic_fleet"]) is bool
    )), "unexpected gateway config members")
    for key in SCOPE_KEYS:
        value = config[key]
        require(type(value) is int and 1 <= value <= MAX_INT64, "scope identifiers must be positive signed int64")
    canonical_parts(config["secret_file"])

    listen_ports = []
    tokens = {}
    token_names = {
        "admin_listen": "ADMIN_GO_ADDR",
        "viewer_listen": "VIEWER_GO_ADDR",
        "host_listen": "HOST_GO_ADDR",
    }
    for key in LISTEN_KEYS:
        raw = config[key]
        match = LOOPBACK_LISTEN.fullmatch(raw) if isinstance(raw, str) else None
        require(match is not None and 1024 <= int(match[1]) <= 65535, "expected canonical unprivileged 127.0.0.1:port Go listeners")
        listen_ports.append(int(match[1]))
        tokens[token_names[key]] = raw
    require(len(set(listen_ports)) == len(LISTEN_KEYS), "Go loopback listeners must use distinct ports")

    viewer_host, viewer_port = parse_endpoint(config["viewer_origin"], "https")
    host_target_host, host_target_port = parse_endpoint(config["host_socket_target"], "wss")
    require(viewer_host != host_target_host, "viewer_origin and host_socket_target authorities must be distinct")
    viewer_name = viewer_host.partition(":")[0]
    host_target_name = host_target_host.partition(":")[0]
    if "127.0.0.1" in (viewer_name, host_target_name):
        require(viewer_port != host_target_port, "synthetic loopback endpoint port must be distinct")
    else:
        require(viewer_name != host_target_name, "viewer and host endpoint DNS names must be distinct")
    tokens["VIEWER_ORIGIN"] = config["viewer_origin"]
    tokens["VIEWER_HOST"] = viewer_host
    tokens["HOST_ORIGIN"] = HOST_ORIGIN
    tokens["HOST_TARGET_HOST"] = host_target_host
    return tokens, listen_ports, (viewer_port, host_target_port), config["secret_file"]


def template_values(links, config):
    link_tokens, link_ports = links_values(links)
    cfg_tokens, go_ports, external_ports, _ = config_values(config)
    internal_ports = [*link_ports, *go_ports]
    require(len(set(internal_ports)) == len(internal_ports), "port collision across links and Go listeners")
    require(all(port not in internal_ports for port in external_ports), "endpoint port collides with internal listener")
    merged = {**link_tokens, **cfg_tokens}
    require(all(SAFE_VALUE.fullmatch(value) is not None for value in merged.values()), "unsafe template value")
    return merged


def verify_template_layout(component, template):
    if component in ("gateway", "milepost"):
        preamble, *sections = re.split(r"(?m)(?=^[ \t]*(?:listen|frontend|backend)[ \t])", template)
        expected = (
            [("listen admin", "@GATEWAY_IP@:@ADMIN_GATEWAY_PORT@"),
             ("listen staff", "@GATEWAY_IP@:@STAFF_GATEWAY_PORT@"),
             ("listen host", "127.0.0.1:@HOST_INGRESS_PORT@")]
            if component == "gateway"
            else [("listen admin", "127.0.0.1:@ADMIN_LOCAL_PORT@"),
                  ("listen staff", "127.0.0.1:@STAFF_LOCAL_PORT@")]
        )
        require([s.partition("\n")[0] for s in sections] == [head for head, _ in expected], "unexpected HAProxy template sections")
        bind_lines = re.compile(r"(?m)^[ \t]*bind(?=[ \t]|$)(.*)$")
        require(not bind_lines.search(preamble), "unexpected bind in HAProxy template preamble")
        for (_, address), section in zip(expected, sections):
            binds = bind_lines.findall(section)
            require(len(binds) == 1 and binds[0].split(maxsplit=1)[:1] == [address], "unexpected HAProxy listener bind")
        return
    proxies = PROXY_RULE.findall(template)
    require(
        proxies == ["ws://127.0.0.1:@STAFF_LOCAL_PORT@/frontera/v2/$1"] and "ProxyPass" not in template,
        "unexpected Apache proxy target layout",
    )


def render_staff_v2(component, links, config):
    require(component in COMPONENTS, "unknown staff v2 component")
    values = template_values(links, config)
    try:
        template = Path(__file__).resolve().with_name(COMPONENTS[component]).read_text(encoding="ascii")
    except (OSError, UnicodeError):
        raise RenderError("cannot read staff v2 template") from None
    verify_template_layout(component, template)

    def substitute(match):
        token = match[1]
        require(token in values, "unknown staff v2 template placeholder")
        return values[token]

    rendered = re.sub(r"@([A-Z0-9_]+)@", substitute, template)
    require("@" not in rendered, "unreplaced template marker in output")
    return rendered


def read_json_bytes(data):
    require(isinstance(data, (bytes, bytearray)), "expected JSON byte input")
    try:
        text = bytes(data).decode("utf-8")
        require(not text.startswith("\ufeff"), "unexpected UTF-8 BOM in JSON input")
        parsed = json.loads(text, object_pairs_hook=unique_members, parse_constant=reject_constant)
    except RenderError:
        raise
    except (ValueError, RecursionError):
        raise RenderError("invalid or duplicate JSON input") from None
    require(
        all(not match[1] or "\\" not in match[0] for match in JSON_STRING.finditer(text)),
        "JSON member names must be literal",
    )
    return parsed


def read_input_file(path, limit, *, protected):
    def held_open(stack, name, flags, parent=None):
        fd = os.open(name, flags | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        return fd

    def inspect(info):
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "expected bounded regular JSON file")
        require(info.st_nlink == 1, "JSON input must not be a hard-link alias")
        if protected:
            require(
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in (0o400, 0o600),
                "gateway config must be an owner-readable owner-only file",
            )

    def state(info):
        return (
            info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        )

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
        require(state(os.fstat(fd)) == state(before), "input file changed while opening")
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(limit + 1)
        require(
            len(data) == before.st_size
            and state(os.fstat(fd)) == state(before)
            and state(os.stat(name, dir_fd=directory, follow_symlinks=False)) == state(before),
            "input file changed while reading",
        )
        for parent, part, child in ancestors:
            require(
                os.path.samestat(os.stat(part, dir_fd=parent, follow_symlinks=False), os.fstat(child)),
                "input directory changed while reading",
            )
        return data


def render_files(component, links_path, config_path):
    require(component in COMPONENTS, "unknown staff v2 component")
    require(sys.platform == "linux" and os.geteuid() != 0, "CLI rendering requires non-root Linux")
    links_parts = canonical_parts(links_path)
    config_parts = canonical_parts(config_path)
    require(links_parts != config_parts, "links and gateway config paths must be distinct")
    try:
        config = read_json_bytes(read_input_file(config_path, CONFIG_LIMIT, protected=True))
        _, _, _, secret_path = config_values(config)
        require(canonical_parts(secret_path) not in (links_parts, config_parts), "inputs cannot alias secret_file")
        links = read_json_bytes(read_input_file(links_path, PLAN_LIMIT, protected=False))
    except OSError:
        raise RenderError("cannot read local staff v2 inputs") from None
    return render_staff_v2(component, links, config)


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    require(
        len(args) == 3 and args[0] in COMPONENTS,
        "usage: python3 -IB render_staff_v2.py gateway|milepost|apache /abs/links.json /abs/config.json",
    )
    sys.stdout.write(render_files(*args))


if __name__ == "__main__":
    try:
        main()
    except RenderError as error:
        sys.exit(f"FAIL {error}")
    except Exception:
        sys.exit("FAIL cannot render staff v2 configuration")
