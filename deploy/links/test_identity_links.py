"""Rehearse synthetic identity provisioning through the three private mTLS links."""

from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import ssl
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent


class IdentityLinkFailure(Exception):
    pass


@contextmanager
def phase(label):
    try:
        yield
    except IdentityLinkFailure:
        raise
    except Exception:
        raise IdentityLinkFailure(label) from None


def expect(condition):
    if not condition:
        raise ValueError("unexpected fixture result")


def run(cwd, executable, *args, receipt=False):
    result = subprocess.run(
        [executable, *args], cwd=cwd, timeout=10, check=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if receipt else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(cwd)},
    )
    if receipt:
        expect(len(result.stdout) <= 4096)
        return json.loads(result.stdout)


def digest(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))).hexdigest()


def inventory(directory, names, *, subdirs=False):
    info = directory.lstat()
    expect(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid())
    expect({entry.name for entry in directory.iterdir()} == set(names))
    for name in names:
        info = (directory / name).lstat()
        regular = stat.S_ISDIR if subdirs else stat.S_ISREG
        expect(regular(info.st_mode) and stat.S_IMODE(info.st_mode) == (0o700 if subdirs else 0o600)
               and info.st_uid == os.geteuid())


def provision(root, components, names):
    issuer = root / "issuer"
    issuer.mkdir(mode=0o700)

    def openssl(*args):
        run(issuer, "/usr/bin/openssl", *args)

    roots = {"server": "gateway-ca", "client": "portal-ca"}
    with phase("synthetic issuer creation"):
        for ca in roots.values():
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1", "-subj", f"/CN=Fixture {ca}",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                    "-keyout", ca + ".key", "-out", ca + ".pem")
        root_pins = {ca: digest(issuer / (ca + ".pem")) for ca in roots.values()}
        expect(len(set(root_pins.values())) == 2)
        (issuer / "leaf.ext").write_text("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n",
                                         encoding="ascii")

    tls_dirs, client_pins, serial = {}, {}, 0
    issued_files = {"leaf.ext", *(ca + ext for ca in roots.values() for ext in (".key", ".pem"))}
    for component, roles in components.items():
        use = "server" if component == "gateway" else "client"
        site = root / component
        requests, tls = site / "requests", site / "tls"
        site.mkdir(mode=0o700)
        requests.mkdir(mode=0o700)
        tls.mkdir(mode=0o700)
        tls_dirs[component] = tls
        request_names = set()
        for role in roles:
            stem = f"{role}-{use}"
            request_names.add(stem)
            req, ca = requests / stem, roots[use]
            profile = ("--server-name", names[role]) if use == "server" else ()
            common = ("--request-dir", req, *profile)
            with phase(f"identity request {stem}"):
                result = run(site, sys.executable, "-I", "-B", HERE / "prepare_identity.py", "request", stem,
                             *common, receipt=True)
                expect(result == {"status": "identity-request-prepared", "stem": stem})
                inventory(req, (stem + ".csr", stem + ".key"))
            with phase(f"public CSR issuance {stem}"):
                csr, leaf = stem + ".csr", stem + ".crt"
                (issuer / csr).write_bytes((req / csr).read_bytes())
                issued_files.update((csr, leaf))
                serial += 1
                openssl("x509", "-req", "-in", csr, "-copy_extensions", "copy", "-CA", ca + ".pem",
                        "-CAkey", ca + ".key", "-set_serial", str(serial), "-days", "1", "-extfile", "leaf.ext",
                        "-out", leaf)
                pin = digest(issuer / leaf)
            with phase(f"identity staging {stem}"):
                result = run(site, sys.executable, "-I", "-B", HERE / "prepare_identity.py", "stage", stem,
                             *common, "--tls-dir", tls, "--leaf", issuer / leaf, "--issuer-root", issuer / (ca + ".pem"),
                             "--leaf-sha256", pin, "--issuer-sha256", root_pins[ca], receipt=True)
                expect(result == {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": pin})
                if use == "client":
                    client_pins[role] = pin
        with phase(f"runtime trust {component}"):
            expected = {f"{stem}.pem" for stem in request_names}
            inventory(tls, expected)
            opposite = ("portal-ca" if use == "server" else "gateway-ca") + ".pem"
            with (tls / opposite).open("xb") as copy:
                copy.write((issuer / opposite).read_bytes())
            expect(digest(tls / opposite) == root_pins[Path(opposite).stem])
            inventory(tls, expected | {opposite})
            inventory(requests, request_names, subdirs=True)
            inventory(site, ("requests", "tls"), subdirs=True)
    with phase("issuer inventory"):
        inventory(issuer, issued_files)
    return tls_dirs, client_pins


def private_links(stack, root, haproxy, links, backends, names, tls_dirs, pins):
    roles = links["ROLES"]
    gateway = {role: links["reserve_port"](stack) for role in roles}
    local = {role: links["reserve_port"](stack) for role in roles}
    ip = links["TEST_TAILNET_IP"]
    plan = {"gateway_ip": ip, **{part + "_tls_dir": str(path) for part, path in tls_dirs.items()},
            "roles": {role: {"gateway_port": gateway[role].getsockname()[1], "local_port": local[role].getsockname()[1],
                             "go_port": backends[role].server_port, "server_name": names[role],
                             "client_sha256": pins[role]} for role in roles}}
    for part, part_roles in links["COMPONENT_ROLES"].items():
        with phase(f"HAProxy {part}"):
            production = links["RENDERER"]["render_links"](part, plan)
            expect(production.count(ip + ":") == len(part_roles))
            config = root / (part + ".cfg")
            config.write_text(production.replace(ip + ":", "127.0.0.1:"), encoding="ascii")
            sockets = gateway if part == "gateway" else local
            stack.enter_context(links["start_haproxy"](haproxy, config, [sockets[role] for role in part_roles]))
    return plan["roles"]


def verify_links(links, roles, backends, tls_dirs):
    request = links["request"]
    asset = "/frontera/managed.js"
    bearer = links["TEST_BEARER"]
    admin = ("POST", "/v1/milepost", [("Authorization", bearer)], b"{}")
    with phase("authenticated admin request"):
        expect(request(roles["admin"]["local_port"], *admin) == (200, b""))
        (path, headers, body), = backends["admin"].requests
        expect(path == "/v1/milepost" and headers.get_all("Host") == [f"127.0.0.1:{roles['admin']['go_port']}"]
               and headers.get_all("Authorization") == [bearer] and body == b"{}")
    for role in ("staff", "employee"):
        with phase(f"authenticated {role} request"):
            authority = f"{role}.portal.test"
            origin = f"https://{authority}"
            conn = http.client.HTTPConnection("127.0.0.1", roles[role]["local_port"], timeout=3)
            try:
                conn.request("GET", asset, headers={"Host": authority, "Origin": origin, "Connection": "close"})
                with conn.getresponse() as response:
                    expect(response.status == 200 and response.read(4096) == f"{role}:{asset}".encode("ascii"))
            finally:
                conn.close()
            (method, path, headers), = backends[role].requests
            expect((method, path, headers.get("host"), headers.get("origin")) == ("GET", asset, authority, origin))

    for dest, site, client, fields in (("admin", "milepost", "staff", admin),
                                        ("staff", "safeharbor", "employee", ("GET", asset))):
        with phase(f"crossed {client} certificate to {dest}"):
            tls = tls_dirs[site]
            ctx = ssl.create_default_context(cafile=str(tls / "gateway-ca.pem"))
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(tls / (client + "-client.pem"))
            peer = roles[dest]
            status, _ = request(peer["gateway_port"], *fields, context=ctx, name=peer["server_name"])
            expect(status == 403 and all(len(backend.requests) == 1 for backend in backends.values()))


def main():
    with phase("isolated non-root Linux loopback environment and local HAProxy argument"):
        expect(len(sys.argv) == 2 and sys.flags.isolated and sys.dont_write_bytecode)
        links = runpy.run_path(str(HERE / "test_links.py"))
        links["check_environment"]()
        haproxy = Path(sys.argv[1])
        expect(haproxy.is_absolute() and haproxy.is_file() and os.access(haproxy, os.X_OK))
        portal = runpy.run_path(str(HERE.parent / "apache" / "test_portal.py"))

    previous_umask = os.umask(0o077)
    try:
        with phase("identity link fixture setup or cleanup"):
            with tempfile.TemporaryDirectory(prefix="frontera-identity-links-", dir="/tmp") as scratch, ExitStack() as stack:
                root = Path(scratch)
                names = {role: f"{role}.frontera-identity.test" for role in links["ROLES"]}
                tls_dirs, pins = provision(root, links["COMPONENT_ROLES"], names)
                backends = {"admin": stack.enter_context(links["admin_stub"]())}
                backends.update({role: stack.enter_context(portal["gateway_stub"](role)) for role in ("staff", "employee")})
                roles = private_links(stack, root, haproxy, links, backends, names, tls_dirs, pins)
                verify_links(links, roles, backends, tls_dirs)
    finally:
        os.umask(previous_umask)
    print("FRONTERA-IDENTITY-LINKS-OK")


if __name__ == "__main__":
    try:
        main()
    except IdentityLinkFailure as error:
        sys.exit(f"FAIL {error}")
