"""Exercise typed issuer output through the staff-only HAProxy links in an isolated Linux lab."""

from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import ssl
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROLES = ("admin", "staff")
NAMES = {role: f"{role}.frontera.internal" for role in (*ROLES, "employee")}
IDENTITY = runpy.run_path(str(HERE / "test_identity_links.py"))
expect = IDENTITY["expect"]
inventory = IDENTITY["inventory"]
phase = IDENTITY["phase"]


def invoke(root, *argv, refused=False):
    result = subprocess.run(
        argv, cwd=root, timeout=10, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"LANG": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(root)},
    )
    if refused:
        expect(result.returncode == 1 and not result.stdout)
    else:
        expect(result.returncode == 0 and not result.stderr and len(result.stdout) <= 16 << 10)
    return result.stdout


def certificate(path, entry):
    pem = entry["pem"]
    expect(isinstance(pem, str) and re.fullmatch(
        r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n", pem
    ))
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    expect(entry["der_sha256"] == pin)
    path.write_text(pem, encoding="ascii")
    return pin


def provision(root, issuer):
    identity = (sys.executable, "-I", "-B", HERE / "prepare_identity.py")
    roots, tls_dirs, client_pins, all_pins = {}, {}, {}, set()
    batches = (("gateway", "server", (*ROLES, "employee")), ("milepost", "client", ROLES))
    for mode, use, roles in batches:
        site, inbox, certificates = root / mode, root / f"{mode}-public-csrs", root / f"{mode}-public-certs"
        for folder in (site, inbox, certificates):
            folder.mkdir(mode=0o700)
        tls = tls_dirs[mode] = site / "tls"
        tls.mkdir(mode=0o700)
        requests, request_pins = {}, []
        for role in roles:
            stem = f"{role}-{use}"
            # The issuer's full server batch requires an employee CSR. Its key stays outside
            # the gateway fixture's request and TLS directories, and that leaf is never staged.
            request = root / "unused-employee" if role == "employee" else site / stem
            common = ("--request-dir", request, *(
                ("--server-name", NAMES[role]) if use == "server" else ()
            ))
            with phase(f"prepare {stem} public request"):
                reply = json.loads(invoke(site, *identity, "request", stem, *common))
                expect(reply == {"status": "identity-request-prepared", "stem": stem})
                csr_name = stem + ".csr"
                inventory(request, (csr_name, stem + ".key"))
                csr = (request / csr_name).read_bytes()
                (inbox / csr_name).write_bytes(csr)
                request_pins.append(hashlib.sha256(csr).hexdigest())
                requests[stem] = (role, common, csr_name)

        with phase(f"issue and check {mode} batch"):
            csr_names = [fields[2] for fields in requests.values()]
            inventory(inbox, csr_names)
            issue = (issuer, mode, inbox)
            invoke(root, *issue, request_pins[1], request_pins[0], *request_pins[2:], refused=True)
            batch = json.loads(invoke(root, *issue, *request_pins))
            expect(batch.keys() == {"mode", "root", "leaves"} and batch["mode"] == mode
                   and batch["root"].keys() == {"pem", "der_sha256"}
                   and [leaf["stem"] for leaf in batch["leaves"]] == list(requests))
            inventory(inbox, csr_names)
            expect([hashlib.sha256((inbox / name).read_bytes()).hexdigest() for name in csr_names] == request_pins)
            issuer_root = roots[mode] = certificates / "root.crt"
            root_pin = certificate(issuer_root, batch["root"])
            expect(root_pin not in all_pins)
            all_pins.add(root_pin)

        for entry in batch["leaves"]:
            stem = entry["stem"]
            role, common, _ = requests[stem]
            leaf = certificates / f"{stem}.crt"
            with phase(f"verify the pinned direct {stem} chain"):
                expect(entry.keys() == {"stem", "pem", "der_sha256"})
                pin = certificate(leaf, entry)
                expect(pin not in all_pins)
                all_pins.add(pin)
                hostname = ("-verify_hostname", NAMES[role]) if use == "server" else ()
                invoke(root, "/usr/bin/openssl", "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                       "-x509_strict", "-check_ss_sig", "-verify_depth", "0", "-purpose", "ssl" + use,
                       "-trusted", issuer_root, *hostname, leaf)
            if role == "employee":
                continue
            with phase(f"stage {stem} using the independently computed pins"):
                stage = (*identity, "stage", stem, *common, "--tls-dir", tls, "--leaf", leaf,
                         "--issuer-root", issuer_root, "--issuer-sha256", root_pin, "--leaf-sha256")
                if stem == "admin-client":
                    invoke(site, *stage, root_pin, refused=True)
                    inventory(tls, ())
                reply = json.loads(invoke(site, *stage, pin))
                expect(reply == {"status": "identity-pem-staged", "stem": stem, "leaf_sha256": pin})
                if use == "client":
                    client_pins[role] = pin

        inventory(certificates, ["root.crt", *(stem + ".crt" for stem in requests)])
        inventory(site, ("tls", *(f"{role}-{use}" for role in ROLES)), subdirs=True)

    with phase("install only the opposite public roots and staff-side identities"):
        for mode, use, opposite, filename in (
            ("gateway", "server", "milepost", "portal-ca.pem"),
            ("milepost", "client", "gateway", "gateway-ca.pem"),
        ):
            tls = tls_dirs[mode]
            (tls / filename).write_bytes(roots[opposite].read_bytes())
            inventory(tls, (filename, *(f"{role}-{use}.pem" for role in ROLES)))
    return tls_dirs, client_pins


def staff_links(stack, root, haproxy, links, backends, tls_dirs, pins):
    render = (sys.executable, "-I", "-B", HERE / "render_links.py")
    addr = links["TEST_TAILNET_IP"]
    remote = {role: links["reserve_port"](stack) for role in ROLES}
    local = {role: links["reserve_port"](stack) for role in ROLES}
    roles = {role: {"gateway_port": remote[role].getsockname()[1], "local_port": local[role].getsockname()[1],
                    "server_name": NAMES[role], "client_sha256": pins[role]} for role in ROLES}
    ports = {role: backends[role].server_port for role in ROLES}
    used = {*ports.values(), *(role[field] for role in roles.values() for field in ("local_port", "gateway_port"))}
    employee_port, host_port = [port for port in range(20000, 20008) if port not in used][:2]
    blueprint = {**{mode + "_tls_dir": str(tls) for mode, tls in tls_dirs.items()}, "roles": roles}
    pilot = {
        "admin_listen": f"127.0.0.1:{ports['admin']}", "signal_listen": f"127.0.0.1:{ports['staff']}",
        "employee_signal_listen": f"127.0.0.1:{employee_port}", "host_signal_listen": f"127.0.0.1:{host_port}",
        "viewer_origin": "https://staff.portal.test", "employee_origin": "https://employee.portal.test",
        "host_origin": "https://fixture-node.fixture-tailnet.ts.net", "secret_file": str(root / "unused-broker-secret"),
        "scope": {"tenant_id": 11, "client_id": 23, "agent_id": 31, "staff_user_id": 42},
        "viewer_ip": "100.79.46.30", "host_ip": "100.79.46.31", "relay_ip": addr,
    }
    blueprint_path, pilot_path, plan_path = (root / name for name in ("links.json", "pilot.json", "plan.json"))
    with phase("bind the staff-only blueprint to the pilot"):
        blueprint_path.write_text(json.dumps(blueprint), encoding="ascii")
        pilot_path.write_text(json.dumps(pilot), encoding="ascii")
        bound = invoke(root, *render, "bind-staff", blueprint_path, pilot_path)
        expect(json.loads(bound) == {**blueprint, "gateway_ip": addr,
                                     "roles": {role: {**roles[role], "go_port": ports[role]} for role in ROLES}})
        plan_path.write_bytes(bound)
    for mode, reservations in (("gateway-staff", remote), ("milepost-staff", local)):
        with phase(f"render, syntax-check and start {mode}"):
            production = invoke(root, *render, mode, plan_path).decode("ascii")
            expect(re.findall(r"(?m)^[ \t]*((?:listen|frontend|backend)[ \t].*)$", production)
                   == [f"listen {role}" for role in ROLES])
            expect(len(re.findall(r"(?m)^[ \t]*bind[ \t]", production)) == len(ROLES)
                   and production.count(addr + ":") == len(ROLES)
                   and "employee" not in production and "safeharbor" not in production)
            config = root / f"{mode}.cfg"
            # Replace only the synthetic tailnet endpoint. All TLS and routing directives are unchanged.
            config.write_text(production.replace(addr + ":", "127.0.0.1:"), encoding="ascii")
            stack.enter_context(links["start_haproxy"](haproxy, config, [reservations[role] for role in ROLES]))
    return json.loads(bound)["roles"]


def verify_links(links, roles, backends, tls):
    request = links["request"]
    bearer = links["TEST_BEARER"]
    admin = ("POST", "/v1/milepost", [("Authorization", bearer)], b"{}")
    asset = "/frontera/managed.js"
    authority = "staff.portal.test"
    origin = f"https://{authority}"
    with phase("staff-only admin link rewrites Host and preserves authorization and payload"):
        expect(request(roles["admin"]["local_port"], *admin) == (200, b""))
        (path, headers, body), = backends["admin"].requests
        expect(path == admin[1] and headers.get_all("Host") == [f"127.0.0.1:{roles['admin']['go_port']}"]
               and headers.get_all("Authorization") == [bearer] and body == b"{}")
    with phase("staff-only viewer link preserves Host and Origin"):
        connection = http.client.HTTPConnection("127.0.0.1", roles["staff"]["local_port"], timeout=3)
        try:
            connection.request("GET", asset, headers={"Host": authority, "Origin": origin, "Connection": "close"})
            with connection.getresponse() as response:
                expect(response.status == 200 and response.read(4096) == f"staff:{asset}".encode("ascii"))
        finally:
            connection.close()
        (method, path, headers), = backends["staff"].requests
        expect((method, path, headers.get("host"), headers.get("origin")) == ("GET", asset, authority, origin))

    for role, wrong, fields in (("admin", "staff", admin), ("staff", "admin", ("GET", asset))):
        with phase(f"gateway rejects a valid {wrong} client on the {role} link before forwarding"):
            context = ssl.create_default_context(cafile=str(tls / "gateway-ca.pem"))
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(tls / f"{wrong}-client.pem")
            status, _ = request(roles[role]["gateway_port"], *fields, context=context, name=NAMES[role])
            expect(status == 403 and all(len(backend.requests) == 1 for backend in backends.values()))


def main():
    with phase("expected isolated non-root Linux and two trusted absolute executable paths"):
        expect(len(sys.argv) == 3 and sys.flags.isolated and sys.dont_write_bytecode)
        links = runpy.run_path(str(HERE / "test_links.py"))
        links["check_environment"]()
        haproxy, issuer = map(Path, sys.argv[1:])
        expect(all(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK)
                   for binary in (haproxy, issuer)) and not haproxy.samefile(issuer))
        portal = runpy.run_path(str(HERE.parent / "apache" / "test_portal.py"))

    previous_umask = os.umask(0o077)
    try:
        with phase("staff issuer link fixture setup or cleanup"):
            with tempfile.TemporaryDirectory(prefix="frontera-staff-issuer-", dir="/tmp") as scratch, ExitStack() as stack:
                root = Path(scratch)
                tls_dirs, pins = provision(root, issuer)
                backends = {"admin": stack.enter_context(links["admin_stub"]()),
                            "staff": stack.enter_context(portal["gateway_stub"]("staff"))}
                roles = staff_links(stack, root, haproxy, links, backends, tls_dirs, pins)
                verify_links(links, roles, backends, tls_dirs["milepost"])
    finally:
        os.umask(previous_umask)
    print("FRONTERA-STAFF-ISSUER-OK")


if __name__ == "__main__":
    try:
        main()
    except IDENTITY["IdentityLinkFailure"] as error:
        sys.exit(f"FAIL {error}")
