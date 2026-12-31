#!/usr/bin/env python3
"""cs-pki-renew — renew the Nginx TLS certificates from HashiCorp Vault PKI.

Installed by playbook 06.4 as /usr/local/sbin/cs-pki-renew and run daily
by /etc/cron.d/cs-pki-renew (root). Python 3 standard library + the
host's `openssl` and `docker` CLIs only.

For every service in the config file it reads <cert_dir>/<name>.crt and
issues a new certificate from <pki_mount>/issue/<role> when the file is
missing, was not issued by this Vault's intermediate (e.g. the temporary
self-signed pair from playbook 05), does not match the service's name,
or expires in less than `renew_before_days` days (--force: always).
New files are written atomically (temp file + rename, 0600), then
`nginx -t` checks the configuration and `nginx -s reload` loads it. If
the check fails, the previous files are put back.

Auth: AppRole (role_id + secret_id from the config file, root 0600).
The AppRole is bound to the Docker gateway address, i.e. it only works
from this host through 127.0.0.1:8200; the token lives 15 minutes and is
revoked at the end of the run.

Metrics (Prometheus text format, <textfile_dir>/cs_tls.prom):
  cs_tls_cert_expiry_timestamp{service,common_name}  notAfter, Unix time
  cs_tls_renew_last_success_timestamp                last successful run
  cs_tls_renew_last_run_success                      1/0 for the last run

The same facts go to cyber_sentinel_ai.host_status in PostgreSQL, where the
API Usage Monitor workflow looks for certificates that expire soon and for
renewals that stopped working.

Usage: cs-pki-renew [--config PATH] [--force] [--service NAME]
Exit:  0 ok · 1 error (details on stderr; cron sends them to journald)
"""

import argparse
import calendar
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

DEFAULT_CONFIG = "/etc/cyber-sentinel/pki-renew.json"


def log(msg):
    print(msg, flush=True)


def err(msg):
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ Vault
def vault(conf, method, path, body=None, token=None):
    req = urllib.request.Request(
        f"{conf['vault_addr'].rstrip('/')}/v1/{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    if token:
        req.add_header("X-Vault-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace").strip()
        raise RuntimeError(f"Vault {method} {path}: HTTP {e.code} {detail}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"Vault {method} {path}: {e.reason}") from None
    return json.loads(raw) if raw else {}


def login(conf):
    resp = vault(conf, "POST", "auth/approle/login",
                 {"role_id": conf["role_id"], "secret_id": conf["secret_id"]})
    return resp["auth"]["client_token"]


# ------------------------------------------------------------------ cert inspection
def cert_info(path):
    """notAfter (Unix time), issuer CN and DNS SANs of a PEM file, or None."""
    if not os.path.exists(path):
        return None
    res = subprocess.run(
        ["openssl", "x509", "-in", path, "-noout", "-enddate",
         "-issuer", "-nameopt", "RFC2253", "-ext", "subjectAltName"],
        capture_output=True, text=True)
    if res.returncode != 0:
        return None
    out = res.stdout
    m = re.search(r"notAfter=(.+)", out)
    not_after = calendar.timegm(time.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")) if m else 0
    m = re.search(r"issuer=.*?CN=((?:\\,|[^,])+)", out)
    issuer_cn = m.group(1).replace("\\,", ",").strip() if m else ""
    sans = re.findall(r"DNS:([^,\s]+)", out)
    return {"not_after": not_after, "issuer_cn": issuer_cn, "sans": sans}


def renew_reason(conf, svc, info, force):
    if force:
        return "forced"
    if info is None:
        return "no certificate"
    if info["issuer_cn"] != conf["issuer_cn"]:
        return f"issued by '{info['issuer_cn'] or '?'}', not by this Vault"
    if svc["common_name"] not in info["sans"]:
        return f"SANs {info['sans']} do not cover {svc['common_name']}"
    days_left = (info["not_after"] - time.time()) / 86400
    if days_left < conf["renew_before_days"]:
        return f"{days_left:.1f} days left"
    return None


# ------------------------------------------------------------------ files
def atomic_write(path, data, uid, gid):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".cs-pki-")
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, uid, gid)
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read_or_none(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def nginx(conf, *args):
    return subprocess.run(["docker", "exec", conf["nginx_container"], "nginx", *args],
                          capture_output=True, text=True)


# ------------------------------------------------------------------ metrics
def write_metrics(conf, ok):
    d = conf.get("textfile_dir")
    if not d or not os.path.isdir(d):
        return
    path = os.path.join(d, "cs_tls.prom")
    last_success = 0
    old = read_or_none(path) or ""
    m = re.search(r"^cs_tls_renew_last_success_timestamp (\d+)", old, re.M)
    if m:
        last_success = int(m.group(1))
    if ok:
        last_success = int(time.time())
    lines = [
        "# HELP cs_tls_cert_expiry_timestamp notAfter of the Nginx TLS certificate (Unix time).",
        "# TYPE cs_tls_cert_expiry_timestamp gauge",
    ]
    for svc in conf["services"]:
        info = cert_info(os.path.join(conf["cert_dir"], f"{svc['name']}.crt"))
        if info:
            lines.append(f'cs_tls_cert_expiry_timestamp{{service="{svc["name"]}",'
                         f'common_name="{svc["common_name"]}"}} {info["not_after"]}')
    lines += [
        "# HELP cs_tls_renew_last_success_timestamp Last successful cs-pki-renew run (Unix time).",
        "# TYPE cs_tls_renew_last_success_timestamp gauge",
        f"cs_tls_renew_last_success_timestamp {last_success}",
        "# HELP cs_tls_renew_last_run_success 1 if the last cs-pki-renew run succeeded.",
        "# TYPE cs_tls_renew_last_run_success gauge",
        f"cs_tls_renew_last_run_success {1 if ok else 0}",
    ]
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".cs_tls.")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# ------------------------------------------------------------------ database
def sql_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def status_sql(conf, ok):
    """SQL that replaces this job's rows in host_status."""
    rows = []
    for svc in conf["services"]:
        info = cert_info(os.path.join(conf["cert_dir"], f"{svc['name']}.crt"))
        if info:
            rows.append(f"({sql_literal('tls:' + svc['common_name'])}, NULL::timestamptz, to_timestamp({info['not_after']}))")
    # A failed run keeps the time of the last success.
    ok_at = "now()" if ok else "(SELECT ok_at FROM cyber_sentinel_ai.host_status WHERE name = 'tls_renew')"
    rows.append(f"('tls_renew', {ok_at}, NULL::timestamptz)")
    names = ", ".join(sql_literal("tls:" + s["common_name"]) for s in conf["services"])
    return (f"BEGIN; DELETE FROM cyber_sentinel_ai.host_status WHERE name LIKE 'tls:%' AND name NOT IN ({names}); "
            "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, expires_at) VALUES " + ", ".join(rows) +
            " ON CONFLICT (name) DO UPDATE SET ok_at = EXCLUDED.ok_at, expires_at = EXCLUDED.expires_at, "
            "reported_at = now(); COMMIT;")


def write_status(conf, ok):
    container = conf.get("postgres_container")
    if not container:
        return
    res = subprocess.run(
        ["docker", "exec", "-i", container, "psql", "-U", "postgres", "-d", "cyber_intelligence",
         "-Xq", "-v", "ON_ERROR_STOP=1"],
        input=status_sql(conf, ok), capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip())


# ------------------------------------------------------------------ main
def run(conf, force, only):
    services = [s for s in conf["services"] if not only or s["name"] == only]
    if only and not services:
        raise RuntimeError(f"unknown service '{only}'")

    todo = []
    for svc in services:
        crt = os.path.join(conf["cert_dir"], f"{svc['name']}.crt")
        info = cert_info(crt)
        reason = renew_reason(conf, svc, info, force)
        if reason:
            todo.append((svc, reason))
        else:
            days = (info["not_after"] - time.time()) / 86400
            log(f"ok      {svc['name']:<16} {svc['common_name']} ({days:.0f} days left)")
    if not todo:
        log("nothing to renew")
        return

    token = login(conf)
    backups = {}
    try:
        for svc, reason in todo:
            data = vault(conf, "POST", f"{conf['pki_mount']}/issue/{conf['role']}",
                         {"common_name": svc["common_name"], "ttl": conf["leaf_ttl"]},
                         token)["data"]
            crt = os.path.join(conf["cert_dir"], f"{svc['name']}.crt")
            key = os.path.join(conf["cert_dir"], f"{svc['name']}.key")
            backups.setdefault(crt, read_or_none(crt))
            backups.setdefault(key, read_or_none(key))
            # Leaf + intermediate; the root is what clients trust.
            chain = data["certificate"].strip() + "\n" + data["issuing_ca"].strip() + "\n"
            atomic_write(key, data["private_key"].strip() + "\n", conf["owner_uid"], conf["owner_gid"])
            atomic_write(crt, chain, conf["owner_uid"], conf["owner_gid"])
            log(f"issued  {svc['name']:<16} {svc['common_name']} serial {data['serial_number']} ({reason})")
    finally:
        try:
            vault(conf, "POST", "auth/token/revoke-self", {}, token)
        except RuntimeError as e:
            err(f"could not revoke the AppRole token: {e}")

    test = nginx(conf, "-t")
    if test.returncode != 0:
        for path, content in backups.items():
            if content is None:
                if os.path.exists(path):
                    os.unlink(path)
            else:
                atomic_write(path, content, conf["owner_uid"], conf["owner_gid"])
        raise RuntimeError("nginx -t failed, previous files restored:\n" + test.stderr.strip())
    reload = nginx(conf, "-s", "reload")
    if reload.returncode != 0:
        raise RuntimeError("nginx -s reload failed: " + reload.stderr.strip())
    log(f"nginx reloaded ({len(todo)} certificate(s) renewed)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--force", action="store_true", help="renew every certificate now")
    ap.add_argument("--service", help="only this service (name from the config)")
    args = ap.parse_args()

    with open(args.config) as f:
        conf = json.load(f)
    ok = False
    try:
        run(conf, args.force, args.service)
        ok = True
    except Exception as e:  # noqa: BLE001 — every failure must reach the log and metrics
        err(str(e))
    finally:
        try:
            write_metrics(conf, ok)
        except Exception as e:  # noqa: BLE001
            err(f"metrics: {e}")
        try:
            write_status(conf, ok)
        except Exception as e:  # noqa: BLE001
            err(f"host_status: {e}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
