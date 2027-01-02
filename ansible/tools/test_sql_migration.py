#!/usr/bin/env python3
# ============================================================
# Cyber Sentinel — SQL migration test (#57)
# ============================================================
# Proves that the schema scripts run on a CLEAN database and re-run on an
# EXISTING one (idempotency), the way playbooks 04.3 and 04.5 run them:
#
#   pass 1 (clean DB):  db_deployment.sql → db_dns_log_role.sql → db_partitioning_retention.sql
#                       → db_ai_pipeline.sql → db_blocklists.sql
#                       → db_sandbox.sql → db_retro_hunt.sql → db_dw.sql → db_prompt_eval.sql → db_unblock.sql
#                       → db_engram.sql (04.3)
#                       → db_ai_config_editor.sql (04.5)
#   pass 2 (same DB):   all of them again, same order (SCRIPTS below)
#
# after each pass the checks 04.3 [04.3.2.1] and 04.5 [04.5.1.4] run too.
# Any SQL error fails the test (psql -v ON_ERROR_STOP=1); timing is printed
# per file and pass.
#
# Database: a throwaway container of the real postgres_db image (built from
# config/postgres/Dockerfile.postgres with the pinned base), started with the
# same flags as in docker-compose-cyber-sentinel.yml (pg_cron preloaded).
#
# Subcommands (CI runs `all`):
#   render --out DIR                 Jinja2-render the SQL with test values
#                                    (needs jinja2, like Ansible's template)
#   run --sql-dir DIR --image TAG    run the rendered SQL in a fresh container
#                                    (needs docker; Python stdlib only)
#   all --image TAG                  render into a temp dir, then run
#   ... --speed                      afterwards fill the database with a week
#                                    of made-up DNS queries and time the
#                                    queries the workflows wait for, see SPEED
#   ... --ui-image TAG               afterwards start the AI Config UI on that
#                                    database and open every page, see UI_CHECK
#
# Local run (no docker on the Mac): render on the Mac with the Ansible venv,
# run on the dev VM:
#   ~/ansible_mac_venv/bin/python ansible/tools/test_sql_migration.py render --out /tmp/cs_sql
#   scp -r /tmp/cs_sql ansible/tools/test_sql_migration.py config/postgres/Dockerfile.postgres dev:/tmp/
#   ssh dev 'docker build -q -f /tmp/Dockerfile.postgres --build-arg PGVECTOR_IMAGE=<cs_base_images.postgres_db> -t cs-postgres:sqltest /tmp \
#            && python3 /tmp/test_sql_migration.py run --sql-dir /tmp/cs_sql --image cs-postgres:sqltest'
#
# Exit code: 0 = PASS, 1 = FAIL (an SQL error or a failed check).
# ============================================================
import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SQL_DIR = os.path.join(REPO, "config", "postgres")

# Same order as the playbooks: 04.3 postgres_scripts, then 04.5.
SCRIPTS = [
    ("04.3", "db_deployment.sql"),
    ("04.3", "db_dns_log_role.sql"),
    ("04.3", "db_partitioning_retention.sql"),
    ("04.3", "db_ai_pipeline.sql"),
    ("04.3", "db_blocklists.sql"),
    ("04.3", "db_sandbox.sql"),
    ("04.3", "db_retro_hunt.sql"),
    ("04.3", "db_dw.sql"),
    ("04.3", "db_prompt_eval.sql"),
    ("04.3", "db_unblock.sql"),
    ("04.3", "db_engram.sql"),
    ("04.5", "db_ai_config_editor.sql"),
]

# Test values for the Jinja2 variables the SQL uses. Role names differ from
# prod on purpose; passwords follow 04.5's rule (>= 20 chars of [A-Za-z0-9_-]).
TEST_VARS = {
    "postgres_user": "cs_ci_app",
    "vault_postgres_password": secrets.token_hex(16),
    "ai_config_db_user": "cs_ci_ai_config",
    "vault_ai_config_db_password": secrets.token_hex(16),
    "vault_egress_db_password": secrets.token_hex(16),
    "vault_engram_db_password": secrets.token_hex(16),
    "vault_dns_log_db_password": secrets.token_hex(16),
    "sandbox_db_user": "cs_ci_sandbox",
    "vault_n8n_user": "ci-n8n@example.invalid",
    # vault_n8n_alert_to left undefined: exercises `default(vault_n8n_user, true)`
}

# 04.3 [04.3.2.1] and 04.5 [04.5.1.4], same queries as the playbooks.
CHECKS = {
    "04.3.2.1 one active prompt + vector memory table": """
        SELECT (SELECT count(*) FROM cyber_sentinel_ai.prompt_templates WHERE is_active) = 1
           AND to_regclass('cyber_sentinel_ai.verdict_vectors') IS NOT NULL;""",
    "04.5.1.4 AI Config UI role privileges": """
        SELECT has_table_privilege('{u}', 'cyber_sentinel_ai.ai_settings', 'SELECT')
           AND has_column_privilege('{u}', 'cyber_sentinel_ai.ai_settings', 'value', 'UPDATE')
           AND NOT has_table_privilege('{u}', 'cyber_sentinel_ai.ai_settings', 'DELETE')
           AND NOT has_table_privilege('{u}', 'cyber_sentinel.dns_queries', 'SELECT')
           AND has_table_privilege('{u}', 'cyber_sentinel_ai.excluded_clients', 'INSERT')
           AND NOT has_schema_privilege('{u}', 'cyber_sentinel_ai', 'CREATE')
           AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = '{u}');""",
    "log processor role adds DNS queries and nothing else": """
        SELECT has_column_privilege('dns_log_writer', 'cyber_sentinel.dns_queries', 'domain', 'INSERT')
           AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                           WHERE n.nspname LIKE 'cyber_sentinel%' AND c.relkind IN ('r', 'p', 'v', 'm')
                             AND (has_any_column_privilege('dns_log_writer', c.oid, 'SELECT, UPDATE')
                                  OR has_table_privilege('dns_log_writer', c.oid, 'DELETE, TRUNCATE')
                                  OR c.relname <> 'dns_queries'
                                     AND has_any_column_privilege('dns_log_writer', c.oid, 'INSERT')))
           AND NOT has_schema_privilege('dns_log_writer', 'cyber_sentinel', 'CREATE')
           AND NOT has_schema_privilege('dns_log_writer', 'cyber_sentinel_ai', 'USAGE');""",
    # Rolled back: a popular site (Tranco) that hosts user content is analysed,
    # Amazon's shared S3 endpoint is not, a bucket is.
    "default exclusions and allow-list entries": """
        BEGIN;
        INSERT INTO cyber_sentinel_ai.domain_allowlist (domain, source, rank)
        VALUES ('weebly.com', 'tranco', 1), ('run.app', 'tranco', 2), ('popular.test', 'tranco', 3),
               ('amazonaws.com', 'tranco', 4);
        SELECT cyber_sentinel_ai.is_allowlisted('www.popular.test')
           AND NOT cyber_sentinel_ai.is_allowlisted('evil.weebly.com')
           AND NOT cyber_sentinel_ai.is_allowlisted('evil.run.app')
           AND cyber_sentinel_ai.is_allowlisted('s3-w.us-east-1.amazonaws.com')
           AND NOT cyber_sentinel_ai.is_allowlisted('evil.s3.us-east-1.amazonaws.com');
        ROLLBACK;""",
    # Rolled back: the panel sees from this time that the main workflow runs,
    # also when there is nothing to check (#233).
    "main workflow leaves the time of its last run": """
        BEGIN;
        SELECT FROM cyber_sentinel_ai.claim_next_observable();
        SELECT last_run_at = now() AND has_table_privilege('{u}', 'cyber_sentinel_ai.workflow_heartbeat', 'SELECT')
        FROM cyber_sentinel_ai.workflow_heartbeat WHERE workflow = 'main';
        ROLLBACK;""",
    "role of Engram: one function and nothing else (#236)": """
        SELECT has_function_privilege('engram_writer', 'engram_inbox.engram_submit(jsonb)', 'EXECUTE')
           AND NOT has_schema_privilege('engram_writer', 'cyber_sentinel_ai', 'USAGE')
           AND NOT has_schema_privilege('engram_writer', 'cyber_sentinel', 'USAGE')
           AND NOT has_schema_privilege('engram_writer', 'engram_inbox', 'CREATE')
           AND NOT has_table_privilege('{u}', 'cyber_sentinel_ai.engram_proposals', 'UPDATE')
           AND has_function_privilege('{u}', 'cyber_sentinel_ai.engram_decide(bigint, boolean, text)', 'EXECUTE');""",
    # Rolled back: a domain only an excluded device asks for is in neither
    # queue, one another device asks for too stays, a disabled entry is ignored.
    "excluded devices stay out of both work queues": """
        BEGIN;
        INSERT INTO cyber_sentinel.dns_queries (timestamp, query_type, source_ip, domain, response_ip)
        SELECT LOCALTIMESTAMP, 'reply', v.ip, v.d, '192.0.2.10'
        FROM (VALUES ('198.51.100.24', 'telemetry.work.test'), ('198.51.100.24', 'telemetry.shared.test'),
                     ('198.51.100.11', 'telemetry.shared.test'), ('198.51.100.25', 'telemetry.disabled.test')) v(ip, d),
             generate_series(1, 50);
        INSERT INTO cyber_sentinel_ai.excluded_clients (ip, is_active)
        VALUES ('198.51.100.24', TRUE), ('198.51.100.25', FALSE);
        SELECT (SELECT string_agg(fqdn || ' ' || source_ips, ',' ORDER BY fqdn)
                FROM cyber_sentinel_ai.v_pending_observables WHERE fqdn LIKE 'telemetry.%.test')
               = 'telemetry.disabled.test 198.51.100.25,telemetry.shared.test 198.51.100.11'
           AND (SELECT string_agg(fqdn || ' ' || query_count, ',' ORDER BY fqdn)
                FROM cyber_sentinel_ai.v_blocklist_ai_queue WHERE fqdn LIKE 'telemetry.%.test')
               = 'telemetry.disabled.test 50,telemetry.shared.test 50';
        ROLLBACK;""",
}


def render(out_dir):
    import jinja2  # only this subcommand needs it

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(SQL_DIR),
        undefined=jinja2.StrictUndefined,  # a new variable must be added to TEST_VARS
        keep_trailing_newline=True,
    )
    os.makedirs(out_dir, exist_ok=True)
    for _, name in SCRIPTS:
        text = env.get_template(name).render(**TEST_VARS)
        with open(os.path.join(out_dir, name), "w") as f:
            f.write(text)
    with open(os.path.join(out_dir, "ai_config_db_user"), "w") as f:
        f.write(TEST_VARS["ai_config_db_user"])
    print(f"rendered {len(SCRIPTS)} SQL files into {out_dir}")


# The size of a busy week at home: 750,000 queries of 12 devices for 7,000
# domains with up to 4 addresses each, 20,000 allow-listed domains, 20,000
# verdicts of the last 60 days.
SPEED_DATA = """
INSERT INTO cyber_sentinel.dns_queries (timestamp, query_type, source_ip, domain, response_ip)
SELECT LOCALTIMESTAMP - random() * interval '7 days', 'reply', '192.0.2.' || (1 + n % 12),
       CASE WHEN d % 40 = 0 THEN 'telemetry' ELSE 'www' END || d || '.site' || d % 15000 || '.example',
       '93.' || d % 200 || '.' || d % 250 || '.' || n % 4
FROM (SELECT n, (7000 * random() ^ 3)::int AS d FROM generate_series(1, 750000) n) x;
INSERT INTO cyber_sentinel_ai.domain_allowlist (domain, source, rank)
SELECT CASE WHEN n % 4 = 0 THEN 'site' || n || '.example' ELSE 'popular' || n || '.example' END, 'tranco', n
FROM generate_series(1, 20000) n ON CONFLICT DO NOTHING;
WITH r AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score, threat_label, analyzed_at)
           SELECT 1 + n % 5, 'test', LOCALTIMESTAMP - n * interval '4 minutes' FROM generate_series(1, 20000) n
           RETURNING id, threat_score, analyzed_at)
INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, vt_malicious, rule_score, final_score, ai_status, analyzed_at)
SELECT id, 'www' || id || '.site' || id % 15000 || '.example', '93.' || id % 200 || '.' || id % 250 || '.0', 0,
       threat_score, threat_score, 'ok', analyzed_at FROM r;
VACUUM ANALYZE;
"""
# (what, seconds allowed, SQL). 15 s is where the panel gives up. The limits
# only have to catch a query that became many times slower, as in v2.5.0,
# where the two queues went from about 4 s to 50 s on prod.
SPEED = [
    ("queue of the main workflow", 15, "SELECT count(*) > 1000 FROM cyber_sentinel_ai.v_pending_observables;"),
    ("next domain for the main workflow", 15, "BEGIN; SELECT count(*) = 1 FROM cyber_sentinel_ai.claim_next_observable(); ROLLBACK;"),
    ("queue of the blocklist workflow", 15, "SELECT count(*) > 10 FROM cyber_sentinel_ai.v_blocklist_ai_queue;"),
    ("queue of Deep Recon", 5, "SELECT count(*) > 0 FROM cyber_sentinel_ai.v_pending_recon;"),
    ("list of verdicts", 5, "SELECT count(*) = 50 FROM (SELECT * FROM cyber_sentinel_ai.v_verdicts_ui ORDER BY analyzed_at DESC LIMIT 50) v;"),
    ("retro hunt, 3000 entries", 10, """BEGIN; SELECT count(*) = 0 FROM cyber_sentinel_ai.retro_hunt((SELECT jsonb_agg(jsonb_build_object(
        'id', n::text, 'type', 'domain', 'host', 'bad' || n || '.example', 'confidence', 100)) FROM generate_series(1, 3000) n));
        ROLLBACK;"""),
    ("daily statistics", 10, "BEGIN; SELECT cyber_sentinel_dw.load_day(CURRENT_DATE - 1) IS NOT NULL; ROLLBACK;"),
]


def check_speed(db_container):
    """Number of queries that are too slow or answer wrongly."""
    psql = ["docker", "exec", "-i", db_container, "psql", "-U", "postgres", "-d", "cyber_intelligence", "-XAtq", "-v", "ON_ERROR_STOP=1"]
    print("-- speed with a week of made-up queries")
    t0 = time.time()
    r = sh(psql, input=SPEED_DATA)
    if r.returncode:
        print(f"   FAIL  test data: {r.stderr.strip()[:300]}")
        return 1
    print(f"         test data written in {time.time() - t0:.0f} s")
    failed = 0
    for what, limit, q in SPEED:
        t0 = time.time()
        r = sh(psql, input=f"SET statement_timeout = '{limit}s';\n{q}")
        ok = r.returncode == 0 and r.stdout.strip() == "t"
        failed += not ok
        note = "" if ok else ": " + (r.stderr.strip() or "answer " + r.stdout.strip())[:200]
        print(f"   {'PASS' if ok else 'FAIL'}  {what:<34} {time.time() - t0:6.2f} s of {limit}{note}")
    return failed


# Runs inside the ai-config-ui image, with the real role of the panel. Opens
# every page that needs no argument, saves one setting and reads it back.
UI_CHECK = r"""
import html, re, sys
import app as m
c = m.app.test_client()
bad = 0
def check(name, ok, detail=""):
    global bad
    bad += not ok
    print(f"   {'PASS' if ok else 'FAIL'}  panel {name}{': ' + detail if detail else ''}")
check("asks for a password", c.get("/settings").status_code == 302)
with c.session_transaction() as s:
    s["user"], s["csrf"] = "ci", "t"
pages = sorted({r.rule for r in m.app.url_map.iter_rules() if "GET" in r.methods and not r.arguments} - {"/login"})
wrong = []
for p in pages:
    r = c.get(p)
    text = html.unescape(r.get_data(as_text=True))
    if r.status_code != 200 or "run playbook" in text or "Database error" in text:
        wrong.append(f"{p} {r.status_code}")
check(f"opens {len(pages)} pages", not wrong and len(pages) > 15, ", ".join(wrong))
page = c.get("/settings").get_data(as_text=True)
form = {"_csrf": "t", "ack_warnings": "1"}
for tag in re.findall(r"<input[^>]*name=\"[ov]__[^>]*>", page):
    form[re.search(r'name="([^"]*)"', tag)[1]] = html.unescape(re.search(r'value="([^"]*)"', tag)[1])
for name, body in re.findall(r'<select name="(v__[^"]*)">(.*?)</select>', page, re.S):
    form[name] = re.search(r'value="([^"]*)"[^>]*selected', body)[1]
new = "4" if form["v__email_min_score"] != "4" else "5"
form["v__email_min_score"] = new
r = c.post("/settings", data=form, follow_redirects=True)
with m.app.test_request_context(), m.db(readonly=True) as conn:
    saved = conn.execute("SELECT value::int AS v FROM ai_settings WHERE key = 'email_min_score'").fetchone()["v"]
check("saves a setting", saved == int(new), "" if saved == int(new) else re.sub(r"\s+", " ", " ".join(re.findall(r'class="flash[^>]*>(.*?)<', r.get_data(as_text=True), re.S)))[:300])
check("shows it in the change log", "email_min_score" in c.get("/audit").get_data(as_text=True))
sys.exit(bad)
"""


def check_ui(db_container, sql_dir, image):
    """Number of failed panel checks."""
    with open(os.path.join(sql_dir, "ai_config_db_user")) as f:
        user = f.read().strip()
    # A new password for the panel's role, so none has to be written to a file.
    password = secrets.token_hex(16)
    r = sh(["docker", "exec", "-i", db_container, "psql", "-U", "postgres", "-d", "cyber_intelligence", "-Xq", "-v", "ON_ERROR_STOP=1"],
           input=f"ALTER ROLE {user} PASSWORD '{password}';")
    if r.returncode:
        print(f"   FAIL  password of the panel's role: {r.stderr.strip()[:200]}")
        return 1
    env = {"AI_UI_DB_HOST": "127.0.0.1", "AI_UI_DB_USER": user, "AI_UI_DB_PASSWORD": password,
           "AI_UI_SECRET_KEY": secrets.token_hex(32), "AI_UI_USERS": '{"ci": "%s"}' % secrets.token_hex(16)}
    print("-- AI Config UI on this database")
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", f"container:{db_container}"]
                       + [a for k in env for a in ("-e", k)] + [image, "python", "-"],
                       input=UI_CHECK, text=True, capture_output=True, env={**os.environ, **env})
    print(r.stdout, end="")
    if r.returncode and "FAIL" not in r.stdout:
        print(f"   FAIL  panel did not start: {r.stderr.strip()[-600:]}")
    elif r.returncode:
        print("\n".join("         " + x for x in r.stderr.splitlines() if "Error" in x or "ERROR" in x)[-1500:])
    return r.returncode


def sh(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def run(sql_dir, image, keep=False, ui_image=None, speed=False):
    name = f"cs-sql-test-{uuid.uuid4().hex[:8]}"
    ui_user = open(os.path.join(sql_dir, "ai_config_db_user")).read().strip()
    start = sh([
        "docker", "run", "-d", "--name", name,
        "-e", "POSTGRES_DB=cyber_intelligence",
        "-e", "POSTGRES_USER=postgres",
        "-e", f"POSTGRES_PASSWORD={secrets.token_hex(16)}",
        image,
        "postgres", "-c", "shared_preload_libraries=pg_cron",
        "-c", "cron.database_name=cyber_intelligence",
    ])
    if start.returncode != 0:
        print(f"FAIL  could not start {image}: {start.stderr.strip()}")
        return 1
    failed = 0
    try:
        # The entrypoint runs a temporary server for initdb, then restarts:
        # wait for the "init process complete" line, then for a real query.
        deadline = time.time() + 120
        while time.time() < deadline:
            logs = sh(["docker", "logs", name]).stderr + sh(["docker", "logs", name]).stdout
            if "PostgreSQL init process complete" in logs and sh(
                ["docker", "exec", name, "psql", "-U", "postgres", "-d", "cyber_intelligence", "-XAtqc", "SELECT 1"]
            ).returncode == 0:
                break
            time.sleep(1)
        else:
            print("FAIL  Postgres did not become ready in 120 s")
            print(sh(["docker", "logs", "--tail", "30", name]).stderr)
            return 1
        ver = sh(["docker", "exec", name, "psql", "-U", "postgres", "-XAtqc",
                  "SELECT version() || ' | vector ' || (SELECT default_version FROM pg_available_extensions WHERE name = 'vector')"]).stdout.strip()
        print(f"database: {ver}")

        for p in (1, 2):
            label = "clean database" if p == 1 else "re-run on the same database (idempotency)"
            print(f"-- pass {p}: {label}")
            t_pass = time.time()
            for play, fname in SCRIPTS:
                with open(os.path.join(sql_dir, fname)) as f:
                    t0 = time.time()
                    r = sh(["docker", "exec", "-i", name, "psql", "-U", "postgres", "-d", "cyber_intelligence",
                            "-X", "-q", "-v", "ON_ERROR_STOP=1"], stdin=f)
                    dt = time.time() - t0
                if r.returncode == 0:
                    print(f"   PASS  {play}  {fname:<32} {dt:6.2f} s")
                else:
                    failed += 1
                    print(f"   FAIL  {play}  {fname:<32} {dt:6.2f} s")
                    # NOTICEs ("already exists, skipping") are normal on a
                    # re-run; show the error and its context lines only.
                    err = [l for l in r.stderr.splitlines()
                           if l.strip() and not l.startswith("NOTICE:")]
                    for line in err[-8:]:
                        print(f"         {line}")
                    break  # later files depend on this one, as in the playbook
            for check, q in CHECKS.items():
                r = sh(["docker", "exec", name, "psql", "-U", "postgres", "-d", "cyber_intelligence",
                        "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", q.format(u=ui_user)])
                ok = r.returncode == 0 and r.stdout.strip() == "t"
                failed += 0 if ok else 1
                print(f"   {'PASS' if ok else 'FAIL'}  check {check}: {r.stdout.strip() or r.stderr.strip()[:200]}")
            print(f"   pass {p} took {time.time() - t_pass:.2f} s")
            if failed:
                break

        if speed and not failed:
            failed += check_speed(name)
        if ui_image and not failed:
            failed += check_ui(name, sql_dir, ui_image)

        objs = sh(["docker", "exec", name, "psql", "-U", "postgres", "-d", "cyber_intelligence", "-XAtqc",
                   "SELECT count(*) FILTER (WHERE c.relkind IN ('r','p')) || ' tables, ' || "
                   "count(*) FILTER (WHERE c.relkind IN ('v','m')) || ' views' FROM pg_class c "
                   "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname LIKE 'cyber_sentinel%'"]).stdout.strip()
        print(f"objects in cyber_sentinel*: {objs}")
    finally:
        if keep:
            print(f"container kept: {name}")
        else:
            sh(["docker", "rm", "-f", "-v", name])

    print(f"{'PASS' if failed == 0 else 'FAIL'}: {failed} failed step(s)")
    return 0 if failed == 0 else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render"); r.add_argument("--out", required=True)
    x = sub.add_parser("run"); x.add_argument("--sql-dir", required=True); x.add_argument("--image", required=True)
    x.add_argument("--keep", action="store_true")
    a = sub.add_parser("all"); a.add_argument("--image", required=True); a.add_argument("--keep", action="store_true")
    for p in (x, a):
        p.add_argument("--ui-image")
        p.add_argument("--speed", action="store_true")
    args = ap.parse_args()
    if args.cmd == "render":
        render(args.out)
        return 0
    if args.cmd == "run":
        return run(args.sql_dir, args.image, args.keep, args.ui_image, args.speed)
    with tempfile.TemporaryDirectory() as d:
        render(d)
        return run(d, args.image, args.keep, args.ui_image, args.speed)


if __name__ == "__main__":
    sys.exit(main())
