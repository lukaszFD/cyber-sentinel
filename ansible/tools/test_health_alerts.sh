#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #145 + #96 (health alerts)
# ============================================================
#   ansible/tools/test_health_alerts.sh dev
#
#   A1–A7, A9–A11  the rules (test_health_alerts.sql, rolled back)
#   A8     the host jobs report to host_status: a row per certificate and
#          one for the renewal, all less than 2 days old
#   B1     the deployed workflow builds the e-mail for a job that stopped:
#          a copy without the VirusTotal, Vault and e-mail nodes is run in
#          n8n, then deleted together with the rows of the test
#   B2     a second run builds no e-mail
# Baseline: every check FAILs (no such function).
# ============================================================
set -uo pipefail
[ "${1:-}" = dev ] || { echo "usage: $0 dev" >&2; exit 99; }
. "$(dirname "$0")/_dev_env.sh"
db() { ssh -o BatchMode=yes "$DEV_APP" 'docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq' 2>&1; }
out=$(db < "$(dirname "$0")/test_health_alerts.sql"); echo "$out"
passed=$(grep -cE '^A([1-79]|10|11) PASS' <<<"$out")
r=$(db <<<"SELECT count(*) FILTER (WHERE name LIKE 'tls:%' AND expires_at > now()) || ' certificates, renewal ' || COALESCE(bool_or(name = 'tls_renew' AND ok_at > now() - interval '2 days'), false) FROM cyber_sentinel_ai.host_status WHERE reported_at > now() - interval '2 days';")
if [ "$r" = "4 certificates, renewal true" ]; then echo "A8 PASS  host_status: $r"; passed=$((passed+1)); else echo "A8 FAIL  host_status: $r"; fi

runs=$(ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
COPY=TestHealthAlert1
T=$(mktemp -d)
db() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq; }
start=$(db <<<"SELECT now()")
cleanup() {
  db <<<"DELETE FROM cyber_sentinel_ai.health_alert_log WHERE alerted_at >= '$start'; DELETE FROM cyber_sentinel_ai.host_status WHERE name = 'test_job';"
  sqlite=$(docker exec n8n-server sh -c 'ls -d /usr/local/lib/node_modules/n8n/node_modules/.pnpm/sqlite3@*/node_modules/sqlite3' | head -n 1)
  docker exec -i n8n-server node - "$sqlite" "$COPY" <<'JS'
const [, , lib, id] = process.argv;
const db = new (require(lib).Database)('/home/node/.n8n/database.sqlite');
db.serialize(() => { db.run('PRAGMA foreign_keys = ON'); db.run('PRAGMA busy_timeout = 10000');
  db.run('DELETE FROM workflow_entity WHERE id = ?', [id], function (e) { console.log(`CLEANUP ${e ? e.message : this.changes + ' copy deleted'}`); }); });
JS
  docker exec -u root n8n-server rm -f /tmp/cs_health.json
  rm -rf "$T"
}
trap cleanup EXIT
docker exec n8n-server n8n export:workflow --id=ApiUsageMonitor1 --output=/tmp/cs_health.json >/dev/null 2>&1
docker cp n8n-server:/tmp/cs_health.json "$T/src.json" >/dev/null
python3 - "$T/src.json" "$T/copy.json" "$COPY" <<'PY'
import json, sys
src, dst, copy_id = sys.argv[1:]
w = json.load(open(src)); w = w[0] if isinstance(w, list) else w
keep = ['Run now', 'Usage alerts due', 'Health alerts due', 'Any alerts?', 'Build e-mail']
w['nodes'] = [n for n in w['nodes'] if n['name'] in keep]
link = lambda name: {'main': [[{'node': name, 'type': 'main', 'index': 0}]]}
w['connections'] = {a: link(b) for a, b in zip(keep, keep[1:])}
w.update(id=copy_id, name='TEST health alerts (deleted by the test)', active=False)
for k in ('versionId', 'activeVersionId', 'activeVersion', 'shared', 'tags'): w.pop(k, None)
w.setdefault('settings', {}).pop('errorWorkflow', None)
json.dump(w, open(dst, 'w'))
PY
docker cp "$T/copy.json" n8n-server:/tmp/cs_health.json >/dev/null
docker exec n8n-server n8n import:workflow --input=/tmp/cs_health.json >/dev/null 2>&1 || echo "import failed"
db <<<"INSERT INTO cyber_sentinel_ai.host_status (name, ok_at) VALUES ('test_job', now() - interval '5 days')"
for run in 1 2; do
  docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id "$COPY" > "$T/run.log" 2>&1
  echo "RUN$run rc=$? $(grep -oE '"subject": "[^"]*"' "$T/run.log" | head -1) rows=$(grep -oE '<td>test_job</td><td>[0-9-]*</td><td>Last success: [^<]*' "$T/run.log" | head -1 | sed 's/<[^>]*>/ /g')"
done
REMOTE
)
echo "$runs" | grep CLEANUP | sed 's/^/   /'
line=$(grep '^RUN1' <<<"$runs")
if grep -q 'rc=0 "subject": "Cyber Sentinel: check .*test_job.*rows= test_job .*Last success' <<<"$line"; then echo "B1 PASS  $line"; passed=$((passed+1)); else echo "B1 FAIL  $line"; fi
line=$(grep '^RUN2' <<<"$runs")
if [ "$line" = "RUN2 rc=0  rows=" ]; then echo "B2 PASS  no e-mail"; passed=$((passed+1)); else echo "B2 FAIL  $line"; fi
echo "$([ "$passed" = 13 ] && echo PASS || echo FAIL): $((13-passed)) failed check(s)"
exit $((13-passed))
