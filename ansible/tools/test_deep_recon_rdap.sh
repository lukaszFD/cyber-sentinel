#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #91 (Deep Recon RDAP)
# ============================================================
# rdap.org (Cloudflare) answers 403 + HTML to requests without a
# User-Agent, so Deep Recon stored no registration date and said nothing
# about it in deep_recon.message.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_deep_recon_rdap.sh dev
#   ansible/tools/test_deep_recon_rdap.sh uat
#
# dev/UAT have no real verdicts, so the test adds fixtures on the host
# (through Ansible, become = the same sudo password as the playbooks):
#   1. saves recon_email_enabled / recon_enabled, sets them to 0 / 1
#      (no e-mail to the user's inbox),
#   2. adds two verdicts (score 3, label "TEST #91") for wp.pl and google.de,
#   3. runs the PUBLISHED Deep Recon workflow twice (current version if unpublished). `n8n execute` needs a
#      Manual Trigger (Deep Recon starts from a Schedule Trigger), so the test
#      exports the published version, imports a copy (id DpRecon2Test91X1)
#      with a Manual Trigger added and no error workflow (no Failure Guard
#      e-mail), and executes the copy; the copy is deleted at the end,
#   4. prints the deep_recon rows of the fixtures,
#   5. cleans up (fixtures -> cascade to verdict_audit and deep_recon; RDAP and
#      urlscan.io rows of the last hour for these domains in threat_data_raw;
#      settings restored; workflow copy deleted), also when a step fails.
#
# Checks (exit code = number of failed checks)
#   R0  both workflow runs exit 0 (otherwise the test itself is not valid)
#   R1  wp.pl:     status done, registrable_domain = wp.pl, domain_age_days > 9000
#   R2  google.de: status done, no domain age, deep_recon.message mentions RDAP
#                  (.de has no RDAP -> "RDAP no_data: ...")
# On the old version (baseline) R1 and R2 fail: rdap.org answers 403, no
# age is stored and the message says nothing about RDAP.
#
# CS_ANSIBLE_DIR: ansible/ directory with the vault files (default: the one
# next to this script).
# ============================================================
set -u
ENV_NAME=${1:?environment (dev|uat)}
case "$ENV_NAME" in
  dev) INV=dev_vm ;;
  uat) INV=uat_vm ;;
  *) echo "usage: $0 dev|uat (never prod)" >&2; exit 2 ;;
esac
FAILS=0; PASSES=0
pass() { PASSES=$((PASSES+1)); printf '  PASS  %s\n' "$*"; }
fail() { FAILS=$((FAILS+1));  printf '  FAIL  %s\n' "$*"; }

echo "== ${INV} — Deep Recon RDAP (#91) — $(date '+%F %T')"

read -r -d '' REMOTE <<'EOS'
PSQL="docker exec -i postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -At -F |"
WF=DpRecon2SentnlX1; COPY=DpRecon2Test91X1; T=/tmp/cs_test91
setting() { $PSQL -c "SELECT value FROM cyber_sentinel_ai.ai_settings WHERE key = '$1'" 2>/dev/null; }
OLD_EMAIL=$(setting recon_email_enabled); OLD_ENABLED=$(setting recon_enabled)
echo "SETTINGS recon_email_enabled=$OLD_EMAIL recon_enabled=$OLD_ENABLED (restored at the end)"

cleanup() {
  $PSQL 2>/dev/null <<SQL
DELETE FROM cyber_sentinel.ai_analysis_results WHERE threat_label = 'TEST #91';
DELETE FROM cyber_sentinel.threat_data_raw r
 WHERE r.source_provider IN ('RDAP', 'urlscan.io')
   AND r.resource IN ('wp.pl', 'google.de')
   AND r.created_at > LOCALTIMESTAMP - interval '1 hour'
   AND NOT EXISTS (SELECT 1 FROM cyber_sentinel.threat_indicator_details d WHERE d.raw_data_id = r.id);
UPDATE cyber_sentinel_ai.ai_settings SET value = ${OLD_EMAIL:-1} WHERE key = 'recon_email_enabled';
UPDATE cyber_sentinel_ai.ai_settings SET value = ${OLD_ENABLED:-1} WHERE key = 'recon_enabled';
SQL
  echo "CLEANUP db rc=$? settings: recon_email_enabled=$(setting recon_email_enabled) recon_enabled=$(setting recon_enabled)"
  # n8n has no delete command: remove the copy in its SQLite database with the
  # sqlite3 module n8n ships (foreign keys on -> history/executions cascade).
  cat > $T/del.js <<'JS'
const [mod, db, id] = process.argv.slice(2);
const s = new (require(mod).Database)(db);
s.configure('busyTimeout', 15000);
s.serialize(() => {
  s.run('PRAGMA foreign_keys = ON');
  s.run('DELETE FROM workflow_entity WHERE id = ?', [id], function (e) {
    console.log(e ? `CLEANUP workflow copy NOT deleted: ${e.message}` : `CLEANUP workflow copy ${id}: ${this.changes} row(s) deleted`);
    s.close();
  });
});
JS
  SQ=$(docker exec n8n-server sh -c 'ls -d /usr/local/lib/node_modules/n8n/node_modules/.pnpm/sqlite3@*/node_modules/sqlite3' | head -n 1)
  docker cp $T/del.js n8n-server:/tmp/cs_test91_del.js >/dev/null
  docker exec n8n-server node /tmp/cs_test91_del.js "$SQ" /home/node/.n8n/database.sqlite $COPY
  docker exec -u root n8n-server rm -f /tmp/cs_test91_del.js /tmp/cs_test91_src.json /tmp/cs_test91_copy.json
  rm -rf $T
}
rm -rf $T; mkdir -p $T
trap cleanup EXIT

# Published version of Deep Recon -> copy with a Manual Trigger.
# (dev may have it unpublished: then the current version is tested and said so).
if docker exec n8n-server n8n export:workflow --id=$WF --published --output=/tmp/cs_test91_src.json > $T/export.log 2>&1; then
  echo "WORKFLOW exported: published version"
elif docker exec n8n-server n8n export:workflow --id=$WF --output=/tmp/cs_test91_src.json > $T/export.log 2>&1; then
  echo "WORKFLOW exported: current version (NOT published on this host)"
else echo "EXPORT failed:"; tail -n 3 $T/export.log | sed 's/^/      /'; exit 1; fi
docker cp n8n-server:/tmp/cs_test91_src.json $T/src.json >/dev/null
python3 - $T/src.json $T/copy.json $COPY <<'PY' || exit 1
import json, sys, uuid
src, dst, copy_id = sys.argv[1:]
w = json.load(open(src))
w = w[0] if isinstance(w, list) else w
version = w.get('versionId', '?')
w.update(id=copy_id, name='TEST #91 - Deep Recon copy (deleted by the test)', active=False)
for k in ('versionId', 'activeVersionId', 'activeVersion', 'shared', 'tags'):
    w.pop(k, None)
w.setdefault('settings', {}).pop('errorWorkflow', None)
trig = next(n for n in w['nodes'] if n['type'] == 'n8n-nodes-base.scheduleTrigger')
w['nodes'].append({'parameters': {}, 'id': str(uuid.uuid4()), 'name': 'TEST manual trigger',
                   'type': 'n8n-nodes-base.manualTrigger', 'typeVersion': 1,
                   'position': [trig['position'][0], trig['position'][1] + 200]})
w['connections']['TEST manual trigger'] = w['connections'][trig['name']]
rdap = next(n for n in w['nodes'] if n['name'] == 'RDAP lookup')
ua = [h['value'] for h in rdap['parameters'].get('headerParameters', {}).get('parameters', []) if h['name'] == 'User-Agent']
json.dump(w, open(dst, 'w'))
print(f"WORKFLOW versionId {version}; RDAP User-Agent: {ua[0] if ua else 'none'}")
PY
docker cp $T/copy.json n8n-server:/tmp/cs_test91_copy.json >/dev/null
docker exec n8n-server n8n import:workflow --input=/tmp/cs_test91_copy.json > $T/import.log 2>&1 \
  || { echo "IMPORT failed:"; tail -n 3 $T/import.log | sed 's/^/      /'; exit 1; }

$PSQL <<'SQL' || exit 1
UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'recon_email_enabled';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'recon_enabled';
DELETE FROM cyber_sentinel.ai_analysis_results WHERE threat_label = 'TEST #91';
WITH f(fqdn, ip) AS (VALUES ('wp.pl', '212.77.98.9'), ('google.de', '142.250.185.67')),
ar AS (
  INSERT INTO cyber_sentinel.ai_analysis_results (threat_score, threat_label, verdict_summary_en)
  SELECT 3, 'TEST #91', 'Test fixture for #91: ' || fqdn FROM f
  RETURNING id, substring(verdict_summary_en from ': (.*)$') AS fqdn
)
INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status, primary_evidence)
SELECT ar.id, f.fqdn, f.ip, 3, 3, 'skipped', 'Test fixture for #91' FROM ar JOIN f USING (fqdn);
SQL
echo "QUEUE $($PSQL -c "SELECT string_agg(fqdn, ', ') FROM (SELECT fqdn FROM cyber_sentinel_ai.v_pending_recon LIMIT 2) q" 2>/dev/null)"

# The running instance holds the Task Broker port (5679): the CLI run gets its own.
for run in 1 2; do
  docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id $COPY > $T/run$run.log 2>&1
  echo "RUN $run rc=$? ($(wc -c < $T/run$run.log) bytes of output), last lines:"
  tail -n 3 $T/run$run.log | cut -c1-200 | sed 's/^/      /'
done

$PSQL 2>/dev/null <<'SQL'
SELECT 'ROW', dr.fqdn, dr.status, COALESCE(dr.registrable_domain, '-'), COALESCE(dr.domain_age_days::text, '-'),
       COALESCE(dr.facts->'domain'->>'status', '-'), replace(COALESCE(dr.message, '-'), '|', '/')
FROM cyber_sentinel_ai.deep_recon dr
JOIN cyber_sentinel.ai_analysis_results ar ON ar.id = dr.analysis_result_id
WHERE ar.threat_label = 'TEST #91'
ORDER BY dr.id;
SQL
EOS

ANSIBLE_DIR=${CS_ANSIBLE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}
remote=$(cd "$ANSIBLE_DIR" && ANSIBLE_FORCE_COLOR=0 ANSIBLE_NOCOLOR=1 "$HOME/ansible_mac_venv/bin/ansible" -i hosts.ini "$INV" -b \
         -m ansible.builtin.shell -a "$REMOTE" 2>&1)
echo "$remote" | grep -E 'UNREACHABLE|FAILED|ERROR' | sed 's/^/        ! /'
echo "$remote" | grep -E '^(SETTINGS|WORKFLOW|EXPORT|IMPORT|QUEUE|RUN|CLEANUP|      )' | sed 's/^/   /'

# R0 guards the test itself: a run that did not execute proves nothing.
runs_ok=$(echo "$remote" | grep -c '^RUN [12] rc=0 ')
if [ "$runs_ok" = 2 ]; then pass "R0 both workflow runs exited 0"
else fail "R0 only $runs_ok of 2 workflow runs exited 0 — test not valid"; fi

echo "-- deep_recon rows (fqdn | status | registrable_domain | age_days | facts.domain.status | message)"
rows=$(echo "$remote" | sed -n 's/^ROW|//p')
[ -n "$rows" ] && echo "$rows" | sed 's/^/   | /' || echo "   (no rows)"
row() { echo "$rows" | awk -F'|' -v d="$1" '$1 == d' | tail -n 1; }

r1=$(row wp.pl)
IFS='|' read -r _ st reg age dst msg <<<"$r1"
if [ "${st:-}" = done ] && [ "${reg:-}" = wp.pl ] && [[ "${age:-}" =~ ^[0-9]+$ ]] && [ "$age" -gt 9000 ]; then
  pass "R1 wp.pl: registrable_domain=$reg domain_age_days=$age"
else fail "R1 wp.pl: status=${st:-none} registrable_domain=${reg:-} domain_age_days=${age:-} rdap=${dst:-} message='${msg:-}'"; fi

r2=$(row google.de)
IFS='|' read -r _ st reg age dst msg <<<"$r2"
if [ "${st:-}" = done ] && [ "${age:-}" = - ] && echo "${msg:-}" | grep -q 'RDAP'; then
  pass "R2 google.de: no age, message='$msg'"
else fail "R2 google.de: status=${st:-none} domain_age_days=${age:-} rdap=${dst:-} message='${msg:-}'"; fi

echo "== RESULT ${INV}: ${PASSES} passed, ${FAILS} failed"
exit "$FAILS"
