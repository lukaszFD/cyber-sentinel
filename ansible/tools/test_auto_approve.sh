#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #242 (automatic approval)
# ============================================================
#   ansible/tools/test_auto_approve.sh dev
#
# Made-up classifications in a transaction that is rolled back; no AI call.
#
# Checks (exit code = number of failed checks)
#   P1  high confidence and low risk: approved by auto-approve
#   P2  medium confidence, medium or high risk: a candidate
#   P3  allow-listed: not on the list; rejected before on either list: never
#       approved
#   P4  ads and functional domains: not on any list
#   P5  taken back with Reject: not proposed or approved again
#   P6  switch off: everything is a candidate
#   P7  the page shows the automatic ones alone
#
# Baseline (before the change): P1, P5, P7 FAIL (and P6, no switch).
# After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #242 automatic approval on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
is() { if [ "$2" = "$3" ]; then echo "$1 PASS  $4: $2"; else echo "$1 FAIL  $4: $2 (want $3)"; failed=$((failed + 1)); fi; }
out=$(docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XqAt 2>&1 <<'SQL'
BEGIN;
SELECT 'switch ' || count(*) FROM cyber_sentinel_ai.ai_settings WHERE key = 'blocklist_auto_approve_enabled';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'blocklist_auto_approve_enabled';
UPDATE cyber_sentinel_ai.ai_settings SET value = 2 WHERE key = 'blocklist_ai_min_confidence';
INSERT INTO cyber_sentinel_ai.domain_allowlist (domain, source, is_active) VALUES ('allowed.t242.example', 'manual', true);
INSERT INTO cyber_sentinel_ai.blocklist_entries (fqdn, list_name, status, source, reviewed_by) VALUES
  ('same.t242.example', 'telemetry', 'rejected', 'ai', 'me'), ('other.t242.example', 'tracking', 'rejected', 'ai', 'me');
CREATE FUNCTION pg_temp.feed(d text, cat text, conf text, risk text) RETURNS void LANGUAGE sql AS $$
  SELECT cyber_sentinel_ai.blocklist_record_classifications(jsonb_build_array(jsonb_build_object('fqdn', d || '.t242.example', 'category', cat, 'vendor', 'T', 'confidence', conf, 'breakage_risk', risk, 'reason', 'test')),
    jsonb_build_array(jsonb_build_object('fqdn', d || '.t242.example', 'matched_pattern', 't', 'query_count', 5, 'client_count', 1)), 'test', 'test') $$;
CREATE FUNCTION pg_temp.st(VARIADIC d text[]) RETURNS text LANGUAGE sql AS $$
  SELECT string_agg(COALESCE((SELECT string_agg(e.status || COALESCE('/' || e.reviewed_by, ''), '+' ORDER BY e.list_name) FROM cyber_sentinel_ai.blocklist_entries e WHERE e.fqdn = x || '.t242.example'), 'none'), ' ' ORDER BY n)
  FROM unnest(d) WITH ORDINALITY u(x, n) $$;
SELECT pg_temp.feed('sure', 'telemetry', 'high', 'low'), pg_temp.feed('sure2', 'tracking', 'high', 'low'),
       pg_temp.feed('medium', 'telemetry', 'medium', 'low'), pg_temp.feed('risky', 'telemetry', 'high', 'medium'), pg_temp.feed('risky2', 'tracking', 'high', 'high'),
       pg_temp.feed('allowed', 'telemetry', 'high', 'low'), pg_temp.feed('same', 'telemetry', 'high', 'low'), pg_temp.feed('other', 'telemetry', 'high', 'low'),
       pg_temp.feed('ads', 'ads', 'high', 'low'), pg_temp.feed('works', 'functional', 'high', 'low');
SELECT 'P1 ' || pg_temp.st('sure', 'sure2');
SELECT 'P2 ' || pg_temp.st('medium', 'risky', 'risky2');
SELECT 'P3 ' || pg_temp.st('allowed', 'same', 'other');
SELECT 'P4 ' || pg_temp.st('ads', 'works');
UPDATE cyber_sentinel_ai.blocklist_entries SET status = 'rejected', reviewed_by = 'me' WHERE fqdn = 'sure.t242.example' AND reviewed_by = 'auto-approve';
DELETE FROM cyber_sentinel_ai.blocklist_classifications WHERE fqdn = 'sure.t242.example';
SELECT pg_temp.feed('sure', 'telemetry', 'high', 'low');
SELECT 'P5 ' || pg_temp.st('sure');
UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'blocklist_auto_approve_enabled';
SELECT pg_temp.feed('off', 'telemetry', 'high', 'low');
SELECT 'P6 ' || pg_temp.st('off');
ROLLBACK;
SQL
)
get() { sed -n "s/^$1 //p" <<<"$out"; }
is P1 "$(get P1)" "approved/auto-approve approved/auto-approve" "sure and harmless"
is P2 "$(get P2)" "candidate candidate candidate" "less sure, or risky"
is P3 "$(get P3)" "none rejected/me candidate+rejected/me" "allow-listed, rejected, rejected on the other list"
is P4 "$(get P4)" "none none" "ads, functional"
is P5 "$(get P5)" "rejected/me" "taken back, classified again"
is P6 "$(get switch) $(get P6)" "1 candidate" "switch exists; off"
grep -m1 ERROR <<<"$out"
db() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XqAt; }
# The page needs two stored rows; they are gone at the end.
trap "echo \"DELETE FROM cyber_sentinel_ai.blocklist_entries WHERE fqdn LIKE '%.p7.t242.example'\" | db" EXIT
db <<<"INSERT INTO cyber_sentinel_ai.blocklist_entries (fqdn, list_name, status, source, reviewed_by) VALUES ('auto.p7.t242.example', 'telemetry', 'approved', 'ai', 'auto-approve'), ('hand.p7.t242.example', 'telemetry', 'approved', 'ai', 'me')"
ui=$(docker exec -i ai-config-ui python - 2>&1 <<'PY' | tail -1
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
r, every = c.get("/blocklists?status=approved&by=auto"), c.get("/blocklists?status=approved")
has = lambda t: "".join(str(int(f"{n}.p7.t242.example" in t.text)) for n in ("auto", "hand"))
print(r.status_code, "automatic only:", has(r), "all:", has(every))
PY
)
is P7 "$ui" "200 automatic only: 10 all: 11" "the page shows the automatic ones alone"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
