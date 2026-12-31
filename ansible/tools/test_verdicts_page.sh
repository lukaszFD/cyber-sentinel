#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #76 (Verdicts page)
# ============================================================
# AI answers must be visible in the AI Config UI without SQL: a list with
# filters and CSV export, a detail page, and stats per prompt version; the
# UI role reads verdicts through a view and cannot write verdict tables.
#
#   ansible/tools/test_verdicts_page.sh dev
#
# Creates three synthetic verdicts (domains *.v76.test.invalid, prompt
# version 'v76', one of them with a Deep Recon row) and deletes them at the
# end, also on failure. Requests go through Flask's test client inside the
# ai-config-ui container against the host's real database.
#
# Checks (exit code = number of failed checks)
#   V1  view v_verdicts_ui exists; ai_config_editor can SELECT it and has no
#       INSERT/UPDATE/DELETE on verdict_audit / ai_analysis_results
#   V2  /verdicts lists the newest verdicts (at most 50 rows, newest first)
#       and is linked from the navigation (one click from the start page)
#   V3  filters: ai_status=failed, domain, "AI changed the score",
#       prompt_version return only matching rows
#   V4  /verdicts/<id>: summary, Polish analysis, rule trace, evidence
#       (collapsible), AI error and the Deep Recon result
#   V5  /verdicts.csv with the same filters: header + exactly the matching rows
#   V6  stats per prompt version: 'v76' with 3 runs, 1 failed, 1 raised
#   V7  as ai_config_editor an INSERT into verdict_audit is refused
#
# Baseline (before #76): V1–V6 FAIL, V7 PASS (the role already has no
# write access). After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #76 Verdicts page test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 <<<"$1"; }
failed=0
ok() { echo "$1 $([ "$2" = 1 ] && echo PASS || echo FAIL)  $3"; [ "$2" = 1 ] || failed=$((failed+1)); }

cleanup() {
  q "DELETE FROM cyber_sentinel.ai_analysis_results WHERE id IN
       (SELECT analysis_result_id FROM cyber_sentinel_ai.verdict_audit WHERE fqdn LIKE '%.v76.test.invalid')" >/dev/null
}
trap cleanup EXIT
cleanup

# Three synthetic verdicts: ok + raised (2 -> 3), failed, ok + unchanged with a Deep Recon.
ids=$(q "WITH a AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score, threat_label, verdict_summary_en, analysis_pl)
                    VALUES (3, 'v76 raised', 'V76 summary raised', 'V76 analiza'), (2, 'v76 failed', 'V76 summary failed', NULL),
                           (4, 'v76 recon', 'V76 summary recon', 'V76 analiza recon') RETURNING id, threat_label)
         INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, vt_malicious, rule_score, final_score,
                proposed_score, ai_status, ai_model, prompt_version, rule_trace, evidence, ai_error, deviation_reason, primary_evidence)
         SELECT id,
                CASE threat_label WHEN 'v76 raised' THEN 'a.v76.test.invalid' WHEN 'v76 failed' THEN 'b.v76.test.invalid' ELSE 'c.v76.test.invalid' END,
                '192.0.2.76', 12,
                CASE threat_label WHEN 'v76 raised' THEN 2 WHEN 'v76 failed' THEN 2 ELSE 4 END,
                CASE threat_label WHEN 'v76 raised' THEN 3 WHEN 'v76 failed' THEN 2 ELSE 4 END,
                CASE threat_label WHEN 'v76 raised' THEN 5 WHEN 'v76 failed' THEN NULL ELSE 4 END,
                CASE threat_label WHEN 'v76 failed' THEN 'failed' ELSE 'ok' END,
                'gemini-test-76', 'v76', '{\"trace\": [\"V76 rule trace line\"]}'::jsonb, '{\"virustotal\": {\"malicious\": 12}}'::jsonb,
                CASE threat_label WHEN 'v76 failed' THEN 'V76 AI error text' END,
                CASE threat_label WHEN 'v76 raised' THEN 'V76 deviation reason' END, 'VirusTotal 12 detections'
           FROM a RETURNING analysis_result_id" | tr '\n' ' ')
cid=$(q "SELECT analysis_result_id FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'c.v76.test.invalid'")
q "INSERT INTO cyber_sentinel_ai.deep_recon (analysis_result_id, fqdn, status, supports_verdict, proposed_score, summary_en, finished_at)
   VALUES ($cid, 'c.v76.test.invalid', 'done', 'confirms', 4, 'V76 recon summary', LOCALTIMESTAMP)" >/dev/null
echo "   synthetic verdicts: $ids"

r=$(q "SELECT to_regclass('cyber_sentinel_ai.v_verdicts_ui') IS NOT NULL
         AND has_table_privilege('ai_config_editor', 'cyber_sentinel_ai.v_verdicts_ui', 'SELECT')
         AND NOT has_table_privilege('ai_config_editor', 'cyber_sentinel_ai.verdict_audit', 'INSERT,UPDATE,DELETE')
         AND NOT has_table_privilege('ai_config_editor', 'cyber_sentinel.ai_analysis_results', 'INSERT,UPDATE,DELETE')" 2>&1)
ok V1 "$([ "$r" = t ] && echo 1 || echo 0)" "view + SELECT for the UI role, no write on verdict tables: $r"

out=$(docker exec -i -e CID="$cid" ai-config-ui python - <<'PY' 2>&1
import csv, io, os, re
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
res = {}
def get(url):
    r = c.get(url)
    return r.status_code, r.get_data(as_text=True)
st, home = get("/")
res["nav"] = 'href="/verdicts"' in home
st, page = get("/verdicts")
rows = re.findall(r'data-verdict-id="(\d+)"', page)
res["list"] = st == 200 and 0 < len(rows) <= 50 and rows == sorted(rows, key=int, reverse=True)[:len(rows)]
def ids(url):
    st, p = get(url)
    return st, sorted(set(re.findall(r'data-verdict-id="(\d+)"', p)))
st1, failed = ids("/verdicts?ai_status=failed&domain=v76.test.invalid")
st2, dom = ids("/verdicts?domain=v76.test.invalid")
st3, changed = ids("/verdicts?changed=1&domain=v76.test.invalid")
st4, pv = ids("/verdicts?prompt_version=v76")
res["filters"] = (len(failed), len(dom), len(changed), len(pv)) == (1, 3, 1, 3)
st, det = get(f"/verdicts/{os.environ['CID']}")
res["detail"] = st == 200 and all(x in det for x in ("V76 summary recon", "V76 analiza recon", "V76 rule trace line",
                                                      "<details", "V76 recon summary", "confirms"))
r = c.get("/verdicts.csv?domain=v76.test.invalid")
body = r.get_data(as_text=True)
lines = list(csv.reader(io.StringIO(body)))
res["csv"] = r.status_code == 200 and "text/csv" in r.headers.get("Content-Type", "") and len(lines) == 4 \
    and "fqdn" in lines[0]
st, stats = get("/verdicts?domain=v76.test.invalid")
m_ = re.search(r'data-stats-version="v76"[^>]*>(.*?)</tr>', stats, re.S)
cells = re.findall(r"<td[^>]*>\s*([^<]*?)\s*</td>", m_.group(1)) if m_ else []
res["stats"] = bool(m_) and cells[:4] == ["3", "1", "1", "0"]
print("RES", res, "stats cells", cells[:6])
PY
)
echo "$out" | grep -v '^RES' | tail -3
res=$(echo "$out" | grep '^RES')
for k in nav list filters detail csv stats; do :; done
get() { python3 -c "import ast,sys; d=ast.literal_eval(sys.argv[1].split('RES ',1)[1].split(' stats cells')[0]); print(1 if d.get(sys.argv[2]) else 0)" "$res" "$1" 2>/dev/null || echo 0; }
ok V2 "$( [ "$(get list)" = 1 ] && [ "$(get nav)" = 1 ] && echo 1 || echo 0)" "list newest first (<= 50 rows) $(get list), nav link $(get nav)"
ok V3 "$(get filters)" "filters failed/domain/changed/prompt_version -> 1/3/1/3: $(get filters)"
ok V4 "$(get detail)" "detail page with summary, analysis, trace, evidence, recon: $(get detail)"
ok V5 "$(get csv)" "CSV export header + 3 rows: $(get csv)"
ok V6 "$(get stats)" "stats row for v76 (runs, failed, raised, lowered = 3,1,1,0): $(get stats) — ${res##* stats cells }"

r=$(q "BEGIN; SET LOCAL ROLE ai_config_editor;
       INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status)
       VALUES (-76, 'x.v76.test.invalid', '192.0.2.1', 1, 1, 'ok'); ROLLBACK;" | grep -m1 -o 'permission denied[^"]*')
ok V7 "$([ -n "$r" ] && echo 1 || echo 0)" "UI role INSERT into verdict_audit: ${r:-NOT refused}"

cleanup; trap - EXIT
left=$(q "SELECT count(*) FROM cyber_sentinel_ai.verdict_audit WHERE fqdn LIKE '%.v76.test.invalid'")
echo "   cleanup: $left synthetic verdicts left"
echo "$([ $failed = 0 ] && echo PASS || echo FAIL): $failed failed check(s)"
exit $failed
REMOTE
