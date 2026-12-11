#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #74 (cyber_sentinel_dw)
# ============================================================
# Long-term daily facts must survive the 3-month partition retention and
# verdict resets: schema cyber_sentinel_dw (db_dw.sql, playbook 04.3) with
# dim_prompt, fact_verdict, fact_dns_daily, fact_api_daily and etl_log,
# loaded by pg_cron (dw_load_recent, 02:30 UTC) and backfilled for 95 days.
# Day boundary: the calendar day in Europe/Warsaw.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_dw_long_term_facts.sh dev [--cron]
#   ansible/tools/test_dw_long_term_facts.sh uat [--cron]
#
# Read-only, except W9/W10, which run inside BEGIN … ROLLBACK.
#
# Checks (exit code = number of failed checks)
#   W0  precondition: the server runs in UTC (TIMESTAMP columns hold UTC)
#   W1  schema, 5 tables and 3 functions exist
#   W2  no partitioned table and no foreign key in the schema; not listed
#       in cyber_sentinel.partitioned_tables()
#   W3  pg_cron job dw_load_recent at '30 2 * * *' calling load_recent(8)
#   W4  backfill: etl_log has an 'ok' load for each of the last 95
#       completed Warsaw days, and no 'error' row
#   W5  fact_dns_daily '*' row of yesterday = live count of dns_queries in
#       the Warsaw day (queries, distinct domains, distinct clients)
#   W6  fact_api_daily of yesterday = live count of api_call_log
#   W7  every verdict analysed in the backfilled window has a fact_verdict row
#   W8  privacy: fact_dns_daily has no domain / IP column
#   W9  a verdict reset (delete of ai_analysis_results, cascading to
#       verdict_audit, as .db/reset_ai_verdicts.sql does) keeps its
#       fact_verdict row, also after load_day() of that day (synthetic
#       verdict, rolled back)
#   W10 load_day(yesterday) twice gives the same fact rows (idempotent) and
#       logs an 'ok' row in etl_log (rolled back)
#   W11 grants: n8n role and ai_config_editor can SELECT, cannot INSERT,
#       cannot EXECUTE load_day; the UI role still cannot read dns_queries
#   W12 dim_prompt holds the active version of each prompt family with the
#       sha256 of its current text
#   W13 (--cron) pg_cron really runs the nightly command: a one-off job
#       dw_cron_probe with the command of dw_load_recent is scheduled for the
#       next minute; cron.job_run_details must say 'succeeded' and etl_log
#       must get new 'ok' rows; the probe job is removed afterwards
#
# Baseline (before #74): W0 PASS, W1 FAIL and W2–W12 not run (no schema).
# After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
mode="${2:-}"
case "$env" in
  dev) host=dev ;;
  uat) host=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

echo "== #74 cyber_sentinel_dw test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" MODE="$mode" bash -s <<'REMOTE'
set -uo pipefail
q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 <<<"$1"; }
failed=0
ok() { echo "$1 $([ "$2" = 1 ] && echo PASS || echo FAIL)  $3"; [ "$2" = 1 ] || failed=$((failed+1)); }
is() { [ "$1" = "$2" ] && echo 1 || echo 0; }

tz=$(q "SHOW timezone")
ok W0 "$( [ "$tz" = Etc/UTC ] || [ "$tz" = UTC ] && echo 1 || echo 0)" "server TimeZone = $tz"

r=$(q "SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'cyber_sentinel_dw'
                  AND tablename IN ('dim_prompt','fact_verdict','fact_dns_daily','fact_api_daily','etl_log'))
            || '/' || (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                  WHERE n.nspname = 'cyber_sentinel_dw' AND p.proname IN ('load_day','load_recent','snapshot_prompts'))")
ok W1 "$(is "$r" 5/3)" "tables/functions in cyber_sentinel_dw = $r (want 5/3)"
if [ "$r" != 5/3 ]; then
  echo "W2–W12 not run: schema missing"
  failed=$((failed+11))
  echo "FAIL: $failed failed check(s)"; exit $failed
fi

r=$(q "SELECT (SELECT count(*) FROM pg_partitioned_table pt JOIN pg_class c ON c.oid = pt.partrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'cyber_sentinel_dw')
         + (SELECT count(*) FROM pg_constraint k JOIN pg_namespace n ON n.oid = k.connamespace
                 WHERE n.nspname = 'cyber_sentinel_dw' AND k.contype = 'f')
         + (SELECT count(*) FROM unnest(cyber_sentinel.partitioned_tables()) t WHERE t LIKE 'cyber_sentinel_dw.%')")
ok W2 "$(is "$r" 0)" "partitioned tables + foreign keys + retention entries in the DW = $r (want 0)"

r=$(q "SELECT schedule || ' | ' || command FROM cron.job WHERE jobname = 'dw_load_recent'")
ok W3 "$( [[ "$r" == "30 2 * * * | "*"cyber_sentinel_dw.load_recent(8)"* ]] && echo 1 || echo 0)" "cron dw_load_recent: ${r:-missing}"

r=$(q "WITH days AS (SELECT generate_series(d - 95, d - 1, interval '1 day')::date AS day
                       FROM (SELECT (now() AT TIME ZONE 'Europe/Warsaw')::date AS d) t)
       SELECT (SELECT count(*) FROM days WHERE EXISTS (SELECT 1 FROM cyber_sentinel_dw.etl_log l
                 WHERE l.job = 'load_day' AND l.status = 'ok' AND l.day = days.day))
         || '/' || (SELECT count(*) FROM cyber_sentinel_dw.etl_log WHERE status = 'error')")
ok W4 "$(is "$r" 95/0)" "last 95 Warsaw days loaded ok / error rows = $r (want 95/0)"

# Yesterday (Warsaw) as a UTC range, the same arithmetic as load_day().
RANGE="(SELECT (now() AT TIME ZONE 'Europe/Warsaw')::date - 1 AS d) y,
       LATERAL (SELECT (y.d::timestamp AT TIME ZONE 'Europe/Warsaw') AS lo_tz,
                       ((y.d + 1)::timestamp AT TIME ZONE 'Europe/Warsaw') AS hi_tz) b"
r=$(q "SELECT (SELECT queries || ',' || distinct_domains || ',' || distinct_clients FROM cyber_sentinel_dw.fact_dns_daily
                WHERE day = y.d AND query_type = '*' AND record_type = '*')
         || ' vs ' || (SELECT count(*) || ',' || count(DISTINCT domain) || ',' || count(DISTINCT source_ip)
                FROM cyber_sentinel.dns_queries
                WHERE timestamp >= b.lo_tz AT TIME ZONE 'UTC' AND timestamp < b.hi_tz AT TIME ZONE 'UTC')
       FROM $RANGE")
ok W5 "$( [ -n "$r" ] && [ "${r% vs *}" = "${r#* vs }" ] && echo 1 || echo 0)" "yesterday DNS fact vs live (queries,domains,clients): ${r:-no fact row}"

r=$(q "SELECT COALESCE((SELECT sum(calls) FROM cyber_sentinel_dw.fact_api_daily WHERE day = y.d), 0)
         || ' vs ' || (SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE called_at >= b.lo_tz AND called_at < b.hi_tz)
       FROM $RANGE")
ok W6 "$( [ "${r% vs *}" = "${r#* vs }" ] && echo 1 || echo 0)" "yesterday API calls fact vs live: $r"

r=$(q "SELECT count(*) FROM cyber_sentinel_ai.verdict_audit va
        WHERE (va.analyzed_at AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Warsaw')::date
              BETWEEN (now() AT TIME ZONE 'Europe/Warsaw')::date - 95 AND (now() AT TIME ZONE 'Europe/Warsaw')::date - 1
          AND NOT EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_verdict f WHERE f.analysis_result_id = va.analysis_result_id)")
ok W7 "$(is "$r" 0)" "verdicts in the backfilled window without a fact row = $r (want 0)"

r=$(q "SELECT string_agg(column_name, ',') FROM information_schema.columns
        WHERE table_schema = 'cyber_sentinel_dw' AND table_name = 'fact_dns_daily'
          AND column_name ~ '(domain|fqdn|ip|client)' AND column_name !~ '^distinct_'")
ok W8 "$(is "${r:-}" "")" "fact_dns_daily name/IP columns: ${r:-none}"

# W9: synthetic verdict -> load -> reset (delete parent, cascades verdict_audit) -> load again -> fact row still there.
r=$(q "BEGIN;
WITH ar AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score, threat_label, verdict_summary_en)
            VALUES (1, 'test', 'W9 synthetic verdict') RETURNING id)
INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status, ai_model)
SELECT id, 'w9.test.invalid', '192.0.2.9', 1, 1, 'skipped', 'w9-model' FROM ar;
SELECT 1 FROM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date);
DELETE FROM cyber_sentinel.ai_analysis_results WHERE verdict_summary_en = 'W9 synthetic verdict';
SELECT 1 FROM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date);
SELECT 'W9=' || count(*) || ',' || COALESCE(max(ai_model), '-') || ',' ||
       (SELECT count(*) FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'w9.test.invalid')
  FROM cyber_sentinel_dw.fact_verdict WHERE fqdn = 'w9.test.invalid';
ROLLBACK;" | grep '^W9=\|ERROR' | head -1)
ok W9 "$(is "$r" "W9=1,w9-model,0")" "after reset + reload: fact rows, model, source rows = ${r#W9=} (want 1,w9-model,0)"

r=$(q "BEGIN;
SELECT 1 FROM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date - 1);
CREATE TEMP TABLE w10a AS SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) AS h FROM (
   SELECT day, query_type, record_type, queries, distinct_domains, distinct_clients FROM cyber_sentinel_dw.fact_dns_daily WHERE day = (now() AT TIME ZONE 'Europe/Warsaw')::date - 1
   UNION ALL SELECT day, provider, caller || '/' || outcome, calls, 0, 0 FROM cyber_sentinel_dw.fact_api_daily WHERE day = (now() AT TIME ZONE 'Europe/Warsaw')::date - 1) t;
SELECT 1 FROM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date - 1);
SELECT 'W10=' || (w10a.h = md5(string_agg(t::text, '|' ORDER BY t::text)))::text || ','
       || (SELECT status FROM cyber_sentinel_dw.etl_log WHERE job = 'load_day' ORDER BY id DESC LIMIT 1)
  FROM w10a, (
   SELECT day, query_type, record_type, queries, distinct_domains, distinct_clients FROM cyber_sentinel_dw.fact_dns_daily WHERE day = (now() AT TIME ZONE 'Europe/Warsaw')::date - 1
   UNION ALL SELECT day, provider, caller || '/' || outcome, calls, 0, 0 FROM cyber_sentinel_dw.fact_api_daily WHERE day = (now() AT TIME ZONE 'Europe/Warsaw')::date - 1) t
  GROUP BY w10a.h;
ROLLBACK;" | grep '^W10=\|ERROR' | head -1)
ok W10 "$(is "$r" "W10=true,ok")" "load_day(yesterday) twice: same rows, etl_log status = ${r#W10=} (want true,ok)"

app_role=$(q "SELECT grantee FROM information_schema.role_table_grants
               WHERE table_schema = 'cyber_sentinel_ai' AND table_name = 'verdict_audit' AND privilege_type = 'INSERT'
                 AND grantee NOT IN ('postgres', 'PUBLIC') LIMIT 1")
r=$(q "SELECT string_agg(r || ':' || has_table_privilege(r, 'cyber_sentinel_dw.fact_verdict', 'SELECT')::text
                       || '/' || has_table_privilege(r, 'cyber_sentinel_dw.fact_verdict', 'INSERT')::text
                       || '/' || has_function_privilege(r, 'cyber_sentinel_dw.load_day(date)', 'EXECUTE')::text, ' ')
         || ' ui_dns_queries:' || has_table_privilege('ai_config_editor', 'cyber_sentinel.dns_queries', 'SELECT')::text
       FROM unnest(ARRAY['$app_role', 'ai_config_editor']) r")
want="$app_role:true/false/false ai_config_editor:true/false/false ui_dns_queries:false"
ok W11 "$(is "$r" "$want")" "SELECT/INSERT/EXECUTE load_day: $r"

r=$(q "SELECT string_agg(s.family || ':' || COALESCE(d.version, 'missing'), ' ' ORDER BY s.family)
       FROM (SELECT 'main' AS family, version, encode(sha256(convert_to(system_prompt, 'UTF8')), 'hex') AS h
               FROM cyber_sentinel_ai.prompt_templates WHERE is_active
             UNION ALL SELECT 'recon', version, encode(sha256(convert_to(system_prompt, 'UTF8')), 'hex')
               FROM cyber_sentinel_ai.recon_prompt_templates WHERE is_active
             UNION ALL SELECT 'blocklist', version, encode(sha256(convert_to(system_prompt, 'UTF8')), 'hex')
               FROM cyber_sentinel_ai.blocklist_prompt_templates WHERE is_active) s
       LEFT JOIN cyber_sentinel_dw.dim_prompt d ON d.family = s.family AND d.version = s.version AND d.sha256 = s.h")
ok W12 "$( [ -n "$r" ] && ! grep -q missing <<<"$r" && echo 1 || echo 0)" "active prompts in dim_prompt with current sha256: ${r:-none}"

if [ "$MODE" = "--cron" ]; then
  cmd=$(q "SELECT command FROM cron.job WHERE jobname = 'dw_load_recent'")
  before=$(q "SELECT COALESCE(max(id), 0) FROM cyber_sentinel_dw.etl_log")
  # next full minute, at least 20 s away
  at=$(q "SELECT to_char(date_trunc('minute', now() + interval '80 seconds'), 'MI HH24')")
  q "SELECT cron.schedule('dw_cron_probe', '${at% *} ${at#* } * * *', \$\$${cmd}\$\$)" >/dev/null
  echo "   W13 probe scheduled at ${at#* }:${at% *} UTC, waiting…"
  r=""
  for _ in $(seq 1 18); do
    sleep 10
    r=$(q "SELECT d.status FROM cron.job_run_details d JOIN cron.job j ON j.jobid = d.jobid
            WHERE j.jobname = 'dw_cron_probe' AND d.status IN ('succeeded', 'failed') ORDER BY d.start_time DESC LIMIT 1")
    [ -n "$r" ] && break
  done
  n=$(q "SELECT count(*) || ' ok / ' || count(*) FILTER (WHERE status = 'error') || ' error'
           FROM cyber_sentinel_dw.etl_log WHERE id > $before")
  q "SELECT cron.unschedule('dw_cron_probe')" >/dev/null
  ok W13 "$( [ "$r" = succeeded ] && [[ "$n" == *" / 0 error" ]] && [ "${n%% *}" -gt 0 ] && echo 1 || echo 0)" \
     "pg_cron probe run: ${r:-no run in 3 min}; new etl_log rows: $n"
fi

echo "$([ $failed = 0 ] && echo PASS || echo FAIL): $failed failed check(s)"
exit $failed
REMOTE
