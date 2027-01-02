-- ============================================================
-- Cyber Sentinel — acceptance test for #145 + #96 (health alerts)
-- ============================================================
-- One transaction, rolled back at the end: no row of the database changes,
-- no e-mail is sent. Run by test_health_alerts.sh against dev.
--
--   A1  normal day (queries, verdicts, jobs, certificates): no alert
--   A2  0 DNS queries, 0 verdicts: one alert each
--   A3  the same question again: nothing (each alert is sent once)
--   A4  statistics of the day not loaded: one alert, and only that one
--   A5  certificate with 19 days left alerts, one with 21 days does not
--   A6  a job without a success for 4 days alerts, 2 days does not
--   A7  the n8n role can run it
--   A9  a machine that has waited 8 days for a restart alerts, 6 days does not
--   A10 a machine with seven bad values alerts once for each, a good one and one
--       that answered 4 hours ago do not (#229)
--   A11 asked again the same day: nothing
-- ============================================================
\set ON_ERROR_STOP 1
BEGIN;
CREATE TEMP TABLE r (n INT GENERATED ALWAYS AS IDENTITY, line TEXT) ON COMMIT DROP;
GRANT ALL ON r TO PUBLIC;
DO $$
DECLARE
    t   TIMESTAMPTZ := '2031-03-10 05:05+00';
    d   DATE := '2031-03-09';
    got TEXT;
    due TEXT := 'SELECT COALESCE(string_agg(check_name, '','' ORDER BY check_name), ''none'') FROM cyber_sentinel_ai.health_alerts_due($1)';
BEGIN
    DELETE FROM cyber_sentinel_ai.host_status;
    INSERT INTO cyber_sentinel_dw.etl_log (job, day, status, started_at) VALUES ('load_day', d - 1, 'ok', t), ('load_day', d, 'ok', t);
    INSERT INTO cyber_sentinel_dw.fact_dns_daily (day, query_type, record_type, queries, distinct_domains, distinct_clients)
        VALUES (d - 1, '*', '*', 5, 1, 1), (d, '*', '*', 5, 1, 1);
    INSERT INTO cyber_sentinel_dw.fact_verdict (analysis_result_id, day, analyzed_at, fqdn, rule_score, final_score, ai_status)
        VALUES (-1, d - 1, t, 'a.example', 0, 0, 'ok'), (-2, d, t, 'a.example', 0, 0, 'ok');
    INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, expires_at) VALUES
        ('tls:n8n', NULL, t + interval '60 days'), ('tls_renew', t, NULL), ('pg_backup', t, NULL);

    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'none' THEN 'A1 PASS' ELSE 'A1 FAIL' END || '  normal day: ' || got);

    DELETE FROM cyber_sentinel_dw.fact_dns_daily WHERE day = d;
    DELETE FROM cyber_sentinel_dw.fact_verdict WHERE day = d;
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'dns_queries,verdicts' THEN 'A2 PASS' ELSE 'A2 FAIL' END || '  day without data: ' || got);
    EXECUTE due INTO got USING t + interval '1 hour';
    INSERT INTO r (line) VALUES (CASE WHEN got = 'none' THEN 'A3 PASS' ELSE 'A3 FAIL' END || '  asked again: ' || got);

    DELETE FROM cyber_sentinel_ai.health_alert_log WHERE day >= d;
    DELETE FROM cyber_sentinel_dw.etl_log WHERE day = d;
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'statistics' THEN 'A4 PASS' ELSE 'A4 FAIL' END || '  day not loaded: ' || got);

    INSERT INTO cyber_sentinel_ai.host_status (name, expires_at) VALUES
        ('tls:19', t + interval '19 days'), ('tls:21', t + interval '21 days');
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'tls:19' THEN 'A5 PASS' ELSE 'A5 FAIL' END || '  certificates: ' || got);

    UPDATE cyber_sentinel_ai.host_status SET ok_at = t - interval '4 days' WHERE name = 'tls_renew';
    UPDATE cyber_sentinel_ai.host_status SET ok_at = t - interval '2 days' WHERE name = 'pg_backup';
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'tls_renew' THEN 'A6 PASS' ELSE 'A6 FAIL' END || '  jobs: ' || got);

    UPDATE cyber_sentinel_ai.host_status SET ok_at = t - interval '9 days' WHERE name = 'pg_backup';
    EXECUTE format('SET LOCAL ROLE %I', (SELECT grantee FROM information_schema.role_table_grants
        WHERE table_schema = 'cyber_sentinel_ai' AND table_name = 'api_alert_log' AND privilege_type = 'INSERT' AND grantee <> 'postgres' LIMIT 1));
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'pg_backup' THEN 'A7 PASS' ELSE 'A7 FAIL' END || '  as ' || current_user || ': ' || got);

    RESET ROLE;
    DELETE FROM cyber_sentinel_ai.host_status;
    INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, restart_since) VALUES
        ('restart:six', t, t - interval '6 days'), ('restart:eight', t, t - interval '8 days'), ('restart:none', t, NULL);
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'restart:eight' THEN 'A9 PASS' ELSE 'A9 FAIL' END || '  waiting for a restart: ' || got);

    DELETE FROM cyber_sentinel_ai.host_status;
    INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, health) VALUES
        ('restart:bad',  t, jsonb_build_object('disk', 86, 'mem', 96, 'temp', 81, 'ssd', 0, 'wear', 81, 'updates', 15, 'backup', extract(epoch FROM t - interval '31 hours')::bigint)),
        ('restart:good', t, jsonb_build_object('disk', 85, 'mem', 95, 'temp', 80, 'ssd', 100, 'wear', 80, 'updates', 14, 'backup', extract(epoch FROM t - interval '29 hours')::bigint)),
        ('restart:old',  t - interval '4 hours', '{"disk": 99}');
    EXECUTE due INTO got USING t;
    INSERT INTO r (line) VALUES (CASE WHEN got = 'health:bad:backup,health:bad:disk,health:bad:memory,health:bad:ssd,health:bad:temperature,health:bad:updates,health:bad:wear'
        THEN 'A10 PASS' ELSE 'A10 FAIL' END || '  values over the limit: ' || got);
    EXECUTE due INTO got USING t + interval '1 hour';
    INSERT INTO r (line) VALUES (CASE WHEN got = 'none' THEN 'A11 PASS' ELSE 'A11 FAIL' END || '  asked again: ' || got);
END $$;
RESET ROLE;
SELECT line FROM r ORDER BY n;
ROLLBACK;
