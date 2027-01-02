-- ============================================
-- Cyber Sentinel — long-term facts (data warehouse) — POSTGRES
-- Version: 2.7.0 (#75: fact_verdict.proposed_score and prompt_sha256)
-- Version: 2.7.0 (#74: cyber_sentinel_dw — daily facts that survive the
--               3-month partition retention and verdict resets)
-- ============================================
-- Runs LAST in playbook 04.3 (after db_sandbox.sql), as the `postgres`
-- superuser, connected to `cyber_intelligence`. Rendered by Ansible —
-- {{ postgres_user }} is the n8n app role. Fully idempotent — safe to re-run.
--
-- WHY:
--   dns_queries, threat_indicators and api_call_log keep 3 months
--   (db_partitioning_retention.sql) and .db/reset_ai_verdicts.sql deletes
--   verdicts. Prompt evaluation and trends need longer history, so a small
--   copy of the facts lives here: no partitions, no retention, NOT listed in
--   cyber_sentinel.partitioned_tables(), no foreign keys to source tables.
--   This data cannot be rebuilt once the source partitions are dropped —
--   it must be in the PostgreSQL backup (#63).
--
-- DAY BOUNDARY:
--   Every fact table uses the calendar day in Europe/Warsaw. The source
--   columns are UTC: dns_queries.timestamp and verdict_audit.analyzed_at
--   are TIMESTAMP without zone written in UTC (the server runs in Etc/UTC),
--   api_call_log.called_at is TIMESTAMPTZ. load_day(d) turns the Warsaw day
--   d into a UTC range (winter: 23:00–23:00 UTC, summer: 22:00–22:00 UTC).
--   Provider quotas (VirusTotal) reset at 00:00 UTC, so a fact_api_daily day
--   is not the same window as a quota day.
--
-- PRIVACY:
--   fact_dns_daily holds counts only — no domain names, no client IPs.
--   fact_verdict keeps the domain and IP of each verdict (a suspicious
--   observable, not browsing history), never the evidence JSON.
--
-- OBJECTS:
--   dim_prompt        prompt texts by (family, version, sha256) — an in-place
--                     edit of a version shows up as a second sha256
--   fact_verdict      one slim row per verdict + the latest finished Deep Recon
--   fact_dns_daily    DNS query counts per day, query_type, record_type
--                     ('*' rows = whole day, distinct counts are not additive)
--   fact_api_daily    outgoing API calls per day, provider, caller, outcome
--   fact_llm_daily    Gemini calls, tokens and latency per prompt version
--   etl_log           one row per loaded day / prompt snapshot
--   snapshot_prompts()   copy the three prompt tables into dim_prompt
--   load_day(date)       reload one Warsaw day (aggregates: DELETE + INSERT,
--                        verdicts: UPSERT — never deleted here)
--   load_recent(int)     the last N completed days, each on its own (one bad
--                        day is logged and does not stop the others)
--   pg_cron job dw_load_recent   02:30 UTC daily, load_recent(8): the 8-day
--                        window picks up Deep Recon results that finish late
--   Backfill: playbook 04.3 [04.3.1.9] runs load_recent(95) once, while
--   etl_log has no successful load yet.
-- ============================================

CREATE SCHEMA IF NOT EXISTS cyber_sentinel_dw AUTHORIZATION postgres;

-- ============================================
-- SECTION 1: TABLES
-- ============================================

CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.dim_prompt (
    family        VARCHAR(20) NOT NULL CHECK (family IN ('main', 'recon', 'blocklist')),
    version       VARCHAR(20) NOT NULL,
    sha256        CHAR(64)    NOT NULL,
    system_prompt TEXT        NOT NULL,
    notes         TEXT,
    was_active    BOOLEAN     NOT NULL DEFAULT FALSE,   -- seen as the active version at least once
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (family, version, sha256)
);

CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_verdict (
    analysis_result_id     INT PRIMARY KEY,             -- cyber_sentinel.ai_analysis_results.id (no FK)
    day                    DATE        NOT NULL,        -- Warsaw day of analyzed_at
    analyzed_at            TIMESTAMPTZ NOT NULL,
    fqdn                   TEXT        NOT NULL,
    observable_ip          VARCHAR(45),
    vt_malicious           INT,
    rule_score             INT         NOT NULL,
    final_score            INT         NOT NULL,
    score_changed_by_ai    BOOLEAN GENERATED ALWAYS AS (final_score <> rule_score) STORED,
    threat_label           VARCHAR(50),
    ai_status              VARCHAR(20) NOT NULL,
    ai_model               VARCHAR(100),
    prompt_version         VARCHAR(20),
    ai_error               TEXT,
    historical_match_count INT         NOT NULL DEFAULT 0,
    -- latest finished Deep Recon of this verdict (status = 'done')
    recon_finished_at      TIMESTAMPTZ,
    recon_page_status      VARCHAR(20),
    recon_supports_verdict VARCHAR(20),
    recon_confidence       VARCHAR(10),
    recon_proposed_score   INT,
    recon_ai_status        VARCHAR(20),
    recon_ai_model         VARCHAR(100),
    recon_prompt_version   VARCHAR(20),
    loaded_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- #75: the model's score before clamping, and the prompt template hash
-- (joins dim_prompt.sha256). Added after the first release of this table.
ALTER TABLE cyber_sentinel_dw.fact_verdict ADD COLUMN IF NOT EXISTS proposed_score INT;
ALTER TABLE cyber_sentinel_dw.fact_verdict ADD COLUMN IF NOT EXISTS prompt_sha256  CHAR(64);
CREATE INDEX IF NOT EXISTS idx_dw_fact_verdict_day    ON cyber_sentinel_dw.fact_verdict (day);
CREATE INDEX IF NOT EXISTS idx_dw_fact_verdict_prompt ON cyber_sentinel_dw.fact_verdict (prompt_version, day);

CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_dns_daily (
    day              DATE        NOT NULL,
    query_type       VARCHAR(10) NOT NULL,              -- '*' = all
    record_type      VARCHAR(10) NOT NULL,              -- '*' = all, '-' = none
    queries          BIGINT      NOT NULL,
    distinct_domains BIGINT      NOT NULL,
    distinct_clients BIGINT      NOT NULL,
    loaded_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (day, query_type, record_type)
);

CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_api_daily (
    day       DATE        NOT NULL,
    provider  VARCHAR(20) NOT NULL,
    caller    VARCHAR(30) NOT NULL,
    outcome   VARCHAR(12) NOT NULL,
    calls     BIGINT      NOT NULL,
    loaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (day, provider, caller, outcome)
);

-- Gemini usage per prompt version (#143). family: main, recon, blocklist, or
-- eval (prompt tests, #81). tokens and latency are NULL while the counts of the
-- day were never read (llm_usage_record()).
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_llm_daily (
    day            DATE         NOT NULL,
    family         VARCHAR(30)  NOT NULL,
    prompt_version VARCHAR(20)  NOT NULL,              -- '-' = not recorded (before v3.1)
    model          VARCHAR(100) NOT NULL,
    calls          BIGINT       NOT NULL,              -- AI steps: one per verdict, recon or batch
    requests       BIGINT       NOT NULL,              -- requests to Gemini behind them
    errors         BIGINT       NOT NULL,
    tokens_in      BIGINT,
    tokens_out     BIGINT,
    avg_latency_ms INT,                                -- per call
    loaded_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (day, family, prompt_version, model)
);

CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.etl_log (
    id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    job         VARCHAR(20) NOT NULL CHECK (job IN ('load_day', 'snapshot_prompts')),
    day         DATE,
    status      VARCHAR(10) NOT NULL CHECK (status IN ('ok', 'error')),
    row_counts  JSONB,
    error       TEXT,
    started_at  TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS idx_dw_etl_log_day ON cyber_sentinel_dw.etl_log (job, day, finished_at DESC);

-- The same numbers straight from the call log: used by load_day() and, for
-- today, by the AI Config UI.
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.llm_usage(p_from TIMESTAMPTZ, p_to TIMESTAMPTZ)
RETURNS TABLE (family TEXT, prompt_version TEXT, model TEXT, calls BIGINT, requests BIGINT, errors BIGINT,
               tokens_in BIGINT, tokens_out BIGINT, avg_latency_ms INT)
LANGUAGE sql STABLE AS $$
SELECT CASE l.caller WHEN 'deep_recon' THEN 'recon' WHEN 'blocklist_candidates' THEN 'blocklist'
                     WHEN 'prompt_eval' THEN 'eval' ELSE l.caller END,
       COALESCE(l.prompt_version, '-'), COALESCE(l.ai_model, '-'),
       count(*), sum(l.requests), count(*) FILTER (WHERE l.outcome <> 'ok'),
       sum(l.tokens_in), sum(l.tokens_out), avg(l.latency_ms)::int
  FROM cyber_sentinel_ai.api_call_log l
 WHERE l.provider = 'gemini' AND l.called_at >= p_from AND l.called_at < p_to
 GROUP BY 1, 2, 3;
$$;

-- One row per verdict a person has labelled (#79): the ground truth for the
-- prompts. It holds a copy of what was judged, and no FK, so a label survives
-- a reset of the verdict (.db/reset_ai_verdicts.sql). Written by the AI Config UI.
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.verdict_review (
    analysis_result_id   INT         NOT NULL,
    analyzed_at          TIMESTAMPTZ NOT NULL,
    fqdn                 TEXT        NOT NULL,
    prompt_version       VARCHAR(20),
    rule_score           INT         NOT NULL,
    final_score          INT         NOT NULL,
    ai_status            VARCHAR(20) NOT NULL,
    recon_prompt_version VARCHAR(20),
    recon_proposed_score INT,
    recon_confidence     VARCHAR(10),
    recon_page_status    VARCHAR(20),
    expected_score       INT         NOT NULL CHECK (expected_score BETWEEN 1 AND 5),
    explanation_ok       BOOLEAN,
    hallucination        BOOLEAN     NOT NULL DEFAULT FALSE,
    notes                TEXT,
    reviewed_by          TEXT        NOT NULL,
    reviewed_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (analysis_result_id, analyzed_at)
);

-- ============================================
-- SECTION 2: LOAD FUNCTIONS
-- ============================================

CREATE OR REPLACE FUNCTION cyber_sentinel_dw.snapshot_prompts()
RETURNS INT
LANGUAGE plpgsql AS $$
DECLARE
    v_started TIMESTAMPTZ := clock_timestamp();
    v_rows    INT := 0;
    v_n       INT;
    v_src     RECORD;
BEGIN
    FOR v_src IN
        SELECT * FROM (VALUES ('main',      'cyber_sentinel_ai.prompt_templates'),
                              ('recon',     'cyber_sentinel_ai.recon_prompt_templates'),
                              ('blocklist', 'cyber_sentinel_ai.blocklist_prompt_templates')) s(family, tbl)
        WHERE to_regclass(s.tbl) IS NOT NULL
    LOOP
        EXECUTE format(
            'INSERT INTO cyber_sentinel_dw.dim_prompt AS d (family, version, sha256, system_prompt, notes, was_active)
             SELECT %L, version, encode(sha256(convert_to(system_prompt, ''UTF8'')), ''hex''), system_prompt, notes, is_active
               FROM %s
             ON CONFLICT (family, version, sha256) DO UPDATE
                SET last_seen = now(), notes = EXCLUDED.notes,
                    was_active = d.was_active OR EXCLUDED.was_active',
            v_src.family, v_src.tbl);
        GET DIAGNOSTICS v_n = ROW_COUNT;
        v_rows := v_rows + v_n;
    END LOOP;
    INSERT INTO cyber_sentinel_dw.etl_log (job, status, row_counts, started_at)
    VALUES ('snapshot_prompts', 'ok', jsonb_build_object('prompts', v_rows), v_started);
    RETURN v_rows;
END
$$;

-- Reloads one Warsaw day. Aggregates are replaced; verdict facts are upserted
-- and never deleted, so a reset verdict keeps its fact row.
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.load_day(p_day DATE)
RETURNS JSONB
LANGUAGE plpgsql AS $$
DECLARE
    v_started TIMESTAMPTZ := clock_timestamp();
    v_lo_tz   TIMESTAMPTZ := p_day::timestamp AT TIME ZONE 'Europe/Warsaw';
    v_hi_tz   TIMESTAMPTZ := (p_day + 1)::timestamp AT TIME ZONE 'Europe/Warsaw';
    v_lo_utc  TIMESTAMP   := v_lo_tz AT TIME ZONE 'UTC';     -- for TIMESTAMP columns written in UTC
    v_hi_utc  TIMESTAMP   := v_hi_tz AT TIME ZONE 'UTC';
    v_verdicts INT; v_dns INT; v_api INT; v_llm INT;
    v_counts  JSONB;
BEGIN
    -- Verdicts analysed on that day, with the latest finished Deep Recon.
    INSERT INTO cyber_sentinel_dw.fact_verdict AS f (
        analysis_result_id, day, analyzed_at, fqdn, observable_ip, vt_malicious,
        rule_score, final_score, proposed_score, threat_label, ai_status, ai_model, prompt_version,
        prompt_sha256, ai_error, historical_match_count, recon_finished_at, recon_page_status, recon_supports_verdict,
        recon_confidence, recon_proposed_score, recon_ai_status, recon_ai_model, recon_prompt_version)
    SELECT va.analysis_result_id, p_day, va.analyzed_at AT TIME ZONE 'UTC', va.fqdn, va.observable_ip,
           va.vt_malicious, va.rule_score, va.final_score, va.proposed_score, ar.threat_label, va.ai_status,
           va.ai_model, va.prompt_version, va.prompt_sha256, left(va.ai_error, 1000), COALESCE(cardinality(va.historical_match_ids), 0),
           dr.finished_at AT TIME ZONE 'UTC', dr.page_status, dr.supports_verdict, dr.confidence,
           dr.proposed_score, dr.ai_status, dr.ai_model, dr.prompt_version
      FROM cyber_sentinel_ai.verdict_audit va
      LEFT JOIN cyber_sentinel.ai_analysis_results ar ON ar.id = va.analysis_result_id
      LEFT JOIN LATERAL (
            SELECT d.* FROM cyber_sentinel_ai.deep_recon d
             WHERE d.analysis_result_id = va.analysis_result_id AND d.status = 'done'
             ORDER BY d.finished_at DESC NULLS LAST, d.id DESC LIMIT 1) dr ON TRUE
     WHERE va.analyzed_at >= v_lo_utc AND va.analyzed_at < v_hi_utc
    ON CONFLICT (analysis_result_id) DO UPDATE SET
        day = EXCLUDED.day, analyzed_at = EXCLUDED.analyzed_at, fqdn = EXCLUDED.fqdn,
        observable_ip = EXCLUDED.observable_ip, vt_malicious = EXCLUDED.vt_malicious,
        rule_score = EXCLUDED.rule_score, final_score = EXCLUDED.final_score,
        proposed_score = EXCLUDED.proposed_score, prompt_sha256 = EXCLUDED.prompt_sha256,
        threat_label = EXCLUDED.threat_label, ai_status = EXCLUDED.ai_status,
        ai_model = EXCLUDED.ai_model, prompt_version = EXCLUDED.prompt_version,
        ai_error = EXCLUDED.ai_error, historical_match_count = EXCLUDED.historical_match_count,
        recon_finished_at = EXCLUDED.recon_finished_at, recon_page_status = EXCLUDED.recon_page_status,
        recon_supports_verdict = EXCLUDED.recon_supports_verdict, recon_confidence = EXCLUDED.recon_confidence,
        recon_proposed_score = EXCLUDED.recon_proposed_score, recon_ai_status = EXCLUDED.recon_ai_status,
        recon_ai_model = EXCLUDED.recon_ai_model, recon_prompt_version = EXCLUDED.recon_prompt_version,
        loaded_at = now();
    GET DIAGNOSTICS v_verdicts = ROW_COUNT;

    -- DNS counts only (no names, no client IPs). Grouping sets add the
    -- whole-day '*' rows, because distinct counts cannot be summed.
    DELETE FROM cyber_sentinel_dw.fact_dns_daily WHERE day = p_day;
    INSERT INTO cyber_sentinel_dw.fact_dns_daily (day, query_type, record_type, queries, distinct_domains, distinct_clients)
    SELECT p_day,
           CASE WHEN GROUPING(query_type) = 1 THEN '*' ELSE query_type END,
           CASE WHEN GROUPING(record_type) = 1 THEN '*' ELSE COALESCE(record_type, '-') END,
           count(*), count(DISTINCT domain), count(DISTINCT source_ip)
      FROM cyber_sentinel.dns_queries
     WHERE timestamp >= v_lo_utc AND timestamp < v_hi_utc
     GROUP BY GROUPING SETS ((query_type, record_type), ());
    GET DIAGNOSTICS v_dns = ROW_COUNT;
    -- Safety net: an empty day must still have its '*' row with zeros, so a
    -- dead collector shows up as 0 queries (#145), not as a missing day.
    IF NOT EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_dns_daily WHERE day = p_day AND query_type = '*') THEN
        INSERT INTO cyber_sentinel_dw.fact_dns_daily (day, query_type, record_type, queries, distinct_domains, distinct_clients)
        VALUES (p_day, '*', '*', 0, 0, 0);
        v_dns := v_dns + 1;
    END IF;

    DELETE FROM cyber_sentinel_dw.fact_api_daily WHERE day = p_day;
    INSERT INTO cyber_sentinel_dw.fact_api_daily (day, provider, caller, outcome, calls)
    SELECT p_day, provider, caller, outcome, count(*)
      FROM cyber_sentinel_ai.api_call_log
     WHERE called_at >= v_lo_tz AND called_at < v_hi_tz
     GROUP BY provider, caller, outcome;
    GET DIAGNOSTICS v_api = ROW_COUNT;

    DELETE FROM cyber_sentinel_dw.fact_llm_daily WHERE day = p_day;
    INSERT INTO cyber_sentinel_dw.fact_llm_daily
           (day, family, prompt_version, model, calls, requests, errors, tokens_in, tokens_out, avg_latency_ms)
    SELECT p_day, u.* FROM cyber_sentinel_dw.llm_usage(v_lo_tz, v_hi_tz) u;
    GET DIAGNOSTICS v_llm = ROW_COUNT;

    v_counts := jsonb_build_object('verdicts', v_verdicts, 'dns_rows', v_dns, 'api_rows', v_api, 'llm_rows', v_llm);
    INSERT INTO cyber_sentinel_dw.etl_log (job, day, status, row_counts, started_at)
    VALUES ('load_day', p_day, 'ok', v_counts, v_started);
    RETURN v_counts;
END
$$;

-- The last p_days COMPLETED Warsaw days (today is never loaded half-done).
-- Each day runs in its own sub-transaction: a failing day is rolled back,
-- logged with status 'error' and the loop goes on.
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.load_recent(p_days INT DEFAULT 8)
RETURNS TABLE (day DATE, status TEXT, detail TEXT)
LANGUAGE plpgsql AS $$
DECLARE
    v_today   DATE := (now() AT TIME ZONE 'Europe/Warsaw')::date;
    v_day     DATE;
    v_started TIMESTAMPTZ;
    v_counts  JSONB;
BEGIN
    IF p_days IS NULL OR p_days < 1 OR p_days > 400 THEN
        RAISE EXCEPTION 'load_recent: p_days must be 1..400, got %', p_days;
    END IF;
    PERFORM cyber_sentinel_dw.snapshot_prompts();
    FOR v_day IN SELECT generate_series(v_today - p_days, v_today - 1, interval '1 day')::date LOOP
        v_started := clock_timestamp();
        BEGIN
            v_counts := cyber_sentinel_dw.load_day(v_day);
            day := v_day; status := 'ok'; detail := v_counts::text;
        EXCEPTION WHEN OTHERS THEN
            INSERT INTO cyber_sentinel_dw.etl_log (job, day, status, error, started_at)
            VALUES ('load_day', v_day, 'error', SQLSTATE || ': ' || SQLERRM, v_started);
            day := v_day; status := 'error'; detail := SQLERRM;
        END;
        RETURN NEXT;
    END LOOP;
END
$$;

-- Loads are run by postgres (pg_cron, playbook 04.3) only.
REVOKE EXECUTE ON FUNCTION cyber_sentinel_dw.snapshot_prompts() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION cyber_sentinel_dw.load_day(DATE)     FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION cyber_sentinel_dw.load_recent(INT)   FROM PUBLIC;

-- ============================================
-- SECTION 3: SCHEDULE (pg_cron upserts by job name — safe to re-run)
-- ============================================
SELECT cron.schedule(
               'dw_load_recent',
               '30 2 * * *',
               'SELECT count(*) FROM cyber_sentinel_dw.load_recent(8);'
       );

-- ============================================
-- SECTION 4: READ ACCESS
-- ============================================
-- n8n app role: read-only (alerts from the DW, #145). The AI Config UI role
-- is granted in db_ai_config_editor.sql (playbook 04.5).
GRANT USAGE ON SCHEMA cyber_sentinel_dw TO "{{ postgres_user }}";
GRANT SELECT ON ALL TABLES IN SCHEMA cyber_sentinel_dw TO "{{ postgres_user }}";
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA cyber_sentinel_dw FROM "{{ postgres_user }}";

-- ============================================
-- SECTION 5: HEALTH ALERTS (#145, #96)
-- ============================================
-- Finds what stops without an error: a collector or workflow that produces
-- nothing, statistics that are not loaded, a host job that no longer runs.
-- The API Usage Monitor workflow asks once an hour and sends the e-mail.

-- State of the jobs that run on the host, outside the database. Written by
-- the jobs themselves: cs-pki-renew (one row per certificate + 'tls_renew')
-- and cs-pg-backup ('pg_backup'). cs-restart-check writes a row per machine
-- ('restart:dns'): ok_at = it answered, restart_since = it waits for a restart.
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.host_status (
    name        VARCHAR(100) PRIMARY KEY,
    ok_at       TIMESTAMPTZ,                -- last success
    expires_at  TIMESTAMPTZ,                -- certificates only
    reported_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE cyber_sentinel_ai.host_status ADD COLUMN IF NOT EXISTS restart_since TIMESTAMPTZ;
-- Values of the machine (config/restart/cs_health.py): disk, mem, temp, ssd, wear, backup, updates.
ALTER TABLE cyber_sentinel_ai.host_status ADD COLUMN IF NOT EXISTS health JSONB;

INSERT INTO cyber_sentinel_ai.ai_settings (key, value, category, description) VALUES
    ('health_disk_max_pct',     85, 'pipeline', 'Health of the machines: e-mail when a disk is fuller than N %'),
    ('health_memory_max_pct',   95, 'pipeline', 'Health of the machines: e-mail when more than N % of the memory is in use'),
    ('health_temp_max_c',       80, 'pipeline', 'Health of the machines: e-mail when the host is hotter than N degrees Celsius'),
    ('health_wear_max_pct',     80, 'pipeline', 'Health of the machines: e-mail when more than N % of the life of the SSD is used up'),
    ('health_update_max_days',  14, 'pipeline', 'Health of the machines: e-mail when a newer Docker, Tailscale or Vault has been waiting for more than N days'),
    ('health_backup_max_hours', 30, 'pipeline', 'Health of the machines: e-mail when the last good backup of the VMs is older than N hours')
ON CONFLICT (key) DO NOTHING;

-- Values over their limit: one row per machine and value. Only from a machine
-- that answered in the last 3 hours; silence has its own alert.
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.health_problems(p_now TIMESTAMPTZ DEFAULT now())
RETURNS TABLE (machine TEXT, value_name TEXT, detail TEXT)
LANGUAGE sql STABLE AS $$
SELECT split_part(h.name, ':', 2), v.value_name, v.detail
FROM cyber_sentinel_ai.host_status h,
     LATERAL (VALUES
        ('disk',   (h.health->>'disk')::int > cyber_sentinel_ai.setting('health_disk_max_pct'),
                   format('The fullest disk is %s%% full.', h.health->>'disk')),
        ('memory', (h.health->>'mem')::int > cyber_sentinel_ai.setting('health_memory_max_pct'),
                   format('%s%% of the memory is in use.', h.health->>'mem')),
        ('temperature', (h.health->>'temp')::int > cyber_sentinel_ai.setting('health_temp_max_c'),
                   format('%s degrees Celsius.', h.health->>'temp')),
        ('ssd',    (h.health->>'ssd')::int < 100, 'The SSD reports that it is failing. Check the backup and replace it.'),
        ('wear',   (h.health->>'wear')::int > cyber_sentinel_ai.setting('health_wear_max_pct'),
                   format('%s%% of the life of the SSD is used up.', h.health->>'wear')),
        ('updates', (h.health->>'updates')::int > cyber_sentinel_ai.setting('health_update_max_days'),
                   format('A newer version of Docker, Tailscale or Vault has been waiting for %s days.', h.health->>'updates')),
        ('backup', to_timestamp((h.health->>'backup')::bigint) < p_now - make_interval(hours => cyber_sentinel_ai.setting('health_backup_max_hours')::int),
                   format('Last good backup of the VMs: %s.', CASE WHEN h.health->>'backup' = '0' THEN 'never'
                          ELSE to_char(to_timestamp((h.health->>'backup')::bigint) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC' END))
     ) v (value_name, bad, detail)
WHERE v.bad AND h.name LIKE 'restart:%' AND h.ok_at > p_now - interval '3 hours';
$$;

-- One row per check and day when the e-mail was sent.
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.health_alert_log (
    check_name VARCHAR(120) NOT NULL,
    day        DATE NOT NULL,
    detail     TEXT NOT NULL,
    alerted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (check_name, day)
);

-- Problems that were not e-mailed yet. Marks them as sent: a day without
-- data alerts once, a problem that lasts alerts once a day.
-- The day checks look at the last day the nightly load (02:30 UTC) should
-- have finished. They need older data, so a new installation is quiet.
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.health_alerts_due(p_now TIMESTAMPTZ DEFAULT now())
RETURNS SETOF cyber_sentinel_ai.health_alert_log
LANGUAGE sql AS $$
WITH d AS (
    SELECT ((p_now - interval '3 hours') AT TIME ZONE 'UTC')::date - 1 AS day,
           (p_now AT TIME ZONE 'UTC')::date                            AS today
), loaded AS (
    SELECT EXISTS (SELECT 1 FROM cyber_sentinel_dw.etl_log e
                   WHERE e.job = 'load_day' AND e.status = 'ok' AND e.day = d.day) AS ok
    FROM d
), problems AS (
    SELECT 'statistics' AS check_name, d.day, 'The nightly statistics of this day were not loaded.' AS detail
    FROM d, loaded
    WHERE NOT loaded.ok
      AND EXISTS (SELECT 1 FROM cyber_sentinel_dw.etl_log e WHERE e.job = 'load_day' AND e.status = 'ok' AND e.day < d.day)
    UNION ALL
    SELECT 'dns_queries', d.day, 'No DNS query was collected on this day.'
    FROM d, loaded
    WHERE loaded.ok
      AND NOT EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_dns_daily f WHERE f.day = d.day AND f.queries > 0)
      AND EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_dns_daily f WHERE f.day < d.day)
    UNION ALL
    SELECT 'verdicts', d.day, 'No verdict was produced on this day.'
    FROM d, loaded
    WHERE loaded.ok
      AND NOT EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_verdict f WHERE f.day = d.day)
      AND EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_verdict f WHERE f.day < d.day)
    UNION ALL
    SELECT h.name, d.today,
           'Certificate expires on ' || to_char(h.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || '.'
    FROM d, cyber_sentinel_ai.host_status h
    WHERE h.expires_at < p_now + interval '20 days'
    UNION ALL
    SELECT 'health:' || p.machine || ':' || p.value_name, d.today, p.detail
    FROM d, cyber_sentinel_ai.health_problems(p_now) p
    UNION ALL
    -- A security update that works only after a restart (#227).
    SELECT h.name, d.today,
           'Waits for a restart since ' || to_char(h.restart_since AT TIME ZONE 'UTC', 'YYYY-MM-DD') || ' (security update).'
    FROM d, cyber_sentinel_ai.host_status h
    WHERE h.restart_since < p_now - interval '7 days'
    UNION ALL
    SELECT h.name, d.today,
           'Last success: ' || COALESCE(to_char(h.ok_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC', 'never') || '.'
    FROM d, cyber_sentinel_ai.host_status h
    WHERE h.expires_at IS NULL
      AND COALESCE(h.ok_at, '-infinity') < p_now - interval '3 days'
      AND (h.restart_since IS NULL OR h.restart_since >= p_now - interval '7 days')
    UNION ALL
    -- Something in n8n wanted to reach an address that is not allowed (#83).
    SELECT 'egress_denied', d.today,
           sum(x.n) || ' request(s) of n8n refused: ' || string_agg(x.host, ', ' ORDER BY x.n DESC, x.host) || '.'
    FROM d, (SELECT l.host, count(*) AS n FROM cyber_sentinel_ai.egress_log l
              WHERE l.denied IS NOT NULL AND l.at > p_now - interval '24 hours' AND l.at <= p_now
              GROUP BY l.host ORDER BY 2 DESC LIMIT 5) x
    GROUP BY d.today
    UNION ALL
    -- More requests left n8n than its workflows logged. Retries explain a few.
    SELECT 'egress_unlogged', d.today,
           string_agg(format('%s: %s sent, %s logged', x.provider, x.seen, x.planned), '; ' ORDER BY x.provider) || '.'
    FROM d, (SELECT c.provider, sum(c.seen) AS seen, sum(c.planned) AS planned
               FROM cyber_sentinel_ai.v_egress_compare c
              WHERE c.hour >= date_trunc('hour', p_now) - interval '24 hours' AND c.hour < date_trunc('hour', p_now)
              GROUP BY c.provider HAVING sum(c.seen) > sum(c.planned) * 1.2 + 10) x
    GROUP BY d.today
    UNION ALL
    -- Domains that turned out to be malicious after a device asked for them (#210).
    SELECT 'retro_hunt', d.today,
           count(*) || ' domain(s), now listed by ThreatFox or CERT Polska: '
           || string_agg(replace(x.domain, '.', '[.]') || ' (' || COALESCE(x.malware, 'malware') || ')', ', ' ORDER BY x.n) FILTER (WHERE x.n <= 5)
           || '. Devices: page Retro hunt.'
    FROM d, (SELECT r.domain, r.malware, row_number() OVER (ORDER BY r.queries - r.blocked DESC, r.domain) AS n
               FROM cyber_sentinel_ai.retro_hits r
              WHERE r.found_at > p_now - interval '24 hours' AND r.found_at <= p_now) x
    GROUP BY d.today
)
INSERT INTO cyber_sentinel_ai.health_alert_log (check_name, day, detail)
SELECT check_name, day, detail FROM problems
ON CONFLICT (check_name, day) DO NOTHING
RETURNING *;
$$;

GRANT SELECT         ON cyber_sentinel_ai.host_status      TO "{{ postgres_user }}";
GRANT SELECT, INSERT ON cyber_sentinel_ai.health_alert_log TO "{{ postgres_user }}";

-- ============================================
-- VERIFICATION (run manually)
-- ============================================
-- SELECT * FROM cyber_sentinel_dw.load_recent(8);
-- SELECT job, day, status, row_counts, error, finished_at FROM cyber_sentinel_dw.etl_log ORDER BY id DESC LIMIT 20;
-- SELECT day, queries, distinct_domains, distinct_clients FROM cyber_sentinel_dw.fact_dns_daily
--  WHERE query_type = '*' ORDER BY day DESC LIMIT 14;
-- SELECT prompt_version, count(*), avg(final_score), count(*) FILTER (WHERE score_changed_by_ai)
--   FROM cyber_sentinel_dw.fact_verdict GROUP BY 1 ORDER BY 1;
-- ============================================
