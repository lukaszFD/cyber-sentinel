-- ============================================
-- Cyber Sentinel — AI config editor (web UI) — POSTGRES
-- Version: 1.10 (excluded_clients: devices never analysed, Allow-list page)
-- Version: 1.9 (ad-hoc link scan: SELECT on adhoc_scans, EXECUTE adhoc_scan_request, #171)
-- Version: 1.8 (SELECT on v_verdicts_ui for the Verdicts page, #76)
-- Version: 1.7 (prompt versions used by verdicts are locked; prompt_use_count(), #75)
-- Version: 1.6 (read-only cyber_sentinel_dw — long-term facts, #74)
-- Version: 1.5 (ai_settings: UPDATE(text_value) for the AI model setting, #144)
-- Version: 1.4 (Sandbox page: read-only access to cyber_sentinel_sandbox)
-- ============================================
-- Runs AFTER db_ai_pipeline.sql, as the `postgres` superuser, connected to
-- `cyber_intelligence`. Rendered by Ansible (template module, playbook
-- 04_5_ai_config_editor.yml). Fully idempotent — safe to re-run.
--
-- PURPOSE:
--   A dedicated, least-privilege login role for the AI config web UI
--   (ai-config-ui container). It is NOT the superuser and NOT the n8n app
--   role ({{ postgres_user }}): it can only read/change the data that
--   drives the n8n AI pipeline, nothing else.
--
-- WHAT THE ROLE CAN DO (everything else is denied by default):
--   cyber_sentinel_ai.ai_settings              SELECT, UPDATE(value, text_value) only
--   cyber_sentinel_ai.prompt_templates         SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.trusted_infrastructure   SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.domain_allowlist_exclusions SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.excluded_clients         SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.device_names             SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.domain_allowlist         SELECT only (Tranco rows are
--                                              owned by the weekly sync)
--   cyber_sentinel_ai.v_manual_allowlist       SELECT, INSERT, UPDATE, DELETE
--                                              (manual rows only — see below)
--   cyber_sentinel_ai.domain_allowlist_sync_log SELECT
--   cyber_sentinel_ai.config_change_log        SELECT (written by trigger)
--   cyber_sentinel_ai.pihole_block_log         SELECT (written by n8n)
--   cyber_sentinel_ai.recon_prompt_templates   SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.deep_recon               SELECT (written by n8n)
--   cyber_sentinel_ai.v_pending_recon          SELECT
--   cyber_sentinel_ai.recon_requeue()          EXECUTE (the only way the UI
--                                              removes a recon row)
--   cyber_sentinel_ai.v_vt_budget             SELECT (VirusTotal calls today)
--   cyber_sentinel_ai.api_call_log             SELECT (written by n8n and the
--                                              functions below)
--   cyber_sentinel_ai.v_api_usage_today / v_api_usage_daily / api_provider_quota /
--   api_alert_log / workflow_failure_alerts / workflow_heartbeat / host_status   SELECT
--   cyber_sentinel_ai.api_claim(), api_call_finish()  EXECUTE (simulator: the
--                                              only way the UI writes the log)
--   cyber_sentinel_ai.blocklist_entries        SELECT, INSERT, UPDATE(status,
--                                              note, expires_at, reviewed_by,
--                                              reviewed_at) — review and manual
--                                              entries; no DELETE (a rejected row
--                                              keeps the AI from proposing it again)
--   cyber_sentinel_ai.blocklist_name_patterns  SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.blocklist_prompt_templates SELECT, INSERT, UPDATE, DELETE
--   cyber_sentinel_ai.blocklist_classifications SELECT (written by n8n)
--   cyber_sentinel_ai.blocklist_publish_log    SELECT (written by n8n)
--   cyber_sentinel_ai.v_blocklist_ai_queue     SELECT
--   cyber_sentinel_ai.v_blocklist_published    SELECT
--   cyber_sentinel_ai.blocklist_render()       EXECUTE (file preview)
--   cyber_sentinel.dic_threat_levels           SELECT, UPDATE(description,
--                                              action_recommended,
--                                              is_malicious_flag) — wording feeds
--                                              [[THREAT_SCALE]] in the prompt,
--                                              the flag marks malicious levels
--   cyber_sentinel.v_threat_scale_for_agent    SELECT (prompt preview)
--   cyber_sentinel_sandbox.url_events / dns_queries / observables /
--   observable_checks / v_sessions / v_event_sessions / v_latest_checks /
--   v_pending_checks / v_urlscan_budget / ingest_state  SELECT (Sandbox page;
--                                              written by sandbox_log_processor
--                                              and n8n)
--   cyber_sentinel_dw.dim_prompt / fact_verdict / fact_dns_daily /
--   fact_api_daily / etl_log                   SELECT (long-term facts, #74)
--   cyber_sentinel_ai.v_verdicts_ui            SELECT (Verdicts page, #76)
--   cyber_sentinel_dw.verdict_review           SELECT, INSERT, UPDATE (labels, #79)
--   cyber_sentinel_ai.retro_hits               SELECT (#210)
--   cyber_sentinel_ai.egress_rules             SELECT, INSERT (own entries), UPDATE(enabled), DELETE (own entries) (#220)
--   cyber_sentinel_ai.unblock_reviews          SELECT; a proposal is decided with unblock_decide() (#197)
--   cyber_sentinel_ai.engram_*                 SELECT; a proposal is decided with engram_decide() (#236)
--   cyber_sentinel_dw.eval_*, v_eval_*         SELECT; a test is started with eval_request() (#81)
--   cyber_sentinel_ai.settings_snapshots       SELECT, INSERT (#141)
--   cyber_sentinel_ai.settings_presets         SELECT (#140)
--
--   ai_settings has no INSERT/DELETE on purpose: every key is read by
--   cyber_sentinel_ai.setting(), which RAISES on a missing key — deleting
--   a row from the UI would stop the workflow and v_pending_observables.
--   New keys come from db_ai_pipeline.sql (code change = deploy, not UI).
--
--   No INSERT/DELETE on dic_threat_levels: the 1-5 range is hard-wired in
--   compute_threat_score(), the prompt and ai_analysis_results' FK — adding
--   or removing a level is a code change, not a data change.
--   is_malicious_flag IS editable, guarded by trg_threat_levels_malicious
--   (malicious levels must be a contiguous top range, e.g. 4-5 or 3-5).
--
-- OBJECTS ADDED (additive only — no existing object is altered or dropped):
--   v_manual_allowlist          auto-updatable view: source = 'manual' rows,
--                               WITH CHECK OPTION, so the UI can never touch
--                               or create Tranco rows
--   config_change_log           who changed what, old/new row as JSONB
--   trg_config_change_log()     SECURITY DEFINER audit trigger function
--   trg_ai_settings_touch()     keeps ai_settings.updated_at current
--   trg_prompt_guard()          active prompt cannot be edited or deleted
--   trg_prompt_one_active()     deferred check: exactly one active prompt
--                               at COMMIT (activation = 2 UPDATEs in 1 tx)
--   trg_threat_levels_malicious() deferred check: malicious flags form a
--                               contiguous top range and at least the
--                               highest level is malicious
--   trg_recon_prompt_guard()    + trg_recon_prompt_one_active(): the two
--                               prompt guards above, for the Deep Recon prompt
--   trg_blocklist_prompt_guard() + trg_blocklist_prompt_one_active(): the
--                               same, for the blocklist classifier prompt
--
-- AUDIT ACTOR: the web UI runs
--     SELECT set_config('cyber_sentinel_ai.actor', '<ui user>', true)
-- at the start of every transaction. Changes made any other way (psql,
-- n8n) are logged with the database session_user instead.
-- Rows with source = 'tranco' in domain_allowlist are NOT logged — the
-- weekly sync touches thousands of them and has its own sync_log.
-- ============================================

-- ============================================
-- SECTION 1: ROLE
-- ============================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{{ ai_config_db_user }}') THEN
        CREATE ROLE "{{ ai_config_db_user }}" LOGIN PASSWORD '{{ vault_ai_config_db_password }}'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
            CONNECTION LIMIT 10;
    ELSE
        ALTER ROLE "{{ ai_config_db_user }}" WITH LOGIN PASSWORD '{{ vault_ai_config_db_password }}'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
            CONNECTION LIMIT 10;
    END IF;
END
$$;

-- Fail fast instead of hanging the UI on a lock held by a long n8n run.
ALTER ROLE "{{ ai_config_db_user }}" SET statement_timeout = '15s';
ALTER ROLE "{{ ai_config_db_user }}" SET lock_timeout = '5s';
ALTER ROLE "{{ ai_config_db_user }}" SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE "{{ ai_config_db_user }}" SET search_path = cyber_sentinel_ai, cyber_sentinel;

GRANT CONNECT ON DATABASE cyber_intelligence TO "{{ ai_config_db_user }}";
-- USAGE only — never CREATE: the role must not be able to add objects.
GRANT USAGE ON SCHEMA cyber_sentinel_ai TO "{{ ai_config_db_user }}";
GRANT USAGE ON SCHEMA cyber_sentinel    TO "{{ ai_config_db_user }}";

-- ============================================
-- SECTION 2: AUDIT LOG
-- ============================================

CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.config_change_log (
    id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    changed_at  TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP,
    actor       TEXT NOT NULL,
    db_user     TEXT NOT NULL,
    table_name  TEXT NOT NULL,
    operation   VARCHAR(10) NOT NULL,
    row_key     TEXT,
    old_data    JSONB,
    new_data    JSONB
);
CREATE INDEX IF NOT EXISTS idx_config_change_log_changed
    ON cyber_sentinel_ai.config_change_log (changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_config_change_log_table
    ON cyber_sentinel_ai.config_change_log (table_name, changed_at DESC);

-- Append-only, enforced in the database rather than by grants alone:
-- db_ai_pipeline.sql re-runs `GRANT ... ON ALL TABLES IN SCHEMA
-- cyber_sentinel_ai` to the n8n role on every deployment, which would
-- silently hand it INSERT/UPDATE/DELETE on this log again. This guard
-- holds regardless of grants: rows can only be INSERTed from inside the
-- audit trigger (trigger depth > 1), and only a superuser session can
-- UPDATE, DELETE or TRUNCATE (manual pruning stays possible).
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_config_change_log_guard()
RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = session_user) THEN
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;
    IF TG_OP = 'INSERT' AND pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'cyber_sentinel_ai.config_change_log is append-only (% denied for %)', TG_OP, session_user;
END
$$;

DROP TRIGGER IF EXISTS trg_config_change_log_guard ON cyber_sentinel_ai.config_change_log;
CREATE TRIGGER trg_config_change_log_guard
    BEFORE INSERT OR UPDATE OR DELETE ON cyber_sentinel_ai.config_change_log
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_config_change_log_guard();

DROP TRIGGER IF EXISTS trg_config_change_log_guard_truncate ON cyber_sentinel_ai.config_change_log;
CREATE TRIGGER trg_config_change_log_guard_truncate
    BEFORE TRUNCATE ON cyber_sentinel_ai.config_change_log
    FOR EACH STATEMENT EXECUTE FUNCTION cyber_sentinel_ai.trg_config_change_log_guard();

-- TG_ARGV[0] = primary-key column name, used for row_key.
-- SECURITY DEFINER (owner: postgres) so the editor role never needs
-- INSERT on the log itself — it cannot forge or delete audit rows.
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_config_change_log()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_old JSONB := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END;
    v_new JSONB := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN to_jsonb(NEW) END;
    v_actor TEXT := NULLIF(current_setting('cyber_sentinel_ai.actor', true), '');
BEGIN
    -- Weekly Tranco sync: thousands of rows, already logged in sync_log.
    IF TG_TABLE_NAME = 'domain_allowlist'
       AND COALESCE(v_new->>'source', v_old->>'source') = 'tranco' THEN
        RETURN NULL;
    END IF;

    -- Skip no-op UPDATEs (same row before and after).
    IF TG_OP = 'UPDATE' AND v_old = v_new THEN
        RETURN NULL;
    END IF;

    INSERT INTO cyber_sentinel_ai.config_change_log
        (actor, db_user, table_name, operation, row_key, old_data, new_data)
    VALUES (
        COALESCE(v_actor, session_user::text),
        session_user::text,
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        TG_OP,
        COALESCE(v_new, v_old)->>TG_ARGV[0],
        v_old,
        v_new
    );
    RETURN NULL;
END
$$;

DO $$
DECLARE
    t RECORD;
BEGIN
    FOR t IN
        SELECT * FROM (VALUES
            ('cyber_sentinel_ai', 'ai_settings',                 'key'),
            ('cyber_sentinel_ai', 'prompt_templates',            'version'),
            ('cyber_sentinel_ai', 'recon_prompt_templates',      'version'),
            ('cyber_sentinel_ai', 'blocklist_prompt_templates',  'version'),
            ('cyber_sentinel_ai', 'blocklist_name_patterns',     'pattern'),
            ('cyber_sentinel_ai', 'trusted_infrastructure',      'id'),
            ('cyber_sentinel_ai', 'domain_allowlist',            'domain'),
            ('cyber_sentinel_ai', 'domain_allowlist_exclusions', 'domain'),
            ('cyber_sentinel_ai', 'excluded_clients',            'ip'),
            ('cyber_sentinel_ai', 'device_names',                'ip'),
            ('cyber_sentinel_ai', 'egress_rules',                'host'),
            ('cyber_sentinel',    'dic_threat_levels',           'score')
        ) AS v(schema_name, table_name, pk)
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS trg_config_change_log ON %I.%I',
                       t.schema_name, t.table_name);
        EXECUTE format(
            'CREATE TRIGGER trg_config_change_log
                 AFTER INSERT OR UPDATE OR DELETE ON %I.%I
                 FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_config_change_log(%L)',
            t.schema_name, t.table_name, t.pk);
    END LOOP;
END
$$;

-- ============================================
-- SECTION 3: ai_settings — updated_at maintenance
-- ============================================
-- The editor role may only SET value, so updated_at is maintained here.

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_ai_settings_touch()
RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.value IS DISTINCT FROM OLD.value THEN
        NEW.updated_at := LOCALTIMESTAMP;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_ai_settings_touch ON cyber_sentinel_ai.ai_settings;
CREATE TRIGGER trg_ai_settings_touch
    BEFORE UPDATE ON cyber_sentinel_ai.ai_settings
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_ai_settings_touch();

-- ============================================
-- SECTION 4: prompt_templates — guards
-- ============================================
-- 1. The ACTIVE prompt is what n8n uses right now: its text cannot be
--    changed in place and it cannot be deleted. Workflow: copy -> edit the
--    draft -> activate it.
-- 2. Exactly one active prompt at COMMIT (playbook 04.3 [04.3.2.1] and
--    the workflow both depend on that). Activation therefore runs as two
--    UPDATEs in one transaction: old one off, new one on. The existing
--    partial unique index already blocks two active rows; this deferred
--    trigger blocks ZERO active rows.
-- 3. A version that produced verdicts (#75) is part of the audit trail:
--    its text cannot be edited and it cannot be deleted, active or not —
--    only `notes` stays editable. "Used" = referenced by verdict_audit /
--    deep_recon / blocklist_classifications or by the long-term facts in
--    cyber_sentinel_dw.fact_verdict (so a version stays locked after a
--    verdict reset or the 3-month retention).

-- How many rows used a prompt version. SECURITY DEFINER: the editor role
-- has no SELECT on the verdict tables; it only learns a count.
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.prompt_use_count(p_family TEXT, p_version TEXT)
RETURNS BIGINT
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_n  BIGINT := 0;
    v_dw BIGINT := 0;
BEGIN
    IF p_family = 'main' THEN
        SELECT count(*) INTO v_n FROM cyber_sentinel_ai.verdict_audit WHERE prompt_version = p_version;
        IF to_regclass('cyber_sentinel_dw.fact_verdict') IS NOT NULL THEN
            EXECUTE 'SELECT count(*) FROM cyber_sentinel_dw.fact_verdict f
                      WHERE f.prompt_version = $1
                        AND NOT EXISTS (SELECT 1 FROM cyber_sentinel_ai.verdict_audit va
                                         WHERE va.analysis_result_id = f.analysis_result_id)'
               INTO v_dw USING p_version;
        END IF;
    ELSIF p_family = 'recon' THEN
        SELECT count(*) INTO v_n FROM cyber_sentinel_ai.deep_recon WHERE prompt_version = p_version;
        IF to_regclass('cyber_sentinel_dw.fact_verdict') IS NOT NULL THEN
            EXECUTE 'SELECT count(*) FROM cyber_sentinel_dw.fact_verdict f
                      WHERE f.recon_prompt_version = $1
                        AND NOT EXISTS (SELECT 1 FROM cyber_sentinel_ai.deep_recon d
                                         WHERE d.analysis_result_id = f.analysis_result_id)'
               INTO v_dw USING p_version;
        END IF;
    ELSIF p_family = 'blocklist' THEN
        IF to_regclass('cyber_sentinel_ai.blocklist_classifications') IS NOT NULL THEN
            EXECUTE 'SELECT count(*) FROM cyber_sentinel_ai.blocklist_classifications WHERE prompt_version = $1'
               INTO v_n USING p_version;
        END IF;
    ELSE
        RAISE EXCEPTION 'prompt_use_count: unknown family %', p_family;
    END IF;
    RETURN v_n + v_dw;
END
$$;

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_prompt_guard()
RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_used BIGINT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_active THEN
            RAISE EXCEPTION 'Prompt version % is active and cannot be deleted - activate another version first', OLD.version;
        END IF;
        v_used := cyber_sentinel_ai.prompt_use_count('main', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Prompt version % was used by % verdict(s) and cannot be deleted - it is part of the audit trail', OLD.version, v_used;
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.is_active AND NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        RAISE EXCEPTION 'Prompt version % is active - its text cannot be edited; create a new version instead', OLD.version;
    END IF;
    IF NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        v_used := cyber_sentinel_ai.prompt_use_count('main', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Prompt version % was used by % verdict(s) - its text is locked; copy it to a new version', OLD.version, v_used;
        END IF;
    END IF;
    IF NEW.version IS DISTINCT FROM OLD.version THEN
        RAISE EXCEPTION 'Prompt version names cannot be renamed (verdict_audit.prompt_version references them)';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_prompt_guard ON cyber_sentinel_ai.prompt_templates;
CREATE TRIGGER trg_prompt_guard
    BEFORE UPDATE OR DELETE ON cyber_sentinel_ai.prompt_templates
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_prompt_guard();

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_prompt_one_active()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_active INT;
BEGIN
    SELECT count(*) INTO v_active
    FROM cyber_sentinel_ai.prompt_templates
    WHERE is_active;

    IF v_active <> 1 THEN
        RAISE EXCEPTION 'Exactly one prompt version must be active (found %)', v_active;
    END IF;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS trg_prompt_one_active ON cyber_sentinel_ai.prompt_templates;
CREATE CONSTRAINT TRIGGER trg_prompt_one_active
    AFTER INSERT OR UPDATE OR DELETE ON cyber_sentinel_ai.prompt_templates
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_prompt_one_active();

-- ============================================
-- SECTION 4b: dic_threat_levels — malicious flag guard
-- ============================================
-- is_malicious_flag decides which threat levels count as malicious (the
-- agent's threat scale, the main workflow). Read at query time, so a
-- change is retroactive for all historical verdicts.
-- Guard: the flags must form one contiguous top range (score >= N), and
-- the highest score must be malicious. "3 malicious but 4 not" would
-- count a weaker verdict as worse than a stronger one.
-- Deferred, so one transaction can flip several rows.

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_threat_levels_malicious()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_min_malicious INT;
    v_bad INT;
BEGIN
    SELECT min(score) INTO v_min_malicious
    FROM cyber_sentinel.dic_threat_levels WHERE is_malicious_flag;

    IF v_min_malicious IS NULL THEN
        RAISE EXCEPTION 'At least the highest threat level must be marked malicious';
    END IF;

    SELECT count(*) INTO v_bad
    FROM cyber_sentinel.dic_threat_levels
    WHERE score >= v_min_malicious AND NOT is_malicious_flag;

    IF v_bad > 0 THEN
        RAISE EXCEPTION 'Malicious levels must be a contiguous top range (every level from % upwards)', v_min_malicious;
    END IF;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS trg_threat_levels_malicious ON cyber_sentinel.dic_threat_levels;
CREATE CONSTRAINT TRIGGER trg_threat_levels_malicious
    AFTER UPDATE OF is_malicious_flag ON cyber_sentinel.dic_threat_levels
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_threat_levels_malicious();

-- ============================================
-- SECTION 4c: recon_prompt_templates — guards
-- ============================================
-- Same rules as Section 4, for the Deep Recon analyst's prompt: the active
-- version cannot be edited or deleted, versions cannot be renamed
-- (deep_recon.prompt_version references them), exactly one is active.

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_recon_prompt_guard()
RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_used BIGINT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_active THEN
            RAISE EXCEPTION 'Recon prompt version % is active and cannot be deleted - activate another version first', OLD.version;
        END IF;
        v_used := cyber_sentinel_ai.prompt_use_count('recon', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Recon prompt version % was used by % verdict(s) and cannot be deleted - it is part of the audit trail', OLD.version, v_used;
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.is_active AND NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        RAISE EXCEPTION 'Recon prompt version % is active - its text cannot be edited; create a new version instead', OLD.version;
    END IF;
    IF NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        v_used := cyber_sentinel_ai.prompt_use_count('recon', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Recon prompt version % was used by % verdict(s) - its text is locked; copy it to a new version', OLD.version, v_used;
        END IF;
    END IF;
    IF NEW.version IS DISTINCT FROM OLD.version THEN
        RAISE EXCEPTION 'Recon prompt versions cannot be renamed (deep_recon.prompt_version references them)';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_recon_prompt_guard ON cyber_sentinel_ai.recon_prompt_templates;
CREATE TRIGGER trg_recon_prompt_guard
    BEFORE UPDATE OR DELETE ON cyber_sentinel_ai.recon_prompt_templates
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_recon_prompt_guard();

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_recon_prompt_one_active()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_active INT;
BEGIN
    SELECT count(*) INTO v_active
    FROM cyber_sentinel_ai.recon_prompt_templates
    WHERE is_active;

    IF v_active <> 1 THEN
        RAISE EXCEPTION 'Exactly one recon prompt version must be active (found %)', v_active;
    END IF;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS trg_recon_prompt_one_active ON cyber_sentinel_ai.recon_prompt_templates;
CREATE CONSTRAINT TRIGGER trg_recon_prompt_one_active
    AFTER INSERT OR UPDATE OR DELETE ON cyber_sentinel_ai.recon_prompt_templates
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_recon_prompt_one_active();

-- ============================================
-- SECTION 4d: blocklist_prompt_templates — guards
-- ============================================
-- Same rules as Section 4, for the blocklist classifier prompt
-- (blocklist_classifications.prompt_version references the versions).

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_blocklist_prompt_guard()
RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_used BIGINT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_active THEN
            RAISE EXCEPTION 'Blocklist prompt version % is active and cannot be deleted - activate another version first', OLD.version;
        END IF;
        v_used := cyber_sentinel_ai.prompt_use_count('blocklist', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Blocklist prompt version % was used by % verdict(s) and cannot be deleted - it is part of the audit trail', OLD.version, v_used;
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.is_active AND NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        RAISE EXCEPTION 'Blocklist prompt version % is active - its text cannot be edited; create a new version instead', OLD.version;
    END IF;
    IF NEW.system_prompt IS DISTINCT FROM OLD.system_prompt THEN
        v_used := cyber_sentinel_ai.prompt_use_count('blocklist', OLD.version);
        IF v_used > 0 THEN
            RAISE EXCEPTION 'Blocklist prompt version % was used by % verdict(s) - its text is locked; copy it to a new version', OLD.version, v_used;
        END IF;
    END IF;
    IF NEW.version IS DISTINCT FROM OLD.version THEN
        RAISE EXCEPTION 'Blocklist prompt versions cannot be renamed (blocklist_classifications.prompt_version references them)';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_blocklist_prompt_guard ON cyber_sentinel_ai.blocklist_prompt_templates;
CREATE TRIGGER trg_blocklist_prompt_guard
    BEFORE UPDATE OR DELETE ON cyber_sentinel_ai.blocklist_prompt_templates
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_blocklist_prompt_guard();

CREATE OR REPLACE FUNCTION cyber_sentinel_ai.trg_blocklist_prompt_one_active()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_active INT;
BEGIN
    SELECT count(*) INTO v_active
    FROM cyber_sentinel_ai.blocklist_prompt_templates
    WHERE is_active;

    IF v_active <> 1 THEN
        RAISE EXCEPTION 'Exactly one blocklist prompt version must be active (found %)', v_active;
    END IF;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS trg_blocklist_prompt_one_active ON cyber_sentinel_ai.blocklist_prompt_templates;
CREATE CONSTRAINT TRIGGER trg_blocklist_prompt_one_active
    AFTER INSERT OR UPDATE OR DELETE ON cyber_sentinel_ai.blocklist_prompt_templates
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cyber_sentinel_ai.trg_blocklist_prompt_one_active();

-- ============================================
-- SECTION 5: MANUAL ALLOW-LIST VIEW
-- ============================================
-- Simple single-table view => automatically updatable. DML on it runs with
-- the VIEW OWNER's privileges on the base table, so the editor role needs
-- no DML grant on domain_allowlist itself. WITH CHECK OPTION rejects any
-- INSERT/UPDATE whose result would not be source = 'manual'; UPDATE and
-- DELETE can only ever reach rows the view shows. The base table's CHECK
-- constraints (lower-case, contains a dot) still apply.

CREATE OR REPLACE VIEW cyber_sentinel_ai.v_manual_allowlist AS
SELECT domain, source, rank, is_active, note, first_added, updated_at, removed_at
FROM cyber_sentinel_ai.domain_allowlist
WHERE source = 'manual'
WITH CASCADED CHECK OPTION;

-- ============================================
-- SECTION 5b: SETTINGS SNAPSHOTS AND PRESETS (#141, #140)
-- ============================================
-- A snapshot is the whole ai_settings set at one moment, with a note. The UI
-- adds and reads them; restoring one is an ordinary save of ai_settings, so it
-- goes through the same checks and into config_change_log.
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.settings_snapshots (
    id         INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    created_at TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP,
    created_by TEXT      NOT NULL,
    note       TEXT      NOT NULL,
    settings   JSONB     NOT NULL
);

-- Presets are code: every deployment writes them again. A preset names only
-- the settings it changes.
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.settings_presets (
    name        VARCHAR(30) PRIMARY KEY,
    sort        INT  NOT NULL,
    title       TEXT NOT NULL,
    description TEXT NOT NULL,
    settings    JSONB NOT NULL
);
INSERT INTO cyber_sentinel_ai.settings_presets (name, sort, title, description, settings) VALUES
    ('vt_saver', 1, 'VirusTotal budget saver',
     'Fewer VirusTotal and Gemini calls: a domain is checked again after a month, and only clear cases reach the AI, the e-mail and Pi-hole.',
     '{"vt_low_max": 3, "vt_medium_max": 9, "vt_gate_min_malicious": 5, "cache_ttl_days": 30, "vt_reserve_per_hour": 10, "email_min_score": 4, "pihole_block_min_vt_malicious": 7, "pihole_block_min_score": 4}'),
    ('balanced', 2, 'Balanced',
     'Every domain above the LOW level gets a verdict from the AI. E-mail and Pi-hole start at score 3.',
     '{"vt_low_max": 3, "vt_medium_max": 9, "vt_gate_min_malicious": 4, "cache_ttl_days": 7, "vt_reserve_per_hour": 5, "email_min_score": 3, "pihole_block_min_vt_malicious": 5, "pihole_block_min_score": 3}'),
    ('vigilant', 3, 'Vigilant',
     'Reacts early: three detections are enough for the AI and for a block, score 2 sends an e-mail. More calls and more false alarms.',
     '{"vt_low_max": 2, "vt_medium_max": 4, "vt_gate_min_malicious": 3, "cache_ttl_days": 3, "vt_reserve_per_hour": 2, "email_min_score": 2, "pihole_block_min_vt_malicious": 3, "pihole_block_min_score": 3}')
ON CONFLICT (name) DO UPDATE SET sort = EXCLUDED.sort, title = EXCLUDED.title,
    description = EXCLUDED.description, settings = EXCLUDED.settings;

-- ============================================
-- SECTION 5c: WHAT NEW SETTINGS WOULD CHANGE (#142)
-- ============================================
-- Scores the last p_limit checked observables twice with the scoring rules:
-- with the saved settings and with the proposed ones. Nothing is asked outside
-- and nothing is stored: the proposed values exist only inside the inner block,
-- which always ends with an exception and is rolled back.
-- The AI is not asked either, so e-mails and blocks follow the rule score.
CREATE OR REPLACE FUNCTION cyber_sentinel_ai.settings_impact(p_proposed JSONB, p_limit INT DEFAULT 1000)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_rows   JSONB;
    v_old    JSONB;
    v_new    JSONB;
    v_ids    INT[];
    v_from   TIMESTAMP;
    v_to     TIMESTAMP;
    v_result JSONB;
    q CONSTANT TEXT := $q$
        WITH s AS (
            SELECT cyber_sentinel_ai.setting('vt_gate_min_malicious') AS gate, cyber_sentinel_ai.setting('ai_enabled') = 1 AS ai,
                   cyber_sentinel_ai.setting('email_min_score') AS mail, cyber_sentinel_ai.setting('pihole_block_enabled') = 1 AS ph,
                   cyber_sentinel_ai.setting('pihole_block_min_vt_malicious') AS ph_vt, cyber_sentinel_ai.setting('pihole_block_min_score') AS ph_score
        ), r AS (
            SELECT va.analysis_result_id AS id, va.fqdn, COALESCE(va.vt_malicious, 0) AS mal,
                   cyber_sentinel_ai.compute_threat_score(cyber_sentinel_ai.score_features(va.fqdn,
                       -- below the gate the other sources are never asked
                       CASE WHEN g.deep THEN va.evidence
                            ELSE jsonb_build_object('virustotal', (va.evidence->'virustotal') - 'domain') END, va.analyzed_at)) AS rule, g.deep,
                   va.evidence#>>'{threatfox,status}' AS tf
              FROM cyber_sentinel_ai.verdict_audit va, s,
                   LATERAL (SELECT COALESCE(va.vt_malicious, 0) >= s.gate OR COALESCE(va.evidence#>>'{lists,level}', 'none') <> 'none' AS deep) g
             WHERE va.analysis_result_id = ANY ($1)
        )
        SELECT jsonb_object_agg(r.id, jsonb_build_object('fqdn', r.fqdn, 'mal', r.mal, 'score', (r.rule->>'rule_score')::int,
                   'ai', s.ai AND r.deep, 'deep', r.deep, 'unknown', r.deep AND r.tf = 'not_checked',
                   'mail', r.deep AND (r.rule->>'rule_score')::int >= s.mail,
                   'block', s.ph AND (r.rule->>'rule_score')::int >= s.ph_score
                            AND ((r.mal >= s.ph_vt AND NOT (r.rule->>'trusted_infrastructure')::boolean) OR (r.rule->>'list_block')::boolean)))
          FROM r, s $q$;
BEGIN
    IF p_limit NOT BETWEEN 1 AND 5000 THEN
        RAISE EXCEPTION 'settings_impact: 1 to 5000 observables';
    END IF;
    SELECT array_agg(x.id), min(x.at), max(x.at) INTO v_ids, v_from, v_to
      FROM (SELECT analysis_result_id AS id, analyzed_at AS at FROM cyber_sentinel_ai.verdict_audit
             WHERE evidence IS NOT NULL ORDER BY analyzed_at DESC LIMIT p_limit) x;
    IF v_ids IS NULL THEN
        RETURN jsonb_build_object('observables', 0);
    END IF;
    EXECUTE q INTO v_old USING v_ids;
    BEGIN
        UPDATE cyber_sentinel_ai.ai_settings a SET value = (p.value#>>'{}')::numeric
          FROM jsonb_each(p_proposed) p WHERE p.key = a.key AND a.text_value IS NULL AND jsonb_typeof(p.value) = 'number';
        EXECUTE q INTO v_new USING v_ids;
        RAISE EXCEPTION USING ERRCODE = 'CS142';
    EXCEPTION WHEN SQLSTATE 'CS142' THEN
        NULL;   -- the proposed values are gone, v_new stays
    END;
    WITH d AS (
        SELECT o.key::int AS id, o.value AS o, v_new->o.key AS n FROM jsonb_each(v_old) o
    ), changed AS (
        SELECT * FROM d WHERE (o->'score') <> (n->'score')
    )
    SELECT jsonb_build_object(
        'observables', (SELECT count(*) FROM d), 'from', v_from, 'to', v_to,
        'days', GREATEST(round(extract(epoch FROM v_to - v_from)::numeric / 86400, 1), 1),
        'changed', (SELECT count(*) FROM changed),
        'higher', (SELECT count(*) FROM changed WHERE (n->>'score')::int > (o->>'score')::int),
        'lower', (SELECT count(*) FROM changed WHERE (n->>'score')::int < (o->>'score')::int),
        'levels', (SELECT jsonb_agg(jsonb_build_object('score', g, 'old', (SELECT count(*) FROM d WHERE (o->>'score')::int = g),
                                                       'new', (SELECT count(*) FROM d WHERE (n->>'score')::int = g)) ORDER BY g)
                     FROM generate_series(1, 5) g),
        'ai',    (SELECT jsonb_build_object('old', count(*) FILTER (WHERE (o->>'ai')::boolean),    'new', count(*) FILTER (WHERE (n->>'ai')::boolean)) FROM d),
        'deep',  (SELECT jsonb_build_object('old', count(*) FILTER (WHERE (o->>'deep')::boolean),  'new', count(*) FILTER (WHERE (n->>'deep')::boolean)) FROM d),
        'mail',  (SELECT jsonb_build_object('old', count(*) FILTER (WHERE (o->>'mail')::boolean),  'new', count(*) FILTER (WHERE (n->>'mail')::boolean)) FROM d),
        'block', (SELECT jsonb_build_object('old', count(*) FILTER (WHERE (o->>'block')::boolean), 'new', count(*) FILTER (WHERE (n->>'block')::boolean)) FROM d),
        'unknown', (SELECT count(*) FROM d WHERE (n->>'unknown')::boolean),
        'examples', (SELECT COALESCE(jsonb_agg(x), '[]') FROM (
            SELECT n->>'fqdn' AS fqdn, (o->>'mal')::int AS detections, (o->>'score')::int AS old, (n->>'score')::int AS new
              FROM changed ORDER BY abs((n->>'score')::int - (o->>'score')::int) DESC, (n->>'score')::int DESC, id DESC LIMIT 10) x))
      INTO v_result;
    RETURN v_result;
END
$$;
REVOKE EXECUTE ON FUNCTION cyber_sentinel_ai.settings_impact(JSONB, INT) FROM PUBLIC;

-- ============================================
-- SECTION 6: GRANTS
-- ============================================
-- Explicit per object. Nothing is granted on ALL TABLES and no default
-- privileges are set for this role, so tables added to either schema
-- later stay invisible to it until granted here on purpose.

GRANT SELECT                  ON cyber_sentinel_ai.ai_settings                 TO "{{ ai_config_db_user }}";
GRANT UPDATE (value, text_value) ON cyber_sentinel_ai.ai_settings              TO "{{ ai_config_db_user }}";

GRANT SELECT, INSERT ON cyber_sentinel_ai.settings_snapshots                   TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.settings_presets                             TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.prompt_templates            TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.trusted_infrastructure      TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.domain_allowlist_exclusions TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.v_manual_allowlist          TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.excluded_clients            TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.device_names                TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.verdict_devices(INT)                      TO "{{ ai_config_db_user }}";

GRANT SELECT ON cyber_sentinel_ai.domain_allowlist          TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.domain_allowlist_sync_log TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.config_change_log         TO "{{ ai_config_db_user }}";
-- Read-only view of what the workflow auto-blocked in Pi-hole (Settings page).
GRANT SELECT ON cyber_sentinel_ai.pihole_block_log          TO "{{ ai_config_db_user }}";

-- Deep recon page: results and queue read-only, prompt versions editable,
-- rows removed only through recon_requeue() (SECURITY DEFINER).
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.recon_prompt_templates TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.deep_recon      TO "{{ ai_config_db_user }}";
-- Verdicts page (#76): read-only, through the view only — no privilege on
-- verdict_audit / ai_analysis_results themselves.
GRANT SELECT ON cyber_sentinel_ai.v_verdicts_ui   TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_pending_recon TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.recon_requeue(BIGINT) TO "{{ ai_config_db_user }}";
-- VirusTotal budget status (Settings, step 2).
GRANT SELECT ON cyber_sentinel_ai.v_vt_budget TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.api_call_log            TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_api_usage_today       TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_api_usage_daily       TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.api_provider_quota      TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.api_alert_log           TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.workflow_failure_alerts TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.workflow_heartbeat      TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.host_status             TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.api_claim(TEXT, TEXT, TEXT) TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.api_call_finish(BIGINT, TEXT, TEXT, TEXT, INT, TEXT, TEXT, TEXT)
    TO "{{ ai_config_db_user }}";

-- Blocklists page: review candidates and add manual entries (no DELETE —
-- rejected rows stay so the AI does not propose them again). Entries are
-- not in the audit log (n8n adds hundreds a day); reviewed_by/_at record
-- the decision on the row itself. Edit name
-- patterns and classifier prompt versions, read what n8n wrote.
GRANT SELECT, INSERT ON cyber_sentinel_ai.blocklist_entries TO "{{ ai_config_db_user }}";
GRANT UPDATE (status, note, expires_at, reviewed_by, reviewed_at)
             ON cyber_sentinel_ai.blocklist_entries TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.blocklist_name_patterns    TO "{{ ai_config_db_user }}";
GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_sentinel_ai.blocklist_prompt_templates TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.blocklist_classifications TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.blocklist_publish_log     TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_blocklist_ai_queue      TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_blocklist_published     TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.blocklist_render() TO "{{ ai_config_db_user }}";

GRANT SELECT                                   ON cyber_sentinel.dic_threat_levels        TO "{{ ai_config_db_user }}";
GRANT UPDATE (description, action_recommended, is_malicious_flag) ON cyber_sentinel.dic_threat_levels TO "{{ ai_config_db_user }}";
GRANT SELECT                                   ON cyber_sentinel.v_threat_scale_for_agent TO "{{ ai_config_db_user }}";

-- Browser sandbox (db_sandbox.sql, playbook 04.3): read-only Sandbox page.
GRANT USAGE ON SCHEMA cyber_sentinel_sandbox TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_sandbox.url_events, cyber_sentinel_sandbox.dns_queries,
                cyber_sentinel_sandbox.observables, cyber_sentinel_sandbox.observable_checks,
                cyber_sentinel_sandbox.ingest_state, cyber_sentinel_sandbox.v_sessions,
                cyber_sentinel_sandbox.v_event_sessions, cyber_sentinel_sandbox.v_latest_checks,
                cyber_sentinel_sandbox.v_pending_checks, cyber_sentinel_sandbox.v_urlscan_budget
    TO "{{ ai_config_db_user }}";
-- Ad-hoc link scan (#171): read the results; a new request only through
-- adhoc_scan_request() (daily limit, reduced links only) — no INSERT.
GRANT SELECT ON cyber_sentinel_sandbox.adhoc_scans TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_sandbox.adhoc_scan_request(TEXT, TEXT[], BOOLEAN, TEXT) TO "{{ ai_config_db_user }}";

-- Long-term facts (db_dw.sql, playbook 04.3, #74): read-only, for the
-- Verdicts page and long-range stats. Counts only for DNS — the role still
-- has no access to cyber_sentinel.dns_queries. The load functions stay
-- postgres-only (EXECUTE revoked from PUBLIC in db_dw.sql).
GRANT USAGE ON SCHEMA cyber_sentinel_dw TO "{{ ai_config_db_user }}";
-- Used-version lock (#75): the UI shows "used by N verdicts" from this count.
REVOKE EXECUTE ON FUNCTION cyber_sentinel_ai.prompt_use_count(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.prompt_use_count(TEXT, TEXT) TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_dw.dim_prompt, cyber_sentinel_dw.fact_verdict,
                cyber_sentinel_dw.fact_dns_daily, cyber_sentinel_dw.fact_api_daily,
                cyber_sentinel_dw.etl_log
    TO "{{ ai_config_db_user }}";
-- Gemini usage per prompt version (#143): days from the table, today from the
-- call log. Prompt tests (#80, #81): read the results, start and stop a test.
GRANT SELECT ON cyber_sentinel_ai.retro_hits TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.unblock_reviews TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.unblock_decide(BIGINT, BOOLEAN, TEXT) TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.engram_findings, cyber_sentinel_ai.engram_reports, cyber_sentinel_ai.engram_proposals TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.engram_decide(BIGINT, BOOLEAN, TEXT) TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_ai.egress_log, cyber_sentinel_ai.v_egress_compare TO "{{ ai_config_db_user }}";
-- What n8n may reach (#220): add own entries, switch any entry, delete own ones
-- (trg_egress_rules_guard). built_in cannot be set, a rule cannot be changed.
GRANT SELECT, DELETE ON cyber_sentinel_ai.egress_rules TO "{{ ai_config_db_user }}";
GRANT INSERT (host, methods, paths, purpose), UPDATE (enabled) ON cyber_sentinel_ai.egress_rules TO "{{ ai_config_db_user }}";
GRANT SELECT ON cyber_sentinel_dw.fact_llm_daily, cyber_sentinel_dw.eval_cases, cyber_sentinel_dw.eval_batches, cyber_sentinel_dw.eval_runs,
                cyber_sentinel_dw.v_eval_results, cyber_sentinel_dw.v_eval_summary TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_dw.eval_request(TEXT[], INT, TEXT), cyber_sentinel_dw.eval_cancel(INT) TO "{{ ai_config_db_user }}";
GRANT EXECUTE ON FUNCTION cyber_sentinel_ai.settings_impact(JSONB, INT) TO "{{ ai_config_db_user }}";
-- Labels of the verdict review (#79): add and correct, never delete.
GRANT SELECT, INSERT, UPDATE ON cyber_sentinel_dw.verdict_review TO "{{ ai_config_db_user }}";

-- The n8n app role keeps full access to the AI schema (default privileges
-- in db_ai_pipeline.sql); grant it the new objects explicitly as well, in
-- case this file runs on a database where default privileges were altered.
GRANT SELECT ON cyber_sentinel_ai.config_change_log  TO "{{ postgres_user }}";
GRANT SELECT ON cyber_sentinel_ai.v_manual_allowlist TO "{{ postgres_user }}";

-- The schema's default privileges (db_ai_pipeline.sql, Section 1) hand the
-- n8n role INSERT/UPDATE/DELETE on every new table — including this log.
-- The audit trail must be append-only via the trigger, so take those back.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON cyber_sentinel_ai.config_change_log FROM "{{ postgres_user }}";

-- Functions used read-only by the UI (simulator, allow-list check) run with
-- the caller's privileges and are EXECUTE-able by PUBLIC by default; they
-- only read tables granted above.

-- ============================================
-- VERIFICATION (run manually)
-- ============================================
-- \dp cyber_sentinel_ai.*
-- SELECT * FROM cyber_sentinel_ai.config_change_log ORDER BY changed_at DESC LIMIT 20;
-- As the editor role, all of these must FAIL:
--   DELETE FROM cyber_sentinel_ai.ai_settings WHERE key = 'cache_ttl_days';
--   UPDATE cyber_sentinel_ai.ai_settings SET description = 'x';
--   UPDATE cyber_sentinel_ai.domain_allowlist SET is_active = false;
--   INSERT INTO cyber_sentinel_ai.v_manual_allowlist (domain, source) VALUES ('x.com', 'tranco');
--   SELECT * FROM cyber_sentinel.dns_queries LIMIT 1;
-- ============================================
