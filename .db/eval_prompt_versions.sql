-- ============================================================
-- Prompt evaluation 1/2 — verdicts per prompt version (#152)
-- ============================================================
-- Read-only. Source: cyber_sentinel_dw.fact_verdict (kept for good), so
-- today's verdicts are missing until the nightly load.
--   psql -X -f .db/eval_prompt_versions.sql
--
-- ai_status: ok = the AI answered, skipped = below the VirusTotal gate (no
-- prompt version, not counted here), anything else = an AI error.
-- ============================================================
\pset null '-'

\echo '== Per prompt version: errors, how often and how far the AI moved the rule score'
SELECT prompt_version,
       min(day) AS first_day, max(day) AS last_day,
       count(*)                                                          AS verdicts,
       count(*) FILTER (WHERE ai_status <> 'ok')                         AS ai_errors,
       round(100.0 * count(*) FILTER (WHERE ai_status <> 'ok') / count(*), 1) AS error_pct,
       count(*) FILTER (WHERE final_score > rule_score)                  AS raised,
       count(*) FILTER (WHERE final_score < rule_score)                  AS lowered,
       count(*) FILTER (WHERE final_score = rule_score)                  AS unchanged,
       round(avg(final_score - rule_score), 1)                           AS avg_change
FROM cyber_sentinel_dw.fact_verdict
WHERE prompt_version IS NOT NULL OR ai_status NOT IN ('ok', 'skipped')
GROUP BY prompt_version
ORDER BY first_day;

\echo '== Final score distribution per prompt version (scale 1-10)'
SELECT prompt_version,
       count(*) FILTER (WHERE final_score <= 2)              AS "1-2",
       count(*) FILTER (WHERE final_score BETWEEN 3 AND 4)   AS "3-4",
       count(*) FILTER (WHERE final_score BETWEEN 5 AND 6)   AS "5-6",
       count(*) FILTER (WHERE final_score BETWEEN 7 AND 8)   AS "7-8",
       count(*) FILTER (WHERE final_score >= 9)              AS "9-10"
FROM cyber_sentinel_dw.fact_verdict
WHERE prompt_version IS NOT NULL
GROUP BY prompt_version
ORDER BY min(day);

\echo '== Verdicts per day and ai_status, last 14 loaded days'
SELECT day, COALESCE(prompt_version, '-') AS prompt_version, ai_status, count(*) AS verdicts
FROM cyber_sentinel_dw.fact_verdict
WHERE day > (SELECT max(day) - 14 FROM cyber_sentinel_dw.fact_verdict)
GROUP BY 1, 2, 3
ORDER BY 1 DESC, 2, 3;
