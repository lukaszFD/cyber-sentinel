-- ============================================================
-- Prompt evaluation 2/2 — Deep Recon as a second opinion (#152)
-- ============================================================
-- Read-only. Deep Recon looks at a verdict again with more evidence
-- (registration, certificates, the page itself). Where it contradicts the
-- main AI verdict, the main prompt is worth a look.
--   psql -X -f .db/eval_recon_vs_ai.sql
-- ============================================================
\pset null '-'

\echo '== Per prompt version of the main verdict: what Deep Recon said'
SELECT prompt_version,
       count(*)                                                              AS verdicts,
       count(recon_finished_at)                                              AS with_recon,
       count(*) FILTER (WHERE recon_supports_verdict = 'confirms')           AS confirms,
       count(*) FILTER (WHERE recon_supports_verdict = 'contradicts')        AS contradicts,
       count(*) FILTER (WHERE recon_supports_verdict = 'inconclusive')       AS inconclusive,
       round(100.0 * count(*) FILTER (WHERE recon_supports_verdict = 'contradicts')
             / NULLIF(count(*) FILTER (WHERE recon_supports_verdict IN ('confirms', 'contradicts')), 0), 1) AS contradicts_pct,
       round(avg(recon_proposed_score - final_score), 1)                     AS avg_score_difference
FROM cyber_sentinel_dw.fact_verdict
WHERE prompt_version IS NOT NULL
GROUP BY prompt_version
ORDER BY min(day);

\echo '== The verdicts Deep Recon contradicts'
SELECT day, fqdn, prompt_version, rule_score, final_score, recon_proposed_score, recon_confidence, recon_prompt_version
FROM cyber_sentinel_dw.fact_verdict
WHERE recon_supports_verdict = 'contradicts'
ORDER BY day DESC, abs(recon_proposed_score - final_score) DESC NULLS LAST;
