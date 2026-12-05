# Cyber Sentinel — zarządzanie promptami i ewaluacja

Notatka koncepcyjna (grudzień 2026). Dotyczy promptów AI Agenta w workflow
„Automated Domain & IP Reputation Guard” (`cyber_sentinel_ai.prompt_templates`)
i Deep Recon (`cyber_sentinel_ai.recon_prompt_templates`). Nic z tego nie jest
jeszcze wdrożone — to plan i gotowe zapytania.

---

## 1. Jak dziś powstaje wywołanie LLM

Model dostaje dwie osobne wiadomości:

| Wiadomość | Źródło | Zawartość |
|---|---|---|
| **system message** | aktywny wiersz `prompt_templates` | instrukcje: rola, zasady, skala (`[[THREAT_SCALE]]`, `[[MAX_DEVIATION]]`) |
| **user message** | węzeł `Build AI prompt` | JSON: `observable`, `evidence.virustotal / threatfox / urlhaus / urlscan / shodan`, `rule_engine` |

Dane z VirusTotal nie są wklejane do szablonu. Węzeł `Data reduction - VirusTotal`
redukuje surową odpowiedź do obiektu `record.vt` (liczniki, `flagged_by` do 25
silników, AS, kraj, tagi, reputacja), a `Build AI prompt` dokłada go jako
`evidence.virustotal`. Surowy payload idzie tylko do `threat_data_raw`.

---

## 2. Dobre praktyki zarządzania promptami

### Co już jest zrobione dobrze

- **Prompt w bazie, nie w workflow** — edycja w ai-config-ui bez dotykania n8n.
- **Wersjonowanie** — `version`, `notes`, dokładnie jedna aktywna wersja (indeks + deferred trigger).
- **Aktywnej wersji nie da się edytować ani usunąć** — tylko kopia → edycja szkicu → aktywacja.
- **Instrukcje oddzielone od danych** — dane tylko w user message; prompt mówi wprost, że evidence to niezaufane dane.
- **Walidacja placeholderów** — workflow przerywa się, gdy zostanie `[[...]]`.
- **Structured output** + walidacja w `Parse AI Agent output`, fallback do werdyktu regułowego (`ai_status = 'failed'`).
- **Twarde ograniczenie AI** — `final_score` obcinany do `rule_score ± ai_max_deviation`.
- **Atrybucja** — `prompt_version` i `ai_model` zapisane przy każdym werdykcie w `verdict_audit`.

### Obserwacje (do decyzji, nic nie zmienione)

1. **Nieaktywną wersję, która była już używana, da się edytować.** Guard blokuje tylko
   wersję aktywną. Jeśli wersja 1.1 działała tydzień, potem została wyłączona i
   poprawiona, to werdykty z `prompt_version = '1.1'` wskazują na inny tekst niż ten,
   który je wyprodukował — ewaluacja staje się niewiarygodna.
   Propozycja: blokować edycję wersji, które występują w `verdict_audit` / `deep_recon`,
   albo zapisywać przy werdykcie hash promptu (`prompt_sha256`).
2. **`AI_MODEL` w `Parse AI Agent output` jest stałą** zsynchronizowaną ręcznie z węzłem
   `Google Gemini Chat Model`. Zmiana modelu bez zmiany stałej da błędną atrybucję
   w audycie.
3. **Nie jest zapisywany `proposed_score` sprzed obcięcia** — nie wiadomo, jak często
   model chciał wyjść poza `ai_max_deviation`.
4. **Brak tokenów, latencji i liczby requestów per wersja.** `api_call_log` ma wpisy
   `provider = 'gemini'`, ale bez `prompt_version`. Jeden werdykt to do 5 iteracji
   agenta + narzędzie `historical_verdicts` (embedding), więc „werdykt” ≠ „request”.

### Zasady pracy z promptami

- **Jedna zmiana na wersję.** Wtedy wiadomo, co poprawiło lub popsuło wynik.
- **`notes` jako changelog** — co zmieniono i jaką hipotezę to testuje.
- **Wersja = niezmienny artefakt** po pierwszym użyciu (patrz obserwacja 1).
- **Model, temperatura i schemat wyjścia są częścią „wersji”.** Zmiana modelu przy tym
  samym promptcie to też nowy eksperyment — porównuj tylko przy stałym modelu.
- **Przed aktywacją — replay na zbiorze testowym** (sekcja 3.3), nie test na produkcji.
- **Rollback = aktywacja poprzedniej wersji** — już działa dzięki wersjonowaniu.
- **Nazwy pól w prompcie zgodne z JSON-em** z `Build AI prompt` (np. `evidence.virustotal.malicious`).
  Zmiana redukcji danych = przegląd promptu (prompt opisuje pola, których model ma szukać).

### Langfuse — decyzja: na razie nie

- Self-hosting v3/v4 wymaga Web + Worker + Postgres + Redis + ClickHouse + S3;
  minimalne wymagania to ok. 21 GiB RAM — nie na rpi5.
- Langfuse przejąłby tylko tekst promptu, a konfiguracja AI (`ai_settings`, skala,
  progi) zostałaby w bazie — dwa źródła prawdy, wbrew zasadzie „konfiguracja w bazie,
  jedna strona ai-config-ui”.
- n8n ma node Langfuse do pobierania promptów, ale nie ma natywnego tracingu.
- Wrócić do tematu, gdy potrzebny będzie pełny tracing/eval — wtedy na osobnej
  maszynie (Optiplex / Mac mini), nie w chmurze (domeny i IP z sieci domowej w trace'ach).

---

## 3. Ewaluacja promptów

### 3.1 Poziom 1 — statystyki operacyjne (działa od razu)

Opisuje **zachowanie** wersji, nie jakość: każda wersja widziała inne obserwable.

```sql
-- Per prompt version: LLM runs, failures, how often AI moved the rule score
SELECT
    prompt_version,
    count(*)                                                    AS llm_runs,
    count(*) FILTER (WHERE ai_status = 'ok')                    AS ok,
    count(*) FILTER (WHERE ai_status = 'failed')                AS failed,
    round(100.0 * count(*) FILTER (WHERE ai_status = 'failed') / count(*), 1) AS fail_pct,
    count(*) FILTER (WHERE ai_status = 'ok' AND final_score > rule_score) AS raised,
    count(*) FILTER (WHERE ai_status = 'ok' AND final_score < rule_score) AS lowered,
    round(avg(final_score) FILTER (WHERE ai_status = 'ok'), 2)  AS avg_final,
    round(avg(cardinality(historical_match_ids)) FILTER (WHERE ai_status = 'ok'), 2) AS avg_history_cited,
    -- crude grounding check: VT detection count not mentioned in primary_evidence
    count(*) FILTER (WHERE ai_status = 'ok' AND vt_malicious IS NOT NULL
                       AND primary_evidence !~ ('\m' || vt_malicious || '\M')) AS vt_count_not_cited,
    min(analyzed_at) AS first_used,
    max(analyzed_at) AS last_used
FROM cyber_sentinel_ai.verdict_audit
WHERE ai_status <> 'skipped'          -- below the VT gate the LLM is not called
GROUP BY prompt_version
ORDER BY first_used;
```

Błędy per wersja:

```sql
SELECT prompt_version, left(ai_error, 100) AS error, count(*)
FROM cyber_sentinel_ai.verdict_audit
WHERE ai_status = 'failed'
GROUP BY 1, 2
ORDER BY 3 DESC;
```

### 3.2 Poziom 2 — ocena jakości (etykiety analityka)

„Lepszy prompt” wymaga prawdy odniesienia — w homelabie to ręczna ocena.
Nowa tabela + strona „Review” w ai-config-ui:

```sql
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.verdict_review (
    analysis_result_id INT PRIMARY KEY
        REFERENCES cyber_sentinel.ai_analysis_results(id) ON DELETE CASCADE,
    expected_score  INT NOT NULL CHECK (expected_score BETWEEN 1 AND 5), -- what the score should be
    explanation_ok  BOOLEAN,                 -- summary/analysis_pl useful and correct
    hallucination   BOOLEAN NOT NULL DEFAULT FALSE, -- states a fact not present in evidence
    notes           TEXT,
    reviewed_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Porównanie wersji:

```sql
SELECT
    a.prompt_version,
    count(*)                                                        AS reviewed,
    round(100.0 * avg((a.final_score = r.expected_score)::int), 1)  AS exact_pct,
    round(avg(abs(a.final_score - r.expected_score)), 2)            AS mae_ai,
    round(avg(abs(a.rule_score  - r.expected_score)), 2)            AS mae_rule_only,
    -- did the AI deviation move the score towards or away from the truth?
    count(*) FILTER (WHERE a.final_score <> a.rule_score
        AND abs(a.final_score - r.expected_score) < abs(a.rule_score - r.expected_score)) AS deviation_helped,
    count(*) FILTER (WHERE a.final_score <> a.rule_score
        AND abs(a.final_score - r.expected_score) > abs(a.rule_score - r.expected_score)) AS deviation_hurt,
    count(*) FILTER (WHERE r.hallucination)                         AS hallucinations,
    round(100.0 * avg(r.explanation_ok::int), 1)                    AS explanation_ok_pct
FROM cyber_sentinel_ai.verdict_audit a
JOIN cyber_sentinel_ai.verdict_review r USING (analysis_result_id)
WHERE a.ai_status = 'ok'
GROUP BY a.prompt_version;
```

Kluczowe metryki:

- **`mae_ai` vs `mae_rule_only`** — czy AI w ogóle poprawia rule engine.
- **`deviation_helped` vs `deviation_hurt`** — czy korekty AI idą w dobrą stronę.
- **`hallucinations`** — `analysis_pl` czyta człowiek, halucynacja jest kosztowna.

### 3.3 Poziom 3 — replay (uczciwe A/B)

`verdict_audit` przechowuje `evidence` i `rule_trace` — to gotowy zbiór testowy.

1. **Golden set** — 30–50 ocenionych werdyktów (poziom 2), rozłożonych po score 1–5.
2. **Workflow „Prompt Eval”** (manual trigger, parametr: wersja promptu):
   buduje user message z zapisanego `evidence` + `rule_trace`, woła tego samego
   AI Agenta, wynik zapisuje do `eval_runs`. Bez zapisu werdyktów, bez e-maili,
   bez wywołań VirusTotal.
3. **Każda wersja na tych samych obserwablach** — dopiero to jest porównanie.

```sql
CREATE TABLE IF NOT EXISTS cyber_sentinel_ai.eval_runs (
    id                 BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    run_label          TEXT NOT NULL,            -- groups one eval session
    prompt_version     VARCHAR(20) NOT NULL,
    ai_model           VARCHAR(100) NOT NULL,
    analysis_result_id INT NOT NULL REFERENCES cyber_sentinel.ai_analysis_results(id) ON DELETE CASCADE,
    repeat_no          INT NOT NULL DEFAULT 1,   -- same case run several times
    proposed_score     INT,
    final_score        INT,
    output             JSONB,
    latency_ms         INT,
    error              TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Uwagi:

- **Narzędzie `historical_verdicts`** w replayu znajdzie testowany werdykt —
  wykluczyć go po `analysis_result_id` albo wyłączyć narzędzie w trybie eval.
- **Szum** — przy kilkudziesięciu przypadkach różnica 1–2 trafień nic nie znaczy.
  Przy `temperature: 0.2` puszczać każdy przypadek 2–3 razy i mierzyć też stabilność
  (czy powtórzenia dają ten sam score).
- **Testowana wersja może być nieaktywna** — produkcja jej nie widzi.

### 3.4 Deep Recon jako druga opinia

`deep_recon` łączy się z `verdict_audit` przez `analysis_result_id` i ma
`original_score`, `proposed_score`, `score_changed`, `supports_verdict`,
`confidence`, własne `prompt_version`.

```sql
-- How Deep Recon judged verdicts produced by each main prompt version.
-- Grouped by both versions: two LLMs, two prompts - never mix recon versions.
SELECT
    a.prompt_version                                              AS main_prompt,
    d.prompt_version                                              AS recon_prompt,
    count(*)                                                      AS recon_done,
    round(100.0 * avg((d.supports_verdict = 'confirms')::int), 1)     AS confirms_pct,
    round(100.0 * avg((d.supports_verdict = 'contradicts')::int), 1)  AS contradicts_pct,
    round(100.0 * avg((d.supports_verdict = 'inconclusive')::int), 1) AS inconclusive_pct,
    round(100.0 * avg(d.score_changed::int), 1)                   AS recon_changed_pct,
    count(*) FILTER (WHERE d.proposed_score > d.original_score)   AS recon_raised,
    count(*) FILTER (WHERE d.proposed_score < d.original_score)   AS recon_lowered,
    -- when main AI moved away from the rule score, did recon back it?
    count(*) FILTER (WHERE a.final_score <> a.rule_score)         AS ai_deviated,
    count(*) FILTER (WHERE a.final_score <> a.rule_score
                       AND d.proposed_score = a.final_score)      AS recon_kept_ai_deviation,
    count(*) FILTER (WHERE a.final_score <> a.rule_score
                       AND d.proposed_score = a.rule_score)       AS recon_reverted_to_rule
FROM cyber_sentinel_ai.verdict_audit a
JOIN cyber_sentinel_ai.deep_recon d USING (analysis_result_id)
WHERE a.ai_status = 'ok'
  AND d.status = 'done' AND d.ai_status = 'ok'
GROUP BY a.prompt_version, d.prompt_version
ORDER BY 1, 2;
```

Interpretacja: częste `recon_reverted_to_rule` → wersja głównego promptu odchyla
score bez podstaw; częste `recon_kept_ai_deviation` → korekty mają sens.

Ograniczenia:

- **Stronnicza próba** — Recon bierze tylko `final_score >= recon_min_score` (3) z ostatnich
  `recon_lookback_days`. False negatives (główny prompt dał 1–2, powinien więcej) są niewidoczne.
- **Inne dowody** — „contradicts” często wynika z nowej informacji (wiek domeny, strona),
  a nie z błędu głównego promptu.
- **LLM ocenia LLM** — przy porównaniu wersji głównego promptu wersja Recona musi być stała.
- **Czas** — strona mogła zniknąć; `page_status = 'unreachable'` zwykle daje `inconclusive`.

Ewaluacja samego Recona (czy zmienia score za często), grupowanie po `d.prompt_version`:

- `recon_changed_pct` — jak często zmienia score,
- rozbicie po `confidence` — zmiany przy `low` to zły sygnał,
- zmiany przy `page_status <> 'scanned'` — prompt każe wtedy dać „inconclusive”,
  więc każda taka zmiana to złamanie instrukcji (automatyczna metryka posłuszeństwa).

### 3.5 Połączenie: Recon wskazuje, co oceniać ręcznie

Zamiast losowych werdyktów do `verdict_review` brać te, w których Recon i główny
AI się nie zgadzają (`contradicts` lub `score_changed`). Jedna ocena = ocena obu
promptów naraz (kto miał rację). Kilkanaście ocen tygodniowo szybko daje zbiór
testowy pokrywający oba workflowy.

---

## 4. Mini hurtownia danych analitycznych (`cyber_sentinel_dw`)

### 4.1 Problem

- Retencja: miesięczne partycje, **3 miesiące** (`db_partitioning_retention.sql`, pg_cron
  `evt_drop_old_partitions`) dla `dns_queries`, `network_events`, `threat_indicators`,
  `api_call_log` i tabel sandboxa. Po tym czasie dane surowe znikają.
- Werdykty (`ai_analysis_results`, `verdict_audit`, `deep_recon`) nie są partycjonowane,
  ale da się je usunąć (`.db/reset_ai_verdicts.sql`, `ON DELETE CASCADE`). Razem z nimi
  znika historia ewaluacji promptów.
- Sentinel Engram trzyma długą historię **encji i relacji CTI** (graf). Hurtownia
  trzyma **metryki i liczniki**. Nie dublować: do Engrama obiekty, do DW liczby.

### 4.2 Założenia

- Osobny schemat `cyber_sentinel_dw`, **bez partycji, bez retencji**, nie występuje w
  `cyber_sentinel.partitioned_tables()`, więc pg_cron go nie dotyka.
- **Lekko:** bez JSON-ów `evidence`, bez surowych payloadów. Jeden werdykt to ok.
  300 B, czyli kilka-kilkanaście MB rocznie.
- **Brak FK do tabel źródłowych.** Wiersz w DW przeżywa usunięcie źródła.
- **Ładowanie idempotentne:** ten sam dzień można załadować wiele razy (DELETE + INSERT
  dla agregatów, UPSERT dla werdyktów).
- **Okno przeładowania 8 dni:** Deep Recon kończy się do `recon_lookback_days` (7) po
  werdykcie, więc przeładowanie dociąga jego wynik. Okno musi być dużo mniejsze niż
  retencja (90 dni).
- **Prywatność:** DNS tylko jako liczniki dzienne, **bez nazw domen**. Pełne `domain`
  per klient na zawsze to historia przeglądania domowników. FQDN zostaje tylko przy
  werdyktach (obserwable, które przeszły przez pipeline).

### 4.3 Schemat

```sql
CREATE SCHEMA IF NOT EXISTS cyber_sentinel_dw;

-- Prompt text snapshots. A changed text under the same version = new row,
-- so in-place edits of old versions stay visible.
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.dim_prompt (
    family         VARCHAR(20) NOT NULL,    -- main | recon | blocklist
    version        VARCHAR(20) NOT NULL,
    sha256         CHAR(64)    NOT NULL,
    system_prompt  TEXT        NOT NULL,
    notes          TEXT,
    created_at     TIMESTAMP,
    captured_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (family, version, sha256)
);

-- One row per verdict, slim. No FK: survives resets and source deletes.
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_verdict (
    analysis_result_id   INT PRIMARY KEY,
    analyzed_at          TIMESTAMP NOT NULL,
    fqdn                 TEXT NOT NULL,
    observable_ip        VARCHAR(45) NOT NULL,
    vt_malicious         INT,
    tf_hit               BOOLEAN,           -- ThreatFox status = ok
    uh_hit               BOOLEAN,           -- URLhaus status = ok
    rule_score           INT NOT NULL,
    final_score          INT NOT NULL,
    threat_label         VARCHAR(50),
    ai_status            VARCHAR(20) NOT NULL,
    ai_deviated          BOOLEAN NOT NULL,
    ai_model             VARCHAR(100),
    prompt_version       VARCHAR(20),
    history_cited        INT NOT NULL DEFAULT 0,
    -- latest finished Deep Recon (filled on reload, may come days later)
    recon_prompt_version VARCHAR(20),
    recon_supports       VARCHAR(20),
    recon_confidence     VARCHAR(10),
    recon_proposed_score INT,
    recon_page_status    VARCHAR(20),
    loaded_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_dw_verdict_day    ON cyber_sentinel_dw.fact_verdict (analyzed_at);
CREATE INDEX IF NOT EXISTS idx_dw_verdict_prompt ON cyber_sentinel_dw.fact_verdict (prompt_version);

-- DNS volume per day: counts only, no domain names (privacy).
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_dns_daily (
    day                 DATE PRIMARY KEY,
    queries             BIGINT NOT NULL,
    unique_domains      INT NOT NULL,
    unique_clients      INT NOT NULL,
    unique_response_ips INT NOT NULL
);

-- API calls per UTC day (same day boundary as provider quotas).
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.fact_api_daily (
    day_utc   DATE        NOT NULL,
    provider  VARCHAR(20) NOT NULL,
    caller    VARCHAR(30) NOT NULL,
    outcome   VARCHAR(12) NOT NULL,
    calls     INT         NOT NULL,
    PRIMARY KEY (day_utc, provider, caller, outcome)
);

-- Load log: also a health signal (a day with 0 DNS queries = pipeline down).
CREATE TABLE IF NOT EXISTS cyber_sentinel_dw.etl_log (
    id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    day        DATE        NOT NULL,
    step       VARCHAR(30) NOT NULL,
    rows       INT,
    error      TEXT,
    loaded_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### 4.4 Ładowanie

```sql
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.load_day(p_day DATE)
RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    v_rows INT;
BEGIN
    -- DNS daily (dns_queries.timestamp is TIMESTAMP without time zone)
    DELETE FROM cyber_sentinel_dw.fact_dns_daily WHERE day = p_day;
    INSERT INTO cyber_sentinel_dw.fact_dns_daily
    SELECT p_day, count(*), count(DISTINCT domain), count(DISTINCT source_ip), count(DISTINCT response_ip)
    FROM cyber_sentinel.dns_queries
    WHERE timestamp >= p_day AND timestamp < p_day + 1;
    INSERT INTO cyber_sentinel_dw.etl_log (day, step, rows)
    SELECT p_day, 'dns_daily', queries FROM cyber_sentinel_dw.fact_dns_daily WHERE day = p_day;

    -- API daily (UTC boundaries)
    DELETE FROM cyber_sentinel_dw.fact_api_daily WHERE day_utc = p_day;
    INSERT INTO cyber_sentinel_dw.fact_api_daily
    SELECT p_day, provider, caller, outcome, count(*)
    FROM cyber_sentinel_ai.api_call_log
    WHERE called_at >= (p_day::timestamp AT TIME ZONE 'UTC')
      AND called_at <  ((p_day + 1)::timestamp AT TIME ZONE 'UTC')
    GROUP BY provider, caller, outcome;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    INSERT INTO cyber_sentinel_dw.etl_log (day, step, rows) VALUES (p_day, 'api_daily', v_rows);

    -- Verdicts: upsert, so reloads pick up Deep Recon results that came later
    INSERT INTO cyber_sentinel_dw.fact_verdict AS f (
        analysis_result_id, analyzed_at, fqdn, observable_ip, vt_malicious, tf_hit, uh_hit,
        rule_score, final_score, threat_label, ai_status, ai_deviated, ai_model, prompt_version,
        history_cited, recon_prompt_version, recon_supports, recon_confidence,
        recon_proposed_score, recon_page_status)
    SELECT a.analysis_result_id, a.analyzed_at, a.fqdn, a.observable_ip, a.vt_malicious,
           a.evidence->'threatfox'->>'status' = 'ok',
           a.evidence->'urlhaus'->>'status'   = 'ok',
           a.rule_score, a.final_score, r.threat_label, a.ai_status,
           a.final_score <> a.rule_score, a.ai_model, a.prompt_version,
           cardinality(a.historical_match_ids),
           d.prompt_version, d.supports_verdict, d.confidence, d.proposed_score, d.page_status
    FROM cyber_sentinel_ai.verdict_audit a
    JOIN cyber_sentinel.ai_analysis_results r ON r.id = a.analysis_result_id
    LEFT JOIN LATERAL (
        SELECT * FROM cyber_sentinel_ai.deep_recon dr
        WHERE dr.analysis_result_id = a.analysis_result_id AND dr.status = 'done'
        ORDER BY dr.finished_at DESC
        LIMIT 1
    ) d ON TRUE
    WHERE a.analyzed_at >= p_day AND a.analyzed_at < p_day + 1
    ON CONFLICT (analysis_result_id) DO UPDATE SET
        recon_prompt_version = EXCLUDED.recon_prompt_version,
        recon_supports       = EXCLUDED.recon_supports,
        recon_confidence     = EXCLUDED.recon_confidence,
        recon_proposed_score = EXCLUDED.recon_proposed_score,
        recon_page_status    = EXCLUDED.recon_page_status,
        loaded_at            = now();
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    INSERT INTO cyber_sentinel_dw.etl_log (day, step, rows) VALUES (p_day, 'verdicts', v_rows);
END;
$$;

-- Prompt snapshots: independent of the day, runs once per load
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.snapshot_prompts()
RETURNS void
LANGUAGE sql AS $$
    INSERT INTO cyber_sentinel_dw.dim_prompt (family, version, sha256, system_prompt, notes, created_at)
    SELECT family, version, encode(sha256(convert_to(system_prompt, 'UTF8')), 'hex'),
           system_prompt, notes, created_at
    FROM (
        SELECT 'main' AS family, * FROM cyber_sentinel_ai.prompt_templates
        UNION ALL
        SELECT 'recon', * FROM cyber_sentinel_ai.recon_prompt_templates
        UNION ALL
        SELECT 'blocklist', * FROM cyber_sentinel_ai.blocklist_prompt_templates
    ) p
    ON CONFLICT DO NOTHING;
$$;

-- Daily job: last N days (late Deep Recon results, re-runs)
CREATE OR REPLACE FUNCTION cyber_sentinel_dw.load_recent(p_days INT DEFAULT 8)
RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    d DATE;
BEGIN
    PERFORM cyber_sentinel_dw.snapshot_prompts();
    FOR d IN SELECT generate_series(current_date - p_days, current_date - 1, interval '1 day')::date LOOP
        BEGIN
            PERFORM cyber_sentinel_dw.load_day(d);
        EXCEPTION WHEN OTHERS THEN
            -- one bad day must not stop the others
            INSERT INTO cyber_sentinel_dw.etl_log (day, step, error) VALUES (d, 'load_day', SQLERRM);
        END;
    END LOOP;
END;
$$;

-- pg_cron (UTC), after midnight, independent of partition maintenance jobs
SELECT cron.schedule('dw_load_recent', '30 2 * * *', $$SELECT cyber_sentinel_dw.load_recent(8)$$);
```

**Backfill — zrobić od razu po wdrożeniu**, zanim kolejna partycja zostanie usunięta:

```sql
SELECT cyber_sentinel_dw.snapshot_prompts();
SELECT cyber_sentinel_dw.load_day(d::date)
FROM generate_series(current_date - 95, current_date - 1, interval '1 day') AS d;
```

Uwaga: `prompt_templates` i pozostałe tabele promptów mają te same kolumny w tej
samej kolejności (`version, system_prompt, is_active, notes, created_at`), więc
`SELECT 'main', *` w `snapshot_prompts()` zadziała, ale przy zmianie kolumn w jednej
z nich trzeba wypisać kolumny jawnie.

### 4.5 Przykładowe zapytania

```sql
-- Prompt versions over the whole history (survives retention and resets)
SELECT prompt_version, count(*) AS runs,
       round(100.0 * avg((ai_status = 'failed')::int), 1)   AS fail_pct,
       round(100.0 * avg(ai_deviated::int), 1)              AS deviated_pct,
       round(100.0 * avg((recon_supports = 'contradicts')::int)
             FILTER (WHERE recon_supports IS NOT NULL), 1)  AS recon_contradicts_pct
FROM cyber_sentinel_dw.fact_verdict
WHERE ai_status <> 'skipped'
GROUP BY prompt_version;

-- Monthly trend: DNS volume vs threats found
WITH dns AS (
    SELECT date_trunc('month', day)::date AS month, sum(queries) AS dns_queries
    FROM cyber_sentinel_dw.fact_dns_daily
    GROUP BY 1
), threats AS (
    SELECT date_trunc('month', analyzed_at)::date AS month,
           count(*) FILTER (WHERE final_score >= 4) AS high_verdicts
    FROM cyber_sentinel_dw.fact_verdict
    GROUP BY 1
)
SELECT month, dns.dns_queries, coalesce(threats.high_verdicts, 0) AS high_verdicts
FROM dns
FULL JOIN threats USING (month)
ORDER BY month;
```

---

## 5. Inne propozycje

1. **`verdict_review` w schemacie DW, bez FK.** W wersji z 3.2 tabela ma
   `ON DELETE CASCADE` do `ai_analysis_results`, więc reset werdyktu skasowałby Twoją
   ręczną ocenę. Etykiety to najdroższe dane w całej ewaluacji (Twój czas), powinny być
   nieusuwalne. Tak samo `eval_runs`.
2. **Jedna definicja doby.** Werdykty i DNS mają `TIMESTAMP` bez strefy (czas serwera),
   `api_call_log` ma `TIMESTAMPTZ`, a limity VirusTotal liczą się w dobie UTC. W DW
   przyjąłem: API w UTC, reszta w czasie serwera. Warto to sprawdzić (`SHOW timezone;`
   w kontenerze Postgresa) i opisać w docs.
3. **Kontrola zdrowia z DW.** `etl_log` i `fact_dns_daily` od razu pokazują dzień z zerem
   zapytań DNS albo zerem werdyktów, czyli martwy collector lub workflow. Można to
   podpiąć do „API Usage Monitor” jako jeszcze jeden alert.
4. **Osobny backup DW.** Schemat jest mały: `pg_dump -n cyber_sentinel_dw` raz w tygodniu
   na drugą maszynę. Skoro tych danych nie usuwasz, ich utrata przy awarii karty rpi5
   byłaby nieodwracalna.
5. **Rola tylko do odczytu** dla strony analityki w ai-config-ui (`SELECT` na
   `cyber_sentinel_dw`). Zapis wyłącznie przez funkcje ładowania z pg_cron.
6. **Tokeny i koszt** (z 2., obserwacja 4) od razu jako `fact_llm_daily`
   (`day, family, prompt_version, model, requests, tokens_in, tokens_out, avg_latency_ms`)
   — gdy tylko workflow zacznie je logować.
7. **Nie rozbudowywać w stronę „prawdziwej” hurtowni.** Bez wymiarów czasu, bez
   osobnego silnika (DuckDB, ClickHouse) — przy tej skali Postgres i kilka tabel
   wystarczą. Do eksportu na zewnątrz wystarczy `COPY ... TO` w CSV.

---

## 6. Kolejność wdrożenia

1. Zapytania z 3.1 i 3.4 — od razu, bez zmian w schemacie.
2. **Schemat `cyber_sentinel_dw` + backfill** (4.3–4.4) — pilne, bo każda usunięta
   partycja to bezpowrotnie utracone dane.
3. Migracja: `verdict_audit.proposed_score`, `verdict_audit.prompt_sha256`,
   `api_call_log.prompt_version` / `tokens_in` / `tokens_out` / `latency_ms`;
   blokada edycji użytych wersji promptu.
4. `verdict_review` (w DW) + strona „Review” w ai-config-ui
   (kolejka: rozbieżności Recon ↔ AI).
5. Widoki ewaluacji na `fact_verdict` + strona „Prompt evaluation” w ai-config-ui.
6. `eval_runs` (w DW) + workflow „Prompt Eval” (replay na golden set) przed każdą
   aktywacją nowej wersji.
