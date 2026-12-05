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

## 4. Kolejność wdrożenia

1. Zapytania z 3.1 i 3.4 — od razu, bez zmian w schemacie.
2. Migracja: `verdict_audit.proposed_score`, `verdict_audit.prompt_sha256`,
   `api_call_log.prompt_version` / `tokens_in` / `tokens_out` / `latency_ms`;
   blokada edycji użytych wersji promptu.
3. `verdict_review` + strona „Review” w ai-config-ui (kolejka: rozbieżności Recon ↔ AI).
4. Widoki `v_prompt_eval_ops`, `v_prompt_eval_review`, `v_prompt_eval_recon`
   + strona „Prompt evaluation” w ai-config-ui.
5. `eval_runs` + workflow „Prompt Eval” (replay na golden set) przed każdą aktywacją
   nowej wersji.
