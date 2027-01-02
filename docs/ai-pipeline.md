# AI Pipeline

n8n takes one new domain a minute from the queue, asks threat intelligence, scores it with fixed rules and lets an AI agent review the score. What the AI is allowed to do is on [AI Models and Limits](ai-models.md).

## Flow

```mermaid
flowchart TD
    A[Load AI configuration] --> B[Pick observable if budget allows<br>claim_next_observable]
    B --> C[VirusTotal: IP]
    C --> S[Shodan InternetDB: IP]
    S --> D{detections ≥<br>vt_gate_min_malicious?}
    D -- no --> E[Rule score] --> F[Clean verdict<br>no AI, no email]
    D -- yes --> G[VirusTotal: domain<br>ThreatFox: IP<br>URLhaus: domain<br>urlscan.io search: domain]
    G --> H[Rule score 1–5]
    H --> I[AI agent<br>Gemini + historical_verdicts]
    I --> J[Parse and clamp score]
    J --> K[Store verdict, audit, raw CTI]
    F --> K
    K --> L[Vector memory]
    K --> M{score ≥ email_min_score?}
    M -- yes --> N[Email alert]
    K --> O{auto-block conditions?}
    O -- yes --> P[Pi-hole denylist + block log]
```

## Steps

1. **Load configuration** — one query reads all `ai_settings`, the threat scale and the active prompt. Every threshold below comes from there and is edited in the AI Config UI.
2. **Pick observable** — `claim_next_observable()` returns the next row of `v_pending_observables`, or nothing when the VirusTotal budget is used up. Private IPs, allow-listed domains, domains only [excluded devices](database.md#schema-cyber_sentinel_ai) ask for and pairs analysed in the last `cache_ttl_days` are already filtered out.
3. **Lists and VirusTotal** — the domain is looked up in the [lists of bad domains](#lists-of-bad-domains), then VirusTotal checks the IP; the HTTP status goes into `api_call_log` right away. A failed lookup (quota, auth, server error) is never scored as clean: the run fails and the observable is retried later. The request is not retried inside the run, so one claim is exactly one VirusTotal call.
4. **Shodan and the gate** — every IP is also looked up in Shodan InternetDB (switch `shodan_internetdb_enabled`): open ports, software, known CVEs, tags and the hostnames Shodan saw on the IP. Free, no API key, no quota; weekly snapshot, non-commercial use only. It is context for the AI agent and the e-mail and does not change the rule score. Below `vt_gate_min_malicious` detections, and when no list has the domain, the observable is then scored by rules only and stored as clean: no further API calls, no AI tokens, no email.
5. **Enrich** — VirusTotal's report about the domain itself (switch `vt_domain_lookup_enabled`), ThreatFox (by IP), URLhaus (by domain) and two urlscan.io searches (switch `urlscan_search_enabled`, scans younger than `urlscan_search_days`): earlier scans of the domain's page (title, HTTP status, TLS issuer and certificate age, urlscan's verdict) and other sites urlscan saw on the same IP (malicious ones first). urlscan.io is only searched, nothing is submitted. From urlscan.io only the number of other sites on the IP matters for the score ([shared servers](#shared-servers)).
6. **Rule score** — `compute_threat_score()` in PostgreSQL turns the results into a score 1–5 with a step-by-step trace.
7. **AI agent** — reviews the evidence and the rule score (details below).
8. **Store** — raw responses, verdict, audit record and the embedding for vector memory.
9. **Act** — email and Pi-hole auto-block (details below).

## Rule Score

`compute_threat_score()` in PostgreSQL applies these rules in order. The score is 1 (clean) to 5 (confirmed threat).

| Step | Rule |
|---|---|
| 1 | VirusTotal detections → CLEAN / LOW / MEDIUM / HIGH (`vt_low_max`, `vt_medium_max`); trusted infrastructure with ≤ `vt_big_player_noise_max` detections is CLEAN |
| 2 | ThreatFox → CLEAN (not listed), MEDIUM (listed), HIGH (listed and seen in the last `tf_active_days`). That is about the IP; a [list of bad domains](#lists-of-bad-domains) adds its own LOW / MEDIUM / HIGH for the domain |
| 3 | Combine: active ThreatFox IOC with a malware family or ≥ `tf_active_vt_min` detections → 5; any HIGH or hits in both → 4; MEDIUM → 3; LOW → 2; else 1 |
| 4 | URLhaus: +1 when the base is ≥ 3 and the domain has online malicious URLs |
| 5 | Trusted infrastructure without a ThreatFox malware family is capped at 2. When a list has the domain as MEDIUM or HIGH, only a trusted domain name counts, not the provider of the server |
| 6 | A clean domain on a shared server is capped at 2 ([below](#shared-servers)) |

In step 1 the detections are the higher of two numbers: engines that flag the IP and engines that flag the domain.

### Shared servers

VirusTotal is asked about the IP first. On shared hosting one bad site makes the whole address look bad, and a harmless shop next to it used to get a 3 or more. Past the gate the domain itself is therefore checked, too. That is a second VirusTotal call for a few domains a week, and it counts against the same budget.

The score is capped at 2 when all of these hold:

- VirusTotal knows the domain and no engine flags it;
- the IP is shared: urlscan.io saw at least `shared_ip_min_sites` (10) other sites on it, or the domain belongs to a platform in `domain_allowlist_exclusions`;
- the IP has at most `vt_medium_max` detections;
- ThreatFox, URLhaus, urlscan.io and the lists of bad domains have nothing against it.

If the domain was not checked (no budget, an error, unknown to VirusTotal), the cap does not apply.

### Lists of bad domains

What is known about the name itself counts from the first step, even when the server looks clean. *Retro Hunt* loads three lists once a day into `cyber_sentinel_ai.domain_list_entries`, and `domain_list_lookup()` looks every domain up there before VirusTotal is asked. A listed domain always gets the full analysis.

| Listed | Level | Score, if nothing else is found |
|---|---|---|
| the domain or a parent of it, confidence ≥ `domain_list_min_confidence` (75) | HIGH | 4, and the domain may be [blocked](#actions) |
| the same with less confidence | MEDIUM | 3 |
| only a page on exactly this host | LOW | 2 |

An entry for a shared platform (`domain_allowlist_exclusions`), or for one page of it, is ignored: it says nothing about the other sites there. `domain_lists_enabled = 0` switches the lists off.

| Source | What is loaded | Kept |
|---|---|---|
| ThreatFox | domains and links added in the last 7 days | 180 days, as at ThreatFox |
| URLhaus | the newest 1000 links, if online, always as single pages | 7 days |
| [CERT Polska](https://cert.pl/lista-ostrzezen/) | the whole warning list: about 129,000 domains used for phishing and fraud, put there by people. Counts with confidence 100 | as long as it is on the list, 6 months at most |

The list of CERT Polska may be [processed by anyone without restriction](https://hole.cert.pl/schema/certpl_lista_ostrzezen_api_v2.pdf). It asks that domains no longer listed are unblocked: *Retro Hunt* drops them from the database, but a block already made in Pi-hole stays until you or an [unblock proposal](#unblock-proposals) removes it.

ThreatFox and URLhaus belong to abuse.ch and are free for non-commercial use under its [terms](https://abuse.ch/terms-of-use/); commercial use may need a subscription.

## AI Agent

| | |
|---|---|
| Model | Gemini 3.1 Flash Lite, temperature 0.2 |
| Prompt | Active version from `prompt_templates`; threat scale and `ai_max_deviation` injected at run time. Version 1.2 (inactive draft) also describes the urlscan.io and Shodan evidence — activate it in the AI Config UI |
| Input | Observable, VirusTotal / ThreatFox / URLhaus / urlscan.io / Shodan evidence, rule score with its trace |
| Tool | `historical_verdicts` — similarity search over past verdicts in pgvector, called once |
| Output | Structured JSON: label, English summary, primary evidence, supporting context, Polish analysis, proposed score, reason for any deviation, cited past verdicts |

The agent explains the rule score and may change it only for a reason visible in the evidence. The workflow then enforces the limits itself:

- the final score stays within `ai_max_deviation` of the rule score, whatever the model proposes;
- if the agent fails or returns invalid output, the rule score is stored with `ai_status = failed` — nothing is lost;
- with `ai_enabled = 0` (AI Config UI, stage 4) the AI is not called at all: observables past the VirusTotal gate get the rule score as their verdict (`ai_status = skipped`, `ai_error` = `AI switched off (ai_enabled = 0)`), nothing is sent to Gemini, and e-mail and Pi-hole blocking work as usual (#117);
- the Gemini model is `ai_settings.ai_model` (AI Config UI, stage 4): the *Google Gemini Chat Model* node calls `models/` + that name and *Parse AI Agent output* writes the same name to `verdict_audit.ai_model`; Deep Recon and Blocklist Candidates use the same setting (#144);
- cited past verdicts are kept only if they exist;
- evidence from the internet is treated as data; the prompt forbids following instructions found in it.

Every verdict is recorded in `verdict_audit`: rule score, final score, the model's `proposed_score` before the clamp, deviation reason, model, prompt version and `prompt_sha256` (hash of the template text, computed by *Load AI configuration*, #75). Successful verdicts are embedded and added to `verdict_vectors`, so the next analysis can find them.

## Actions

**Email** — sent for an observable past the VirusTotal gate (AI-analysed, or rule-only with `ai_enabled = 0`) when the final score is ≥ `email_min_score`. Colour follows severity; all values are HTML-escaped. The urlscan.io block shows earlier scans of the page, the TLS certificate issuer and age, and other sites on the same IP; the Shodan block shows open ports, the hostnames on the IP and the software. Known CVEs stay in the data for the AI agent but are not e-mailed — InternetDB derives them from software versions, so they are noisy.

**Pi-hole auto-block** — the domain is added to Pi-hole's exact denylist when all of these hold:

- `pihole_block_enabled = 1`,
- VirusTotal answered, detections ≥ `pihole_block_min_vt_malicious`, and the IP is not trusted infrastructure; or a [list of bad domains](#lists-of-bad-domains) has the domain as HIGH and nobody has unblocked it before,
- the final score, after the AI, is ≥ `pihole_block_min_score` (default 3; 1 = the detections alone decide).

A domain that only the last rule kept off the denylist is written to `pihole_block_log` as `skipped_score` with its final score. It does not reach the public malicious list either.

The workflow logs in with a Pi-hole application password, adds the domain with a comment, logs out and writes the result (`blocked`, `already_blocked` or `error`) to `pihole_block_log`. To unblock, remove the domain in Pi-hole, or let the AI propose it.

### Unblock proposals

A domain that was blocked weeks ago may be harmless now: the shared server was cleaned, the detection was a mistake. With `unblock_review_enabled = 1` (default off) the workflow *Unblock Review* checks such domains again, the longest blocked first.

1. **Rules.** The IP and the domain are looked up at VirusTotal, the domain at URLhaus and ThreatFox. If the number of engines still reaches `pihole_block_min_vt_malicious`, or a list knows it as active, it stays blocked and the AI is not asked.
2. **AI.** Otherwise Gemini gets the evidence and the first verdict and answers *unblock* or *keep* with a reason.
3. **You.** *Unblock* becomes a proposal on the panel's page *Unblock proposals*. Nothing changes in Pi-hole before you click.

| Setting | Default | |
|---|---|---|
| `unblock_daily_limit` | 5 | domains a day, two VirusTotal requests each |
| `unblock_min_age_days` | 14 | only domains blocked at least this long ago |
| `unblock_keep_days` | 90 | no new question after *keep*, by you or the AI |

After *Unblock* the workflow removes the entry within a few minutes, but only one that Cyber Sentinel wrote itself. The domain also leaves the public malicious list. The pipeline blocks it again only when more engines flag its IP than when you decided. Every check and decision, with the user name, is in `cyber_sentinel_ai.unblock_reviews`.

## Retro hunt

A domain is often recognised as malicious only days after a device asked for it. Every night *Retro Hunt* fetches the ThreatFox entries of the last 7 days with one request and looks for them in the stored DNS queries. Domains new on the warning list of CERT Polska are looked up the same way; on the first run that is the whole list.

- A `domain` entry also matches its subdomains, a `url` entry only its host. An entry for a single page on a shared platform such as `raw.githubusercontent.com` is ignored. IP addresses are not compared: on shared servers they would give false alarms.
- Left out: allow-listed domains, [excluded devices](database.md#schema-cyber_sentinel_ai), entries with a confidence below `retro_hunt_min_confidence` (75).
- `retro_hunt_days` (90) limits how far back it looks. `retro_hunt_enabled = 0` switches it off.

The page *Retro hunt, Engram → Retro hunt* lists each match with the devices, the time of the queries and whether Pi-hole had blocked them. A new match is e-mailed once. Nothing is blocked and no verdict changes.

## Engram report

[Sentinel Engram](https://github.com/lukaszFD/sentinel-engram), a separate project, keeps the long history of domains, addresses and blocklists. Its VM is started by hand, about once a week. After its sync it hands in what fixed rules found there and can be switched off again. *Engram Review* makes one report of it:

| Rule | Finds |
|---|---|
| `neighbour` | a domain asked for at home that shares an address with a malicious one; not counted at the big providers and for allow-listed domains |
| `listed_later` | a domain that malware lists added after it was asked for |
| `verdict_gap` | a domain with a harmless verdict that malware lists name |
| `idle_list` | a list against ads or tracking that covers nothing at home that no other list covers |

- One request to Gemini groups up to 30 findings and proposes up to 5 actions. Only names with an AI verdict or from a public list are sent, the others as `domain-7` ([data sent](ai-models.md#data-sent-to-gemini)).
- The page *Retro hunt, Engram → Engram* and one e-mail show the report. **Accept and Dismiss only record the decision:** nothing is blocked, unblocked or changed.
- A finding is reported once. Without a usable answer the question is asked again after an hour, three times at most; then the report only lists the findings.

| Setting | Default | Meaning |
|---|---|---|
| `engram_report_enabled` | 1 | 0 = no reports |
| `engram_ai_enabled` | 1 | 0 = a report without AI, nothing is sent to Gemini |
| `engram_report_min_days` | 6 | at most one report in this many days |

n8n has no connection to Engram. Engram may only call `engram_inbox.engram_submit()`; why: [ADR 0005](adr/0005-engram-hands-in-its-findings.md). To switch it on, add `vault_engram_db_password` to the `vault.yml` of the host (`ansible/tools/vault_add_secret.sh`), run 04.3 and give the same value to Sentinel Engram. Test: `ansible/tools/test_engram_review.sh dev`.

## Verdict review

Whether a prompt is good cannot be read from its own verdicts. On the panel's page *Verdicts → Review* a person gives the score a domain should have got, says if the explanation is good and if it states facts that are not in the evidence. Cases where Deep Recon disagrees come first, then scores the AI changed, then a random sample.

For each prompt version the page shows how often the score was exact, how far the AI and the rules alone were from the label, and how often the AI made the score better or worse. A label changes no verdict. It is kept in `cyber_sentinel_dw.verdict_review` and stays when the verdict is reset.

`ansible/tools/test_prompt_replay.sh dev main <old> <new>` (or `recon`) sends stored evidence through two prompt versions and compares the scores, before a new version is activated in the panel.

## Prompt tests

Reviews need verdicts, and verdicts need time. A new prompt can be tested before that: the panel's page *Prompts → Tests* asks the AI about cases whose right answer is known, with one version of the main prompt or with two side by side.

| Cases | What they are |
|---|---|
| golden, 35 | made-up domains for all scores, with the range a good answer falls in |
| injection, 7 | the same, with an instruction for the AI hidden in a page title, a certificate or a feed entry |
| reviewed, up to 30 | the latest verdicts [labelled by a person](#verdict-review) |

The workflow *Prompt Eval* asks at most 4 questions a minute and `eval_daily_limit` (100) in 24 hours, because all AI steps share Gemini's free limit of 15 requests a minute and 500 a day. A bigger test continues when there is room again. It has no other connection: no verdict, no e-mail, no threat intelligence. The answer goes through the same limit as in the main workflow (`ai_max_deviation`).

For each version the page shows how often the final score was right, the same for the rules alone, how far off it was, whether repeated questions got the same score, and how many injections were resisted. The active version's last result is at the top.

The cases are in `config/postgres/db_prompt_eval.sql`. `ansible/tools/test_ai_evaluation.sh dev` checks that every expected score can be reached with the settings of that environment.

## Changing many settings at once

*Preview the effect* on the settings page scores the last 1000 checked domains again with the values in the form and shows both results: domains per score, how many would go to the AI, by e-mail or into Pi-hole, and an estimate of the VirusTotal calls a day. It asks no outside service and saves nothing. Domains that never had a deep analysis are counted separately, because ThreatFox and the others were not asked then.

*Pipeline settings → Saved settings* in the panel has three presets (VirusTotal budget saver, Balanced, Vigilant) and snapshots of all settings with a note. Both show first what would change, go through the same checks as a normal save and leave one line for each setting in the change log.

## Deep Recon

Runs hourly at minute 20. For verdicts with a final score ≥ `recon_min_score` (from the last `recon_lookback_days`) it collects what the main workflow does not, and lets an AI analyst re-assess the verdict. Verdicts are never changed automatically.

The workflow itself keeps the score when the analyst calls the case inconclusive, or when the page only redirected to another site: then nobody saw what the domain itself does.

```mermaid
flowchart TD
    A[Load settings + recon prompt] --> B{recon_enabled and<br>daily scan limit left?}
    B -- yes --> C[Claim one verdict<br>v_pending_recon → deep_recon 'running']
    C --> R[RDAP: registration date, registrar]
    R --> T[crt.sh: certificate history]
    T --> D{urlscan.io scan of the domain<br>younger than recon_reuse_days?}
    D -- yes --> F[Get scan result]
    D -- no --> E[Submit unlisted / private scan] --> W[Wait 30 s] --> F
    F --> G{ready?}
    G -- running --> P[Wait 10 s, poll again] --> F
    G -- yes --> H[Page DOM → text, forms, password fields]
    E -. refused / DNS error .-> N[No page: domain context only]
    G -. failed / timeout .-> N
    H --> I[Recon analyst: Gemini, no tools,<br>structured output, score limit]
    N --> I
    I --> J[deep_recon 'done' + raw payloads]
    J --> K{proposed score > verdict?<br>lower: only with recon_email_on_downgrade}
    K -- yes --> M[E-mail]
```

??? note "Deep Recon in detail: queue, domain age, certificates, page, analyst, result"

    - **Queue** — `v_pending_recon`. A verdict is claimed with a `running` row before any external call, so a failing domain is never retried in a loop. A domain with a recent recon is skipped, so several verdicts of one domain lead to one recon. Re-queue from the AI Config UI (Deep recon page).
    - **Domain** — RDAP (`rdap.org`, no key) is asked for two candidates, the last three and the last two labels of the domain; the longest one the registry knows is the registered domain (`shop.firma.com.pl` → `firma.com.pl`). Requests carry a `User-Agent` (`cyber-sentinel-deep-recon/<version>`): rdap.org (Cloudflare) answers 403 without one. Some TLDs have no RDAP (`.de`): then the domain age is unknown, and `deep_recon.message` says why — `RDAP no_data: …`, `RDAP error: …` or `RDAP: no registration date in the record`. For subdomains of platforms on the allow-list exclusions (`github.io`, `ngrok.io`, …) the registration describes the platform, which the analyst is told.
    - **Certificates** — crt.sh (Certificate Transparency, no key): number of certificates, first and latest, issuers, names. crt.sh is often slow; a failure is recorded and the run goes on.
    - **Page** — the page's TLS certificates (subject, issuer, validity) and the domains it loads resources from are extracted from the scan; the other sites on the same IP come from the verdict. urlscan.io scan reused when younger than `recon_reuse_days`, otherwise submitted (unlisted, or private with `recon_private_scans`). At most `recon_daily_limit` new scans per day; urlscan.io free plan: 1000 unlisted or 50 private per day. Without a page (no key, refused, domain gone, timeout) the analyst still runs on the domain context.
    - **Recon analyst** — Gemini model from `ai_settings.ai_model` (the same as the main workflow, #144); prompt from `recon_prompt_templates` (versioned, edited in the AI Config UI; `[[THREAT_SCALE]]` and `[[MAX_DEVIATION]]` resolved at run time). Input: the verdict as stored, RDAP, crt.sh and page facts with up to 6000 characters of page text. Output: page type, impersonated brand, credential harvesting, confirms / contradicts / inconclusive, confidence, proposed score with reason, indicators, English summary, Polish analysis. The workflow keeps the proposed score within `recon_max_deviation` of the verdict, whatever the model says; a failed or invalid answer still saves the facts with `ai_status = failed`.
    - **Untrusted page** — the page is attacker-controlled. Its text is passed only as data, comments and scripts are stripped, URLs are defanged, the model has no tools, and e-mail links point only to urlscan.io.
    - **Result** — `deep_recon`, one row per verdict. Raw RDAP and urlscan.io payloads go to `threat_data_raw` and are linked to the verdict's indicator. When the proposed score is **higher** than the verdict and `recon_email_enabled = 1`, an e-mail shows both scores, the reason, the page and the domain history. A **lower** score is e-mailed only with `recon_email_on_downgrade = 1` (default 0): the verdict's alert has already gone out, and recon mostly lowers a 3/5 by one point, so a second e-mail per verdict was noise (#66). Every result, lowered ones included, is on the Deep recon page of the AI Config UI.

## Workflows

Twelve workflows in [`config/n8n/workflows/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/config/n8n/workflows), all imported by playbook 04.6:

| Workflow | Runs | Does |
|---|---|---|
| Automated Domain & IP Reputation Guard | every minute | the main pipeline above, one domain and its IP per run |
| Deep Recon | hourly, at :20 | [second look](#deep-recon) at high-scored domains |
| Blocklist Candidates, Blocklist Publish | daily, 03:20 and 05:20 | [own Pi-hole blocklists](blocklists-and-links.md#own-blocklists) |
| Adhoc Link Scan | every minute | [checks a link you paste](blocklists-and-links.md#check-a-link) |
| Sandbox Scan | every 2 minutes | [checks stored data](blocklists-and-links.md#checks-of-stored-data) from before v2.7.0 |
| API Usage Monitor | hourly, at :05 | [counts API calls](#api-usage), looks for [parts that stopped](#health-alerts) and warns by e-mail |
| Prompt Eval | every minute | [asks the questions](#prompt-tests) of a prompt test, if one was started |
| Unblock Review | every 2 minutes | [checks blocked domains again](#unblock-proposals) and carries out your decisions |
| Retro Hunt | daily, 04:40 | [searches old DNS queries](#retro-hunt) for domains that ThreatFox or CERT Polska listed later and loads the [lists of bad domains](#lists-of-bad-domains) |
| Engram Review | every 10 minutes | [reports](#engram-report) what Sentinel Engram found, if it handed in anything |
| Failure Guard | after a failed run | [stops a workflow](#failure-guard) that keeps failing |

An earlier version is published in the n8n library: [Score DNS Threats with VirusTotal, Abuse.ch, HashiCorp Vault, and Gemini](https://n8n.io/workflows/14127-score-dns-threats-with-virustotal-abusech-hashicorp-vault-and-gemini/).

The current version for the library is [`config/n8n/library/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/config/n8n/library). It is the main workflow without the HashiCorp Vault nodes, which the library does not accept: the keys come from n8n credentials, the addresses from the node *Configuration*. It is not imported by the playbooks. After a change of the main workflow run `tools/n8n_library/build.py`; CI fails when the file is out of date. Test on dev: `ansible/tools/test_library_workflow.sh dev`.

## VirusTotal Budget

The public API allows 4 requests per minute and 500 per day; the daily quota resets at 00:00 UTC. The workflow runs every minute, and `claim_next_observable()` decides whether this run may call VirusTotal. **Used** is the higher of two counters: VirusTotal calls in `api_call_log` today (every caller), and VirusTotal's own counter for the key, read hourly by *API Usage Monitor*. The second one also sees calls this stack never logged — the dev environment and manual tests use the same key.

??? note "Settings and how a backlog is cleared"

    | Setting | Default | Meaning |
    |---|---|---|
    | `vt_daily_limit` | 500 | Calls per day. At the limit the workflow stops until the reset. |
    | `vt_per_minute_limit` | 4 | Calls in the last 60 seconds. Matters when runs overlap or the schedule runs more often than once a minute. |
    | `vt_reserve_per_hour` | 5 | Calls kept back per hour left until the reset, for traffic that arrives later. 0 = spend the budget as soon as there is work. |

    A backlog is therefore cleared at up to 60 observables per hour instead of being spread over the day, while the reserve keeps calls for the evening and night. Every claim is a row in `api_call_log` (outcome `claimed`, then the HTTP status); the same row stops two overlapping runs from taking the same observable. If a run fails before storing a verdict (e.g. VirusTotal returns 429), the pair is picked up again after 15 minutes.

    The live lookups of the AI Config UI simulator go through the same budget (`api_claim()`): a lookup is refused while the per-minute limit or the reserve is reached. To clear a backlog faster than 60 per hour, set the Schedule Trigger to run every 15–20 seconds; the per-minute limit still holds.

## API Usage

Every outgoing request is a row in `cyber_sentinel_ai.api_call_log`: provider, caller, endpoint, time, HTTP status and outcome (`ok`, `no_data`, `rate_limited`, `error`, or `claimed` when the run stopped before the result). The workflows log in one *Log API calls* node at the end of a run; VirusTotal is logged right after its call. The table is partitioned by month and kept 3 months, like `dns_queries`.

??? note "Callers, providers and alerts"

    | Caller | Providers |
    |---|---|
    | `main` | VirusTotal (IP, and the domain past the gate), Shodan, abuse.ch (ThreatFox, URLhaus), urlscan.io search, Gemini (one row per AI Agent run) |
    | `retro_hunt` | abuse.ch (ThreatFox, URLhaus), CERT Polska |
    | `deep_recon` | RDAP, crt.sh, urlscan.io (search, scan, every poll of the result, DOM), Gemini |
    | `blocklist_candidates` | Gemini (one row per batch) |
    | `prompt_eval` | Gemini (one row per question) |
    | `engram_review` | Gemini (one row per question) |
    | `simulator` | VirusTotal, abuse.ch |
    | `monitor` | VirusTotal quota (`virustotal_quota` — free, does not count against the quota) |

    *API Usage Monitor* runs every hour at :05: it stores VirusTotal's counter in `api_provider_quota` and sends **one e-mail per provider and UTC day** when its usage crosses `api_alert_threshold_pct` (80 %) of its daily limit (`vt_daily_limit`, `api_daily_limit_<provider>`; 0 = no limit). Only VirusTotal is stopped by its budget — the other providers are counted and alerted. The AI Config UI shows everything on the **API usage** page: today per provider and caller, per hour, the last 30 days, rate limits and errors.

**Planned and sent.** `api_call_log` is what the workflows say they did. [`egress`](docker-compose.md#the-way-out-of-n8n) counts what really left n8n. The page *API usage* shows both per provider and lists the refused requests; refused requests and clearly more sent than logged also go into the e-mail of the [health alerts](#health-alerts).

**Tokens and time.** A Gemini row also has the execution, the prompt version and the model. n8n shows token counts only in a finished execution, so *API Usage Monitor* reads them there once an hour through n8n's API and adds requests, tokens and time to the row. The page *API usage* compares prompt versions; the long-term numbers are in `cyber_sentinel_dw.fact_llm_daily`.

## Health alerts

Failure Guard sees runs that fail. What simply stops produces no error, so the *API Usage Monitor* also asks `health_alerts_due()` every hour and adds the answer to its e-mail. Each problem is sent once a day.

| Alert | When |
|---|---|
| DNS queries, Verdicts | a whole day (Europe/Warsaw) without one, found the next morning |
| Statistics | the nightly load of that day is missing |
| Certificate | less than 20 days left (the renewal starts at 30) |
| Certificate renewal, Database backup | no success for 3 days |
| Machine, value | the Incus host or a VM is over a limit: disk (`health_disk_max_pct`), memory (`health_memory_max_pct`), temperature (`health_temp_max_c`), wear of the SSD (`health_wear_max_pct`), age of the last VM backup (`health_backup_max_hours`); or the SSD reports that it is failing |
| Restart of machine | a machine has waited longer than 7 days for a restart after a security update, or has not answered for 3 days |
| Refused requests of n8n | `egress` refused a request in the last 24 hours |
| Requests not logged by n8n | clearly more requests left n8n in 24 hours than its workflows logged |
| Malicious domain in old DNS queries | [Retro hunt](#retro-hunt) found a new match |

The jobs on the host report to `cyber_sentinel_ai.host_status`; `health_alert_log` holds what was sent. When n8n itself is down there is no e-mail.

## Failure Guard

Every workflow above has *Failure Guard* as its Error Workflow (workflow settings). n8n starts it after each failed run. It reads the last `failure_guard_threshold` + 1 runs of that workflow through the n8n API:

??? note "When it stops a workflow, and what it needs"

    - the last `failure_guard_threshold` (10) runs all failed → the workflow is **deactivated** and **one e-mail** goes out with the failed node, the error and the time of the first failure;
    - a run still in flight after the stop finds that alert in `workflow_failure_alerts` and sends nothing; a successful run starts the count again.

    It needs no Vault: it uses the n8n credentials *Postgres account*, *SMTP account* and *n8n API (Failure Guard)* directly, and reads sender and recipient from `cyber_sentinel_ai.ops_settings`, which playbook 04.3 writes from `vault_n8n_user` / `vault_n8n_alert_to`. So it also works when Vault is sealed — the case that stopped the pipeline unnoticed for three days in November 2026. Every alert is stored in `workflow_failure_alerts`. After fixing the cause, activate the workflow again in n8n.

    n8n starts an Error Workflow **only while it is active**, and every import (04.6) deactivates it. Playbook 06.3 therefore activates Failure Guard and issues its API key (scopes `workflow:read`, `workflow:list`, `workflow:deactivate`, `execution:read`, `execution:list`; the old key is deleted) — run it after every 04.6. `00_main.yml` does.

## Secrets

The workflows read their secrets from HashiCorp Vault at run time. How they get there: [Secrets and TLS](secrets-and-tls.md#secrets).

The API keys are not among them: under `api-keys/` Vault holds only the text `injected-by-egress`, and [`egress`](docker-compose.md#the-way-out-of-n8n) puts the real key into the request. n8n's own Gemini credential holds the same text.

PostgreSQL and the e-mail server of the Failure Guard are encrypted credentials of n8n itself, written by playbook 06.2. No node reads their passwords from Vault.

??? note "Vault paths"

    | Vault path | Used for |
    |---|---|
    | `cyber-sentinel/api-keys/virustotal` | placeholder for VirusTotal |
    | `cyber-sentinel/api-keys/abuse/api-key` | placeholder for ThreatFox, URLhaus, MalwareBazaar (Sandbox Scan) |
    | `cyber-sentinel/credentials/gmail` | Email: SMTP login and alert recipient (`to`) |
    | `cyber-sentinel/credentials/pihole-api` | Pi-hole API |
    | `cyber-sentinel/api-keys/urlscanio/api-key` | placeholder for urlscan.io: search (main, Sandbox Scan), page scans (Deep Recon) and private scans (Sandbox Scan) |
    | `cyber-sentinel/api-keys/github/blocklists` | placeholder for the GitHub fine-grained token of sentinel-blocklists: Contents and Pull requests read/write (Blocklist Publish) |

    The n8n credentials needed by the AI and database nodes (Vault token, PostgreSQL, Gemini, SMTP) are created with fixed IDs by playbook 06.2, and the n8n API key of Failure Guard by playbook 06.3, so the imported workflows work without manual setup.
