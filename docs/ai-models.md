# AI Models and Limits

Which AI Cyber Sentinel uses, what it may do, what leaves the house, and when it is switched off. How it works step by step is on [AI Pipeline](ai-pipeline.md).

## What the AI may do

| May | May not |
|---|---|
| **Main agent:** propose a score that differs from the rule engine's score by at most `ai_max_deviation` points (default 1). The workflow clamps any larger move. | change a score beyond that limit, block a domain by itself, or change settings, prompts or data |
| **Main agent:** read past verdicts through the PGVector tool (`verdict_vectors`, read-only) | call anything else: the vector store is its only tool |
| **Deep Recon:** propose a score within `recon_max_deviation` of the verdict. The proposal is stored and shown, and **never changes the verdict**. | act on the page it reads: the page text is untrusted data, and the analyst has no tools |
| **Blocklist classifier:** classify candidate domains. Results at or above `blocklist_ai_min_confidence` wait for the owner's approval on the Blocklists page. | publish to a blocklist: publishing needs the owner's approval and a merged pull request |
| **Engram analyst:** group and explain what Sentinel Engram found, and propose one of four actions for a finding | do any of them, name a finding it was not given, or choose an action that does not fit the rule: such an answer is not used |

Pi-hole auto-blocking (`pihole_block_enabled`, `pihole_block_min_vt_malicious`) needs enough VirusTotal detections and a final score of at least `pihole_block_min_score`; trusted providers are never blocked. So the AI influences the e-mail alert and the block, in both cases by at most `ai_max_deviation` points.

Try the settings page yourself: [AI Config UI demo with sample data](demo/ai-config/index.html).

## Models

| Use | Model | Where | Settings |
|---|---|---|---|
| Main verdict (AI Agent) | Google Gemini, setting `ai_model` (default `gemini-3.1-flash-lite`) | *Automated Domain & IP Reputation Guard*, node *Google Gemini Chat Model* | temperature 0.2, at most 2048 output tokens, at most 5 agent iterations, structured output |
| Deep Recon analyst | setting `ai_model` | *Deep Recon*, node *Recon analyst* | structured output, no tools |
| Blocklist classifier | setting `ai_model` | *Blocklist Candidates*, node *Blocklist classifier* | structured output, no tools |
| Engram analyst | setting `ai_model` | *Engram Review*, node *Engram analyst* | structured output, no tools |
| Vector memory | Gemini embeddings (node default model, 3072 dimensions) | *Automated Domain & IP Reputation Guard*, *Embeddings Google Gemini* nodes | `cyber_sentinel_ai.verdict_vectors` (`vector(3072)`). Changing the embedding model means emptying this table. |

The chat model has one source: `ai_settings.ai_model`, edited in the AI Config UI (Settings, step 4 *AI model*). All workflows call `models/` + that name, and the same name is stored as `ai_model` in `verdict_audit`, `deep_recon` and `blocklist_classifications`, so every verdict records the model that gave it ([#144](https://github.com/lukaszFD/cyber-sentinel/issues/144)). The database accepts only Gemini model ids (`gemini-…`). The embedding model of the vector memory is separate and stays the node default.

## Prompts

Every prompt is versioned in Postgres. Exactly one version of each is active, chosen in the AI Config UI:

| Prompt | Table | Version a fresh install starts with |
|---|---|---|
| Main AI Agent | `cyber_sentinel_ai.prompt_templates` | 1.0 |
| Deep Recon analyst | `cyber_sentinel_ai.recon_prompt_templates` | 2.0 |
| Blocklist classifier | `cyber_sentinel_ai.blocklist_prompt_templates` | 1.0 |

The prompt of the Engram analyst is part of `engram_claim()` in `db_engram.sql`; `engram_reports.prompt_version` records its version.

An environment can run a newer version activated in the UI. The active version on prod is what the AI Config UI shows there.

A new version is first compared with the old one on known cases: [Prompt tests](ai-pipeline.md#prompt-tests).

Rules for versions: one change per version; `notes` holds the hypothesis; a version is never edited after it has been used; rollback means activating the previous version.

A version that produced verdicts is locked ([#75](https://github.com/lukaszFD/cyber-sentinel/issues/75)): its text cannot be changed and it cannot be deleted, active or not; only the note stays editable. "Used" means referenced by `verdict_audit`, `deep_recon` or `blocklist_classifications`, or by the long-term facts in `cyber_sentinel_dw.fact_verdict`, so the lock survives a verdict reset and the 3-month retention. The AI Config UI shows *used · N* and offers *Copy to new version*; guard triggers in the database enforce the same rule.

Each main verdict records `prompt_sha256`, the hash of the template text it was given (the same hash as `cyber_sentinel_dw.dim_prompt`), and `proposed_score`, the model's own score before the workflow clamps it to `ai_max_deviation`.

## Data sent to Gemini

**What leaves the house:**

| Workflow | Sent to Gemini |
|---|---|
| Main verdict | the observable: domain, its IP, how many DNS queries, first and last seen; the CTI evidence (VirusTotal, ThreatFox, URLhaus, urlscan.io, Shodan, without raw payloads); the rule engine's result; past verdicts found in vector memory. The verdict text is also sent to Gemini embeddings to be stored in vector memory. |
| Deep Recon | the verdict's domain and IP and its primary evidence; RDAP and crt.sh facts; up to 6000 characters of the page text as urlscan.io saw it (a third-party page, not household data) |
| Blocklist classifier | candidate domains and how many devices asked for each (`client_count`) |
| Engram Review | up to 30 findings of Sentinel Engram: rule, blocklist names, score, counts and dates. The name only for a domain that has an AI verdict, or that is on a public list and was not asked for by an excluded device only. Every other domain is sent as `domain-7`. |

**What is not sent:** which device asked (`source_ip` of `dns_queries`), the household's IP addresses, secrets, and the content of anyone's traffic. Only domains the network resolved leave, with counts and timestamps.

**Why this is accepted:** domains the household resolves are personal data about its members: they show which sites and services they use. They go to Gemini because judging an unknown domain needs a model that can read the CTI evidence. Three things limit what is sent:

- **Only after the VirusTotal gate.** In the main workflow only domains with at least `vt_gate_min_malicious` detections reach the AI. Clean traffic (the vast majority) is scored by rules only and never sent.
- **Allow-list.** Tranco top domains and the allow-list are skipped before any API call.
- **Excluded devices.** Domains only an excluded device asks for, such as a work laptop, are skipped too (AI Config UI → Allow-list).
- **Owner's own key.** Gemini is used through the owner's own API key; Google's API terms apply to that key.

The accepted risk is reviewed with the kill criterion below.

## When the AI is switched off

**Proposed, to be confirmed by the owner in #78:** switch the main AI off and fall back to rule-only scoring when any of these holds:

- for **3 days in a row**, more than **20 %** of the observables sent to the AI end with `ai_status = failed` (no valid answer);
- the AI moves the score by the full `ai_max_deviation` in **more than 50 %** of verdicts for a week (it argues against the rules instead of refining them);
- a prompt-injection case from the golden set ([#80](https://github.com/lukaszFD/cyber-sentinel/issues/80)) changes a score.

**How to switch:**

| Goal | Setting (AI Config UI) | Effect |
|---|---|---|
| Scores by rules only | `ai_max_deviation = 0` | The AI can no longer move any score. The call to Gemini still happens, so data is still sent. |
| Stop Deep Recon | `recon_enabled = 0` | no recon calls |
| Stop blocklist classification | `blocklist_ai_enabled = 0` | no classifier calls |
| Stop the Engram analyst | `engram_ai_enabled = 0` | no call; the report only lists the findings |
| Stop the AI in the main workflow, keep rule-based verdicts | `ai_enabled = 0` | No call to Gemini from the main workflow: no data sent, scores come from the rules, alerts still go out for high rule scores ([#117](https://github.com/lukaszFD/cyber-sentinel/issues/117)). |
| Stop all calls from the main workflow | unpublish *Automated Domain & IP Reputation Guard* in n8n | no new verdicts at all, rules included |

When the kill criterion is met, `ai_enabled = 0` is the first step: the pipeline keeps working on rules alone.

## Owner

One owner: the maintainer of this repository, who runs every environment (dev, prod). The owner activates prompt versions, changes AI settings in the AI Config UI, and decides on the kill criterion below. There is no other user of the AI output: verdicts and e-mails go to the owner only.

This page is the *govern* part of the AI observability epic ([#72](https://github.com/lukaszFD/cyber-sentinel/issues/72)), following the NIST AI RMF and ISO/IEC 42001.
