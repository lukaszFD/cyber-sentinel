# Animated architecture diagrams (Mermaid + D2)

Replace the static `cyber_sentinel_flow.svg` on the Architecture page with two animated diagrams. A **D2** diagram walks through one DNS query step by step and loops. A **Mermaid** diagram shows the whole component map with all edges animated at once, with edge speed matching how slow each hop really is. Both go into tabs on `docs/architecture.md`. Neither needs a CI build step.

- [ ] Mermaid component map with animated edges in `docs/architecture.md`
- [ ] D2 source `docs/diagrams/dns_flow.d2` with one step per pipeline hop
- [ ] Render D2 to light and dark animated SVGs, committed to `docs/assets/`
- [ ] Tabs on the Architecture page (step by step / component map / static)
- [ ] Short "how to re-render" note in this file or `CLAUDE.md`

## Why two diagrams

| | D2 (step by step) | Mermaid (component map) |
|---|---|---|
| Shows | Path of one query, one hop at a time | Every component and connection at once |
| Animation | Steps change every ~1.5 s, then the loop restarts | Dashed edges flow continuously, at `fast` or `slow` speed |
| Source | `docs/diagrams/dns_flow.d2` | Inline in `architecture.md` |
| Build | `d2` CLI on the dev machine, SVG committed | Nothing; Material renders it in the browser |
| Dark mode | Two SVGs + `#only-light` / `#only-dark` | Automatic (Material theme) |

## Current state

- `mkdocs.yml` already has `pymdownx.superfences` with the `mermaid` custom fence, and `pymdownx.tabbed` (`alternate_style: true`).
- Material 9.8 loads `mermaid@11` from unpkg. Mermaid 11 supports animated edges, so nothing new is needed.
- `architecture.md` embeds `assets/cyber_sentinel_flow.svg` as an `<img>` (with glightbox zoom).
- Docs go to `gh-pages`. No docs workflow in `.github/workflows/`.

## Stage 1: Mermaid component map

Edges get an ID (`e1@-->`), and the ID gets an animation: `e1@{ animate: true }`, `e1@{ animation: fast }` or `e1@{ animation: slow }`.

Speed rule:

- `fast`: local hops (DNS, log processing, DB reads and writes, Pi-hole API)
- `slow`: external APIs and the LLM (VirusTotal, Shodan, ThreatFox, URLhaus, urlscan.io, Gemini, e-mail)

Draft to start from (to be checked against the current n8n workflows):

````markdown
```mermaid
flowchart LR
    subgraph capture[DNS capture]
        client[LAN client] e1@--> pihole[Pi-hole]
        pihole e2@--> unbound[Unbound]
        pihole e3@--> logproc[dns_log_processor]
    end

    subgraph storage[PostgreSQL 16 + pgvector]
        dnsq[(dns_queries)]
        ai[(cyber_sentinel_ai)]
    end

    subgraph pipeline[n8n: Reputation Guard]
        claim[claim_next_observable] --> gate{VT gate}
        gate -->|above| enrich[Enrich]
        enrich --> score[compute_threat_score]
        score --> agent[Gemini agent]
    end

    subgraph cti[CTI sources]
        vt[VirusTotal]
        shodan[Shodan InternetDB]
        tf[ThreatFox / URLhaus / urlscan.io]
    end

    logproc e4@--> dnsq
    dnsq e5@--> claim
    ai e6@-.->|config, prompt| pipeline
    gate e7@<--> vt
    enrich e8@<--> shodan
    enrich e9@<--> tf
    agent e10@<-->|historical_verdicts| ai
    agent e11@--> verdict[(verdict + embedding)]
    verdict e12@--> mail[E-mail alert]
    verdict e13@--> deny[Pi-hole denylist]
    deny e14@--> pihole

    vault[HashiCorp Vault] -.->|API keys| pipeline
    ui[AI Config UI] -.-> ai

    e1@{ animation: fast }
    e2@{ animation: fast }
    e3@{ animation: fast }
    e4@{ animation: fast }
    e5@{ animation: fast }
    e6@{ animation: fast }
    e7@{ animation: slow }
    e8@{ animation: slow }
    e9@{ animation: slow }
    e10@{ animation: slow }
    e11@{ animation: fast }
    e12@{ animation: slow }
    e13@{ animation: fast }
    e14@{ animation: fast }
```
````

Checks:

- [ ] `mkdocs serve`: diagram renders, edges move, no errors in the browser console
- [ ] Readable in both themes (slate and default)
- [ ] Readable on a narrow screen. If not, switch `LR` to `TB`.

## Stage 2: D2 step-by-step flow

### Install

- macOS: `brew install d2`
- Linux: `curl -fsSL https://d2lang.com/install.sh | sh -s --` (read the script first)
- Check: `d2 --version`

### Source: `docs/diagrams/dns_flow.d2`

The base diagram has every node and edge in a neutral style. Each step under `steps` highlights one edge. Steps inherit from the previous step, so each step also resets the edge highlighted before it.

Steps (follow the order in `architecture.md`, sections 1 and 2):

1. Client → Pi-hole: DNS query
2. Pi-hole → Unbound: recursive resolve
3. Pi-hole → `dns_log_processor`: `pihole.log`
4. `dns_log_processor` → `dns_queries`
5. `dns_queries` → n8n: `claim_next_observable()`
6. n8n → VirusTotal: gate (clean → closed, loop ends here)
7. n8n → Shodan / ThreatFox / URLhaus / urlscan.io: enrich
8. n8n → PostgreSQL: `compute_threat_score()`
9. n8n → Gemini agent ↔ `historical_verdicts`
10. Verdict + embedding → PostgreSQL
11. Act: e-mail and/or Pi-hole denylist

Skeleton:

```d2
direction: right

client: LAN client
pihole: Pi-hole
unbound: Unbound
logproc: dns_log_processor
pg: PostgreSQL {shape: cylinder}
n8n: n8n Reputation Guard
vt: VirusTotal
gemini: Gemini agent

client -> pihole: query
pihole -> unbound: resolve
pihole -> logproc: pihole.log
logproc -> pg: dns_queries
pg -> n8n: claim_next_observable
n8n -> vt: gate
n8n -> gemini: evidence + rule score

steps: {
  1: {
    (client -> pihole)[0].style: {stroke: "#e53935"; stroke-width: 3; animated: true}
  }
  2: {
    (client -> pihole)[0].style: {stroke: "#9e9e9e"; stroke-width: 1; animated: false}
    (pihole -> unbound)[0].style: {stroke: "#e53935"; stroke-width: 3; animated: true}
  }
  # ... one block per step
}
```

Use `d2 --watch docs/diagrams/dns_flow.d2` while editing. It opens a live preview.

### Render

D2's dark theme follows `prefers-color-scheme` (the OS setting), not Material's theme toggle. So render two files and let Material choose:

```bash
d2 --animate-interval=1500 --theme=0   docs/diagrams/dns_flow.d2 docs/assets/dns_flow_light.svg
d2 --animate-interval=1500 --theme=200 docs/diagrams/dns_flow.d2 docs/assets/dns_flow_dark.svg
```

Keep both commands in `scripts/render_diagrams.sh`, so a re-render is one command. The rendered SVGs are committed. Neither the build nor `gh-deploy` needs `d2`.

Checks:

- [ ] Both SVGs loop through all steps and restart
- [ ] Interval feels right (1200–2000 ms). Adjust `--animate-interval`.
- [ ] Glightbox zoom still works on the animated SVG
- [ ] File size is reasonable (an animated SVG holds every step)

## Stage 3: Architecture page

Replace the single image under `# Architecture` with tabs:

````markdown
=== "Data flow — step by step"

    ![Data flow, step by step](assets/dns_flow_light.svg#only-light){ width="900" }
    ![Data flow, step by step](assets/dns_flow_dark.svg#only-dark){ width="900" }

=== "Component map"

    ```mermaid
    flowchart LR
        ...
    ```

=== "Static"

    ![Cyber Sentinel — data flow and decision points](assets/cyber_sentinel_flow.svg){ width="900" }
````

Decide after review whether to keep the "Static" tab or delete `cyber_sentinel_flow.svg`.

## Risks

- **Mermaid version is not pinned.** Material loads the latest `mermaid@11`, so rendering can change without a commit. If it breaks, pin a version through `extra_javascript`.
- **Mermaid inside a hidden tab.** Diagrams in a non-active tab can render with wrong sizes. If that happens, make the Mermaid tab the first one, or check that Material re-renders it on tab switch.
- **D2 step syntax.** Edge references (`(a -> b)[0]`) and step inheritance are the fiddly part. Check against the current D2 docs before writing all 11 steps.
- **No interaction.** Both diagrams only animate. Click-to-explain or play/pause would need an inline SVG and JavaScript. Out of scope here.
- **Keeping it current.** When the pipeline changes, update both diagrams together with the text (`CLAUDE.md`: "When behaviour changes, update the related page in `docs/`").

## Delivery

- Epic: this file's summary and checklist (`type:epic`, `area:docs`). Tasks become sub-issues.
- Branch: `YYYYMMDD_animated_architecture_diagrams`
- PR title: `docs(architecture): animated data flow diagrams (Mermaid + D2)`
- Order: Stage 1 (works on its own) → Stage 2 → Stage 3. Stages 1 and 3 can go in one PR if Stage 2 is not ready yet: in that case, add only the Mermaid tab next to the static image.
