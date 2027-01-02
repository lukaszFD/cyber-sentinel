# 0005: Sentinel Engram hands in its findings

**Status:** Accepted · **Decided:** 2027-01-01 · **Recorded:** 2027-01-02

## Context

An AI agent is to look for anomalies in the history that Sentinel Engram keeps. The VM of Engram runs only for a short time, about once a week, when the owner starts it. Until now Engram only read from Cyber Sentinel, and n8n has no way into the home network.

## Decision

Engram looks for the anomalies itself, with fixed rules, at the end of its sync. It hands them in through the SSH tunnel it already uses, with a database role of its own that can run one function and nothing else. The findings wait in tables. The n8n workflow takes them from there, as in [0002](0002-queue-in-the-database.md), and asks the AI once per report to group and explain them.

## Consequences

- Engram can be switched off right after its sync. The report comes from Cyber Sentinel.
- No new port, firewall rule or internet address. n8n still cannot reach Engram.
- Engram is no longer read only towards Cyber Sentinel. The function checks every field, accepts only known rules and facts, and has a daily limit.
- The AI explains findings, it does not search. A new kind of anomaly needs a new rule.
- The AI only proposes. A decision is recorded and changes nothing by itself.

## Alternatives

- **n8n queries the Engram database:** the agent could ask its own questions, but it needs a way from n8n into the home network, and Engram is off most of the time.
- **The AI runs in Engram:** a second Gemini key and a second way out to the internet, without the limits and logs of Cyber Sentinel.
- **Engram sends the e-mail itself:** no tables in Cyber Sentinel, but the mail password would be in one more place and there would be no page for decisions.
