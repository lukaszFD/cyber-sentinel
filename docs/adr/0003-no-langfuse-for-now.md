# 0003: No Langfuse for now

**Status:** Accepted · **Decided:** 2026-12-11 · **Recorded:** 2026-12-31

## Context

Langfuse records calls to language models and keeps prompt versions. The questions it answers are ours too: which prompt gave this verdict, and is the new version better?

## Decision

Langfuse is not part of the stack. Prompts, verdicts with the prompt version and the evidence stay in PostgreSQL. The panel shows them, and the [verdict review](../ai-pipeline.md) compares prompt versions with labels set by a person.

## Consequences

- There is one place that says which prompt is active.
- No extra copy of the visited domains exists in another service.
- We have no traces of single steps inside an n8n run. Where they are needed, the execution list of n8n has to do.

## Alternatives

- **Langfuse on our own server:** needs about 21 GB of memory with its databases, more than the whole production machine has.
- **Langfuse Cloud:** no memory needed, but the domains visited at home would leave the house.
- **Arize Phoenix:** one small container. It may be tried on dev as an experiment, and a new record would follow.
