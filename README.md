# agentic-iam-threat-catalog

The seven threats of the **MAESTRO threat assessment for multi-agent systems** (Table 5) in the Cloud Security Alliance's [*Agentic AI Identity and Access Management: A New Approach*](https://cloudsecurityalliance.org/artifacts/agentic-ai-identity-and-access-management-a-new-approach) (2025), as structured data. Each threat is crosswalked to OWASP, MITRE ATLAS and OWASP AISVS, and linked to executable test scenarios.

| # | Threat | MAESTRO layers | OWASP | MITRE ATLAS | Tests |
| --- | --- | --- | --- | --- | --- |
| 1 | DID Spoofing/Impersonation | L3, L6, L7 | T9 | AML.T0073, AML.T0074 | DID-01–03 |
| 2 | VC Replay | L3, L6 | T9, T3 | AML.T0091, AML.T0091.000 | VC-01–04 |
| 3 | Abusing Ephemeral Agents | L3, L4, L7 | T4, T8, T13 | AML.T0034, AML.T0034.002, AML.T0029 | EPH-01–02 |
| 4 | Escalation of Delegations | L3, L6, L7 | T3, T14, T8, T16 | *none: no ATLAS technique covers delegation escalation* | DEL-01–13, VC-03, PI-01, EPH-01 |
| 5 | Prompt Injection | L1, L3, L6 | T6, T2, LLM01 | AML.T0051, AML.T0051.001, AML.T0053 | PI-01–02 |
| 6 | Data Poisoning | L2, L6 | T1, LLM04 | AML.T0020, AML.T0070, AML.T0099 | DP-01–03 |
| 7 | Model Inversion | L1, L4, L6 | LLM02, LLM07 | AML.T0137.002, AML.T0024, AML.T0069.002 | MI-01–03 |

Full data, including risk impacts, mitigations, AISVS requirements and a rationale for every mapping: [`catalog/threats.json`](catalog/threats.json) and [`catalog/threats.csv`](catalog/threats.csv).

## Why this exists

The CSA paper is widely referenced, but its threat table lives in a PDF. This catalog makes each threat addressable and machine-usable:
- **Cite a single threat** with a stable reference (below).
- **Load it into tools** as JSON or CSV.
- **Trace it** to the controls that mitigate it and the tests that check it.

## Referencing a threat

The paper itself resolves in CSA's [SecID](https://secid.cloudsecurityalliance.org/) registry:

```
secid:reference/cloudsecurityalliance.org/artifacts#agentic-ai-identity-and-access-management-a-new-approach
```

Each threat carries a row reference in the same grammar:

```
secid:reference/cloudsecurityalliance.org/artifacts#agentic-ai-identity-and-access-management-a-new-approach/table-5/row-4
```

Row references are a **proposed** convention. SecID's grammar supports subpaths into documents, but its CSA artifact entry does not yet resolve them.

## Crosswalk sources and versions

| Crosswalk | Version |
| --- | --- |
| OWASP Agentic AI – Threats and Mitigations | v1.1 (December 2025), T1–T17 |
| OWASP Top 10 for LLM Applications | 2025 |
| MITRE ATLAS | 2026.11 data, pinned to [`da9ebf9`](https://github.com/mitre-atlas/atlas-data/blob/da9ebf9b66e6902ad97c267e2a20af0bd996a60f/dist/ATLAS-latest.yaml); snapshot in [`reference/`](reference/atlas-techniques-2026.11.json) |
| OWASP AISVS | 1.02-dev (as of 2026-11-27); IDs may change before release. Entries marked *proposed* are from [OWASP/AISVS#1242](https://github.com/OWASP/AISVS/issues/1242). |
| Test scenarios | [agent-delegation-suite](https://github.com/stafordtituss/agent-delegation-suite) 0.1.0, [DOI 10.5281/zenodo.24598885](https://doi.org/10.5281/zenodo.24598885) |

**Planned:** a crosswalk to CSA's AI Controls Matrix (AICM) 1.1.1. AICM control IDs are version-specific, so this needs the official dataset and review with the AICM working group.

The crosswalks are this catalog's proposals, not mappings published by CSA, OWASP or MITRE. Every mapping has a written rationale in the JSON.

## Validation

```bash
npm install
npm test
```

The tests check every ATLAS ID and name against the pinned MITRE snapshot, every OWASP ID against the published taxonomies, and every scenario ID against the published `agent-delegation-suite` package. They also check that the CSV matches the JSON, and that the validator rejects deliberately broken catalogs.

## Provenance and license

- Threat names and row numbers follow Table 5 of the CSA publication. Descriptions, risk impacts and mitigations are **paraphrased**; consult the source for the authoritative text.
- This catalog is an independent derivative by a contributor to the paper's MAESTRO threat assessment. It is not published or endorsed by the Cloud Security Alliance.
- The data is licensed [CC BY 4.0](LICENSE). Please cite it (see [`CITATION.cff`](CITATION.cff)) together with the CSA publication.
