# Evidence-Gated Incident Triage in Campus Networks with Carrier-Grade NAT

**Abstract.** An intrusion prevention system can report thousands of alerts against a single shared address. Carrier-grade network address translation (CGNAT) makes that address an unreliable unit for incident reconstruction. We describe a campus network triage workflow that uses port and time evidence to establish entity boundaries, maps alert behavior to ATT&CK with explicit abstention, and independently reviews attribution claims. A one-day replay contained 23,901 aggregated events and 1,057 reports. A coverage check found supporting report scope for all 3,485 related-event claims. Under the revised mapper and correlation criteria, the output changed from 67 to 7 candidate chains. A local SQLite case shows how the workflow can discover a new source schema and use an operator-confirmed field mapping to replay synthetic alerts. These results characterize coverage and triage volume. Labeled incident data are required to estimate detection accuracy.

## 1. Introduction

A public campus address can represent a fixed server, a temporary subscriber lease, or a CGNAT egress shared by many clients. The same external address may appear in unrelated alerts spread across accounts and time windows. A system that treats alert co-occurrence at that address as evidence of a single incident can combine distinct users or turn routine traffic into a multi-stage chain. CGN operational guidance identifies transport information and time as relevant fields for subscriber identification. [RFC 6888](https://www.rfc-editor.org/rfc/rfc6888.html#section-4)

We address three operational questions. Which entity has enough evidence for a report? Which ATT&CK technique, if any, does an observed alert support? Which ordered events merit joint review? The workflow exposes the evidence used at each step. This lets an operator inspect an attribution without accepting every behavior label or chain classification.

## 2. Architecture

The workflow combines three data planes. The traffic plane supplies IPS alerts, NAT translations, DNS telemetry, and sessions. The identity plane supplies account leases and authentication records. The device plane supplies infrastructure inventory and link-layer observations. Port and time constraints connect records across planes. Shared addresses require narrower evidence than dedicated hosts. If a destination is missing and the system falls back to a port match, the fallback window is capped at 60 seconds. Concurrent candidates remain unresolved when the available evidence cannot distinguish them.

![Figure 1. Telemetry flows through attribution, ATT&CK mapping, correlation, and review.](architecture.png)

*Figure 1. Attribution supplies the entity boundary. ATT&CK mapping supplies behavior candidates. The correlation engine requires both evidence streams for cross-stage triage.*

The agent workflow routes cases to isolated workers. A separate reviewer checks claims against tool receipts available to the current investigation. The resulting report can retain uncertainty about an account or device while still recording observed traffic. The design supports operator-triggered evidence review through the report and chain interfaces.

## 3. Context-Checked ATT&CK Mapping

The mapper normalizes vendor alert names, splits common naming conventions, and compares behavior terms and word pairs against a compact set of labeled examples. Features shared across many classes carry less weight. The winning class must meet a minimum match score and exceed the runner-up by a minimum margin. A process-local cache reuses the classification for recurring signatures. Each event is still checked against its own direction, ports, transport, and available application metadata.

The amount of evidence determines the specificity of the result. An observed controller callback can support the command-and-control tactic. An application-layer technique needs supporting protocol context. An internal service scan maps to discovery, and password guessing remains credential access when observed inside the enterprise. A bare vendor anomaly or CVE identifier yields an unmapped record. Unmapped records remain visible to event-level triage and supply no stage evidence to the correlator. These mappings follow Enterprise ATT&CK v20.1. [MITRE ATT&CK version history](https://attack.mitre.org/resources/versions/)

The correlator groups events by the supported entity and evaluates time order, blocking action, and direction. A single callback paired with a later inbound attempt remains a single-stage alert for chain accounting. An active post-compromise candidate requires more than one distinct qualified outbound behavior. IPS alerts show observed signatures and enforcement decisions. Confirming compromise requires additional evidence, such as independent host or forensic observations.

## 4. One-Day Campus Replay

The local snapshot covers November 2, 2026. It contains 23,901 aggregated events and 1,057 reports with evidence files. The report-scope check verified coverage for 3,485 events marked as related. It evaluates whether a report covers the stored event scope, including applicable addresses, ports, and time windows. Independent analyst labels would be required to estimate attribution error and the effect of individual data planes.

| Observation | Replayed rule baseline | Context-checked replay |
| --- | ---: | ---: |
| Aggregated events | 23,901 | 23,901 |
| Reports | 1,057 | 1,057 |
| P0 and P1 reports | 14 and 65 | 5 and 47 |
| Emitted chain candidates | 67 | 7 |
| Strict inbound-to-C2 closed-loop candidates | 0 | 0 |
| Pivot candidates | 10 | 6 |
| Active post-compromise candidates | 9 | 0 |

*Table 1. Counts use the same stored snapshot and report set. Variant changes include both mapping and correlation gates.*

![Figure 2. Reported historical count and the two locally replayed chain counts.](replay_counts.png)

*Figure 2. The 964-candidate count was recorded in the project progress report. The local comparison reproduces the 67-candidate rule baseline and the revised output of 7 candidates.*

The revised mapper assigned a tactic to 5,918 events and a technique to 5,875. The chain output comprised six pivot candidates and one multi-stage implant attempt. The decrease in emitted candidates and high-priority reports shows the effect of requiring stronger evidence. A labeled review of the suppressed reports and retained candidates is needed to measure the corresponding precision and recall. The historical 964-candidate count has no replay artifacts in the local project snapshot.

## 5. Controlled Migration to SQLite

We created a single local database containing one generated table with ten columns and five synthetic alerts. The workflow discovered the SQLite file, registered it, enumerated and inspected the unknown table, saved and reloaded an operator-confirmed field mapping, and read the alerts through its read-only query interface. A fixture adapter converted the mapped fields to the common event schema. Replay produced one ordered synthetic closed loop. An unknown alert remained unclassified, and a host with the reverse ordering produced no chain. The source database bytes were identical before and after the run. This case measures local connector and schema portability under controlled conditions.

## 6. Evaluation Extensions and Conclusion

| Evaluation | Controlled change | Measure |
| --- | --- | --- |
| Attribution | Add authentication and device evidence to the same flow and NAT inputs | Adjudicated precision, unresolved rate, cross-account error |
| Mapping | Compare keyword baseline, exemplar candidates, and context-checked candidates with a fixed correlator | Tactic and technique precision, coverage, abstention, signature-family holdout recall |
| Correlation | Toggle entity isolation and post-compromise timing checks one at a time | Candidate volume, adjudicated false merges, missed chains |
| Migration | Use additional source schemas with the same synthetic incidents | Field-mapping effort, preserved labels, and reproducibility |

*Table 2. Proposed controlled comparisons. Table 1 contains the completed snapshot replay.*

The workflow separates who or what can be attributed, what behavior the records support, and which observations can be treated as one incident candidate. The one-day replay establishes reproducible workload and coverage counts. An independently labeled multi-day sample would support claims about operational accuracy and the effects of each system component.

## Reproduction files

- [Snapshot replay](replay.py) and [aggregate replay results](semantic_replay.json).
- [SQLite migration fixture](sqlite_migration.py) and [experiment results](sqlite_migration.json).
- [Vector architecture figure](architecture.pdf) and [vector chain-count figure](replay_counts.pdf).

The draft uses a tutorial systems-and-evaluation structure. Its two figures and two tables fit IEEE Network's combined limit of six. The main body fits its 4,500-word limit. [IEEE Network author guidelines](https://www.comsoc.org/publications/magazines/ieee-network/policies-guidelines#author)
