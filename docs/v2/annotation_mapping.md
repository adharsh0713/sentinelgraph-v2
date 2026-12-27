# Annotation mapping: Unraveled labels to ATT&CK

Unraveled (DAPT2021) labels every processed flow with four fields. This
document defines their semantics and the explicit mapping to MITRE ATT&CK
used by this project. Counts and coverage are in `dataset_audit.md`; this
file is the semantic contract. Stage prediction using these labels is
exploratory research only and supports no validated MITRE progression
claim (accepted scope, 2026-12-27). ATT&CK version pinned for v2: **v15.1**
(enterprise matrix). If the mapping is revised, the version and the change
are recorded here, not silently edited.

## The four label fields

- **Activity** — the named attacker activity the flow belongs to (for benign
  flows, `Normal`). Values mix ATT&CK technique names (e.g. `Valid Accounts`)
  with descriptive activity names that are not ATT&CK techniques (e.g.
  `Maintain Access`, `Encrypted Channel: Symmetric Cryptography`). Activity
  is therefore *not* a clean technique label; see the mapping table below.
- **Stage** — attacker progress stage as distributed: `Reconnaissance`,
  `Establish Foothold`, `Lateral Movement`, `Data Exfiltration`, `Cover up`,
  or `Benign`. (Catalogue descriptions listing a `Maintain Access` stage do
  not match the distributed flows; `Maintain Access` is an Activity value.)
  Stages are campaign phases defined by the dataset authors, not ATT&CK
  tactics.
- **DefenderResponse** — in the distributed flows only `Benign` and
  `Detected` occur, and `Detected` is exactly the Reconnaissance flows
  (34,796); there is no `Mitigated` value. It is a deterministic function of
  Stage, carries no independent defender signal, and is **never a model
  feature**.
- **Signature** — attacker group responsible as distributed: `AA`
  (amateur attacker, reconnaissance only), `APT`, `None` for benign, and 7
  flows with `nan`. No skilled-hacker signature occurs in the flow labels.
  Signature identity is **never a model feature**; it exists for
  campaign-level splitting and per-campaign evaluation only.

## Stage to ATT&CK tactic mapping

| Dataset stage | ATT&CK tactic(s) | Mapping quality |
| --- | --- | --- |
| Reconnaissance | Reconnaissance (TA0043) | Direct, but note ATT&CK Reconnaissance is pre-compromise; in-network scanning would be Discovery (TA0007). Ambiguous without per-activity detail. |
| Establish Foothold | Initial Access (TA0001), possibly Execution (TA0002) | Approximate. Observed activities are Encrypted Channel (C2) and one Hijack Execution Flow variant, which are not initial-access techniques; the stage label is broader than its activities. |
| Lateral Movement | Lateral Movement (TA0008) | Approximate in practice: 27,128 of 27,445 flows are `Maintain Access` activity, which is Persistence/C2 behaviour filed under this stage. |
| Data Exfiltration | Exfiltration (TA0010) | Approximate: activities include Data Transfer Size Limits and Unsecured Credentials alongside Exfiltration over C2 Channel. |
| Cover up | Defense Evasion (TA0005) | Approximate. Sole activity is Remove Traces; 362 flows in one window. |
| Benign | — | No tactic. |

Notable absences: the stage set has no explicit **Persistence (TA0003)**,
**Collection (TA0009)**, **Privilege Escalation (TA0004)**, **Credential
Access (TA0006)**, **Discovery (TA0007)**, **Command and Control
(TA0011)**, or **Impact (TA0040)** stage, even though persistence and C2
behaviour dominate the flow counts under other stage names. Any progression
claim is therefore capped at the five annotated stages; the project must
not report ATT&CK tactic progression beyond what this mapping supports.

## Activity to ATT&CK technique mapping

Populated from the audit's observed Activity values (see
`dataset_audit.md`). Rules:

- An Activity value that exactly names an ATT&CK technique maps to that
  technique, with its tactic(s) recorded.
- Descriptive values that name a stage or a mechanism rather than a
  technique are marked **unmapped** and excluded from technique-level
  targets; they may still support exploratory dataset-native stage prediction.
- Values that could correspond to several techniques are marked
  **ambiguous** with the candidates listed; they are not force-mapped.

Observed Activity values from the Phase 1 audit (malicious flows only):

| Activity | Flows | Stage(s) | ATT&CK mapping |
| --- | ---: | --- | --- |
| Maintain Access | 27,128 | Lateral Movement | Unmapped (descriptive; persistence/C2 behaviour, no single technique) |
| Encrypted Channel: Symmetric Cryptography | 27,111 | Establish Foothold | T1573.001 Encrypted Channel: Symmetric Cryptography (TA0011) |
| Bruteforce: Password Guessing | 22,656 | Reconnaissance | T1110.001 Brute Force: Password Guessing (TA0006) — note stage says Reconnaissance, tactic is Credential Access |
| Active Scanning: Scanning IP Blocks | 11,450 | Reconnaissance | T1595.001 Active Scanning: Scanning IP Blocks (TA0043) |
| Data Transfer Size Limits | 6,988 | Data Exfiltration | T1048.003 Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol is *not* implied; the name matches T1030 Data Transfer Size Limits (TA0010) |
| Remote System Discovery | 1,002 | Reconnaissance 685, Lateral Movement 317 | T1018 Remote System Discovery (TA0007) |
| Exfiltration over C2 channel | 446 | Data Exfiltration | T1041 Exfiltration Over C2 Channel (TA0010) |
| Remove Traces | 362 | Cover up | Ambiguous: cf. T1070 Indicator Removal (TA0005); exact sub-technique not annotated |
| Unsecured Credentials | 88 | Data Exfiltration | T1552 Unsecured Credentials (TA0006); sub-technique not annotated |
| Hijack Execution Flow: Path Interception by PATH Environment Variable | 7 | Establish Foothold | T1574.007 Hijack Execution Flow: Path Interception by PATH Environment Variable (TA0003/TA0004) |
| Active Scanning: Vulnerability Scanning | 5 | Reconnaissance | T1595.002 Active Scanning: Vulnerability Scanning (TA0043) |

Two structural facts follow. First, Activity nearly determines Stage, so
stage progression and activity progression are almost the same target here;
reporting both as independent results would double-count. Second, several
activity-to-tactic mappings contradict their stage's tactic (brute force
under Reconnaissance, C2 under Establish Foothold, maintain-access under
Lateral Movement), which is why stage labels and ATT&CK labels are kept as
separate label spaces in this project and never merged silently.
