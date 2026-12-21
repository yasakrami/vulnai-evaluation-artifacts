# Evaluation artifacts: A Multi-Source Vulnerability Intelligence Platform for Prioritization, Posture Assessment, and Attack-Chain Analysis

This repository holds the evidence behind the experimental results (Section VII, Experiments 1-5) of the
manuscript submitted to IEEE Access. It is provided for evaluation by the editor and reviewers.

It contains the raw scanner output the experiments start from, the frozen public data snapshots they
use, every intermediate and final result at per-CVE granularity, the exact computation rules, and
an independent check of the results against the upstream public services. The platform's source code
is not included. Every reported number can be checked without it, as described below.

## Verify in three steps

1. **The inputs are real and frozen.** `inputs/scans/` holds the 16 raw Nmap scan outputs
   (`vulscan.nse`, `vulners.nse`) of 2022-03-26. The 35 public snapshot files (NVD, EPSS, KEV, CWE,
   CAPEC, ATT&CK, exploit exports) are attached to the
   [release](../../releases/latest) as `input-snapshots.tar.gz`. Every file's SHA-256 is in
   `inputs/SNAPSHOTS.md`, and `CHECKSUMS.sha256` covers every file in this repository.
2. **Every CVE value can be traced to a public source.** `results/derived/cohort.csv` lists the 1,435
   CVEs with every value the experiments use (CVSS v2/v3, EPSS, KEV, exploit flags, CWEs, R_w).
   Each CVE id appears verbatim in the raw scans, and each value can be looked up at NVD, FIRST EPSS and
   CISA KEV. `verification/EXTERNAL_CHECK.md` reports our own check against those live services.
3. **Every reported number follows from `cohort.csv` by a stated formula.** `docs/METHOD_SPEC.md`
   defines all computations and parameters; `docs/VERIFY.md` shows how to recompute the headline
   numbers in a spreadsheet or in any language.

## Contents

| Path | Content |
|---|---|
| `inputs/scans/` | 16 raw scan outputs, 9 hosts, 1.1 MB |
| `inputs/SNAPSHOTS.md`, `inputs/snapshot_manifest.json` | size, SHA-256, internal version and date of all 51 inputs |
| `results/RESULTS.md` | every number used in Section VII, as tables |
| `results/derived/scan_findings.csv` | one row per (scan file, host, port, NSE script, CVE) with product, version, CPE |
| `results/derived/cohort.csv` | the 1,435 matched CVEs with all enrichment values |
| `results/derived/host_cve.csv` | host-to-CVE membership |
| `results/derived/scan_files.csv`, `testbed.json` | per-file and per-host testbed summary |
| `results/tables/exp1_*` ... `exp5_*` | all experiment tables, including the per-CVE rank-shift table |
| `results/figures/` | the data figures of Section VII (PDF and 300 dpi PNG) |
| `docs/METHOD_SPEC.md` | formulas, parameters, conventions |
| `docs/ENVIRONMENT.md` | testbed, hardware, software, execution procedure |
| `docs/VERIFY.md` | step-by-step verification without the source code |
| `verification/EXTERNAL_CHECK.md` | results checked against NVD, FIRST EPSS and CISA KEV |
| `verification/rerun/` | output hashes of two independent runs (byte-identical) |

## Manuscript items and their source files

| Manuscript item | File |
|---|---|
| Testbed and dataset flow | `results/derived/testbed.json`, `results/derived/scan_files.csv` |
| Enrichment availability table | `results/tables/exp1_enrichment.csv` |
| Illustrative CVE subset (Exp. 1) | `results/tables/exp1_illustrative_15.csv` |
| Risk landscape figure | `results/figures/fig_risk_landscape.*` |
| Prioritization shift summary, rank-shift figure | `results/tables/exp2_tie_rule_sensitivity.csv`, `exp2_rank_shift_all.csv`, `fig_rank_shift.*` |
| Weight sensitivity | `results/tables/exp2_weight_sensitivity.csv` |
| Ablation of the KEV tier and EPSS | `results/tables/exp2_ablation.csv` |
| Host-cluster bootstrap, leave-one-host-out | `results/tables/exp2_host_bootstrap.csv`, `exp2_leave_one_host_out.csv` |
| CVSS v2/v3 strata | `results/tables/exp2_version_strata.csv` |
| Alert filtering, threshold sweep, filter ablation | `results/tables/exp3_*`, `fig_filter_sweep.*` |
| CPS components, profiles, per host, perturbation | `results/tables/exp4_*`, `fig_cps_per_host.*`, `fig_cps_perturbation.*` |
| CWE-CAPEC-ATT&CK coverage, chain completion, case study | `results/tables/exp5_*`, `fig_traversal_coverage.*`, `fig_attack_chain.*`, `fig_attack_neighbourhood.*` |

## Scope

- Experiments 1-5 are fully covered. Experiment 6 (multi-framework control coverage) is stated in the
  manuscript to be a synthetically modeled organization with injected control states; it is not an
  empirical result and is not part of this package. The cost figures of Experiment 3 are modeled
  estimates, as the manuscript states.
- The evaluation pipeline reads the snapshot files directly. It does not use the platform database and
  does not use any mock or sample data.

## Data terms

The scan outputs, derived files, tables and figures are released for evaluation of the manuscript.
The snapshot files in the release keep the terms of their publishers: NVD (public domain), FIRST EPSS,
CISA KEV, MITRE CWE, CAPEC and ATT&CK (MITRE terms of use), Exploit-DB, Metasploit Framework and
PoC-in-GitHub (their respective licences).
