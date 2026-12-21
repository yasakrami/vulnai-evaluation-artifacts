# VulnAI evaluation artifacts

**Manuscript:** *A Multi-Source Vulnerability Intelligence Platform for Prioritization, Posture
Assessment, and Attack-Chain Analysis* (submitted to IEEE Access).

This repository is the evidence base for Experiments 1-5 of the manuscript (Section VII). It is
provided so that the editor and reviewers can check the reported results from the raw scanner output to
the last table. The repository does not include the platform source code, and none of the checks below
need it.

The chain of evidence:

```
16 raw Nmap scans (2022-03-26)                      inputs/scans/
  -> 2,488 CVE findings with host, port, product    results/derived/scan_findings.csv
  -> 1,435 matched CVEs with all enrichment values  results/derived/cohort.csv
  -> every table and figure in Section VII          results/tables/, results/figures/, results/RESULTS.md

35 frozen public snapshots (NVD, EPSS, KEV,         release asset input-snapshots.tar.gz
CWE, CAPEC, ATT&CK, exploit exports)                SHA-256 in inputs/SNAPSHOTS.md
```

## What has been checked

| Check | Result | Details |
|---|---|---|
| Cohort CVE ids present verbatim in the raw scans | 1,435 / 1,435 | `verification/EXTERNAL_CHECK.md` |
| Finding rows present in the named scan file | 2,488 / 2,488 | same |
| EPSS and percentile equal to the FIRST API for 2025-04-17 | 1,434 / 1,434 exact | same |
| KEV membership and `dateAdded` equal to the CISA catalog | 13 / 13 | same |
| CVSS equal to the NVD API (50 random CVEs + all 13 KEV) | v2 63 / 63, v3 29 / 34 | the 5 differences are records NVD modified in June 2026, after the snapshot |
| Two runs of the evaluation pipeline, 16 days apart | 25 / 25 outputs byte-identical | `verification/rerun/` |
| Headline numbers recomputed from `cohort.csv` with only `docs/METHOD_SPEC.md` | all equal | `docs/VERIFY.md`, section 4 |

The upstream checks were run on 2026-12-21 against the live NVD, FIRST EPSS and CISA KEV services.

## Verify it yourself

**1. Integrity.** Download `input-snapshots.tar.gz` from the [latest release](../../releases/latest), then:

```bash
shasum -a 256 -c CHECKSUMS.sha256                       # files in this repository
tar -xzf input-snapshots.tar.gz
(cd input-snapshots && shasum -a 256 -c SHA256SUMS)     # the 35 public snapshots
```

**2. Traceability.** Pick any CVE from `results/derived/cohort.csv`, find it in the raw scans, and look
up its values at the public sources:

```bash
grep -l "CVE-2019-0211" inputs/scans/*.txt
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2019-0211&date=2025-04-17"
```

**3. Recomputation.** Open `cohort.csv` in a spreadsheet and follow `docs/VERIFY.md`. For example,
`risk_score = 0.6*epss*100 + 0.4*cvss_score*10`, and `CORREL` of the `RANK.AVG` columns of `cvss_score`
and `risk_score` gives Spearman's rho = 0.7185.

## Headline results

| Quantity | Value |
|---|---|
| Testbed | 9 virtual hosts, 16 scan outputs, 1,436 identifiers, 1,435 matched CVEs |
| Mean CVSS / EPSS / R_w | 6.24 / 0.151 / 34.06 |
| KEV-listed / at least one public exploit | 13 / 330 |
| Spearman rho, CVSS vs R_w | 0.7185 |
| Mean / max absolute rank shift (average ties) | 222.58 / 1,210.5 |
| Promoted / demoted by at least 20 positions | 413 / 864 |
| HIGH or CRITICAL CVEs retained by the alert filter | 230 of 556 (58.6 % reduction) |
| Company Posture Score, baseline weights | 36.39 |
| Cohort CVEs with a complete CWE-CAPEC-ATT&CK path | 344 (24.0 %) |

All values with their tables: `results/RESULTS.md`.

## Repository layout

```
inputs/
  scans/                    16 raw scan outputs (vulscan.nse, vulners.nse)
  SNAPSHOTS.md              size, SHA-256, internal version and date of every input
  snapshot_manifest.json    the same, machine-readable
results/
  RESULTS.md                every number of Section VII
  derived/                  scan_findings.csv, cohort.csv, host_cve.csv, scan_files.csv, testbed.json
  tables/                   exp1_* ... exp5_* (incl. the per-CVE rank-shift table)
  figures/                  data figures of Section VII, PDF and 300 dpi PNG
docs/
  METHOD_SPEC.md            formulas, fixed parameters, conventions
  ENVIRONMENT.md            testbed, hardware, software, execution procedure
  VERIFY.md                 step-by-step verification without the source code
verification/
  EXTERNAL_CHECK.md         comparison with NVD, FIRST EPSS and CISA KEV
  external_check.json       the same, machine-readable
  rerun/                    output hashes of the two pipeline runs
CHECKSUMS.sha256            SHA-256 of every file above
```

## Manuscript items and their files

| Manuscript item | File |
|---|---|
| Testbed and dataset flow | `results/derived/testbed.json`, `scan_files.csv` |
| Enrichment availability (Exp. 1) | `results/tables/exp1_enrichment.csv` |
| Illustrative CVE subset (Exp. 1) | `results/tables/exp1_illustrative_15.csv` |
| Risk landscape figure | `results/figures/fig_risk_landscape.*` |
| Prioritization shift summary and figure (Exp. 2) | `exp2_tie_rule_sensitivity.csv`, `exp2_rank_shift_all.csv`, `fig_rank_shift.*` |
| Weight sensitivity | `exp2_weight_sensitivity.csv` |
| Ablation of the KEV tier and EPSS | `exp2_ablation.csv` |
| Host-cluster bootstrap, leave-one-host-out | `exp2_host_bootstrap.csv`, `exp2_leave_one_host_out.csv` |
| CVSS v2 / v3 strata | `exp2_version_strata.csv` |
| Alert filter, threshold sweep, per-signal ablation (Exp. 3) | `exp3_*`, `fig_filter_sweep.*` |
| CPS components, profiles, per host, perturbation (Exp. 4) | `exp4_*`, `fig_cps_per_host.*`, `fig_cps_perturbation.*` |
| CWE-CAPEC-ATT&CK coverage, chain completion, case study (Exp. 5) | `exp5_*`, `fig_traversal_coverage.*`, `fig_attack_chain.*`, `fig_attack_neighbourhood.*` |

## Scope and known limitations

- **Covered:** Experiments 1-5. The evaluation pipeline reads the snapshot files directly; it uses
  neither the platform database nor any mock or sample data.
- **Not covered:** Experiment 6 (multi-framework control coverage). The manuscript describes it as a
  synthetically modeled organization with injected control states, so it is not an empirical
  result. The cost figures of Experiment 3 are modeled estimates, as the manuscript states.
- **Testbed concentration:** host .148 reports an Apache httpd without a version string, and
  `vulscan.nse` matched the bare product name. 1,065 of that host's 1,100 CVEs, including 11 of the 13
  KEV-listed ones, come from this match and are not version-confirmed. `docs/ENVIRONMENT.md` gives the
  details; `results/tables/exp2_leave_one_host_out.csv` reports every headline statistic without this
  host.

## Data terms

The scan outputs, derived files, tables and figures are released for evaluation of the manuscript.
The snapshot files in the release keep the terms of their publishers: NVD (public domain), FIRST EPSS,
CISA KEV, MITRE CWE, CAPEC and ATT&CK (MITRE terms of use), Exploit-DB, Metasploit Framework and
PoC-in-GitHub (their respective licences).
