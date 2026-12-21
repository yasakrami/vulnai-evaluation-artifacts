# Computation specification

This document defines every quantity reported in Section VII of the manuscript precisely enough to
recompute it from the files in this repository, in any language or in a spreadsheet, without the
VulnAI source code. All parameters are fixed; none were tuned on the results.

## 1. Fixed parameters

| Parameter | Value | Used in |
|---|---|---|
| EPSS weight `w` in R_w(V) | 0.6 (CVSS weight 0.4) | Exp. 1-4 |
| EPSS threshold of the alert filter (Eq. 5) | 0.1 (strictly greater) | Exp. 3 |
| "High EPSS" for the CPS component V_E | 0.5 (strictly greater) | Exp. 3, 4 |
| Near-agreement band for rank shift | abs(Delta_rank) < 20 | Exp. 2 |
| Promoted / demoted | Delta_rank >= 20 / Delta_rank <= -20 | Exp. 2 |
| Top-k | 20 | Exp. 2 |
| CPS baseline weights (V_R, V_E, V_S, V_CIA) | 0.35, 0.25, 0.20, 0.20 | Exp. 4 |
| Severity weights | NONE 0, LOW 1, MEDIUM 2, HIGH 3, CRITICAL 4 | Exp. 4 |
| CIA impact weights | NONE 0, LOW 1, PARTIAL 2, MEDIUM 2, HIGH 3, COMPLETE 3 | Exp. 4 |
| Rank tie rule | average (`RANK.AVG`, `scipy.stats.rankdata(method="average")`) | Exp. 2 |
| Bootstrap | 1,000 host-cluster resamples | Exp. 2 |
| Random seed | 20220326 (the scan date) | bootstrap, random CPS removal |

## 2. From raw scans to the cohort

1. Each file in `inputs/scans/` is one Python literal written by the scan harness:
   `(ports_csv, scan_time, elapsed_s, host_ip, {port: {...service fields..., "script": {...}}}, os_matches)`.
   It can be read with Python's `ast.literal_eval` (no code execution).
2. Per port, the service fields `product`, `version`, `extrainfo`, `cpe` are kept, and every match of
   the regular expression `CVE-\d{4}-\d{4,7}` in the `vulscan` and `vulners` NSE script outputs is a
   finding. One row per (file, host, port, script, CVE) is in `results/derived/scan_findings.csv`.
3. Deduplicating CVE identifiers over all 16 files gives 1,436 identifiers. One of them,
   `CVE-2106-8748`, has no NVD record (the year 2106 is not a valid CVE year), which leaves
   **1,435 matched CVEs** (`results/derived/cohort.csv`).
4. Host membership (`results/derived/host_cve.csv`) is the set of distinct (host, CVE) pairs. The 16 files
   cover 9 distinct hosts; two hosts (`.132`, `.143`) have identical CVE sets.

## 3. Enrichment of one CVE (columns of `cohort.csv`)

| Column | Definition |
|---|---|
| `v3_base`, `v2_base` | NVD JSON 1.1 `baseMetricV3.cvssV3.baseScore` / `baseMetricV2.cvssV2.baseScore` |
| `cvss_version`, `cvss_score`, `cvss_severity` | v3 when a v3 base score exists, else v2 (manuscript precedence rule) |
| `cia_c`, `cia_i`, `cia_a` | impact values of the version used, verbatim (v2 keeps PARTIAL/COMPLETE) |
| `epss`, `epss_percentile` | FIRST EPSS snapshot of 2025-04-17 (model v2025.03.14) |
| `kev`, `kev_date_added` | membership in the CISA KEV catalog snapshot (1,463 entries, last `dateAdded` 2025-11-21) |
| `edb_available`, `msf_available`, `github_available` | the CVE id appears in the Exploit-DB, Metasploit, PoC-in-GitHub export |
| `has_exploit` | any of the three |
| `n_cwe`, `cwe_list` | `CWE-<number>` entries of the NVD `problemtype` block; `NVD-CWE-Other` and `NVD-CWE-noinfo` are not counted |
| `complete` | both `cvss_score` and `epss` present (1,434 of 1,435) |
| `risk_score` | R_w(V), see below |

## 4. Scores and orderings

**Risk score (Eq. 1)**

    R_w(V) = w * EPSS * 100 + (1 - w) * CVSS * 10,   w = 0.6

Worked example, first row of `cohort.csv` (CVE-1999-0047, EPSS 0.02172, CVSS 10.0):
0.6 * 2.172 + 0.4 * 100 = 41.3032, which is the stored `risk_score`.

**Prioritization order Pi(V) (Eq. 2)**: sort descending by (KEV flag, R_w, EPSS, CVSS), then ascending by
CVE id. The KEV flag is a tier: every KEV-listed CVE comes before every non-KEV CVE.

**Rank shift (Eq. 3)**: over the 1,434 complete CVEs, `rank_CVSS` and `rank_Rw` are descending ranks with
average ties (rank 1 = highest). `Delta_rank = rank_CVSS - rank_Rw`; positive means promoted.
Spearman's rho is computed between `cvss_score` and `risk_score`. The full per-CVE table is
`results/tables/exp2_rank_shift_all.csv`.

The tie rule matters: 1,434 CVEs share only 60 distinct CVSS values. `exp2_tie_rule_sensitivity.csv`
reports the same statistics under min, max, ordinal and dense ranks.

## 5. Experiments

**Exp. 1 (enrichment)**: counts and means of the columns above over the 1,435 matched CVEs.

**Exp. 2 (prioritization shift)**: rank-shift statistics; weight sensitivity for w in
{0, 0.4, 0.5, 0.6, 0.7, 0.8, 1.0}; ablation of the KEV tier and of each signal; CVSS-version strata;
host-cluster bootstrap (resample the 9 hosts with replacement, take the union of their CVEs, recompute);
leave-one-host-out.

**Exp. 3 (alert filter, Eq. 5)**: restrict to the 556 CVEs with `cvss_severity` in {HIGH, CRITICAL}. A CVE
is retained when `epss > 0.1` OR `kev` OR `has_exploit`. Per-signal ablation switches each disjunct off;
the threshold sweep varies 0.1 over {0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9}.

**Exp. 4 (Company Posture Score)** over the 1,434 complete CVEs (or a host's subset):

    V_R   = mean(R_w)
    V_E   = 100 * share of CVEs with EPSS > 0.5
    V_S   = 100 * mean(severity weight) / 4
    V_CIA = 100 * mean(weight(C) + weight(I) + weight(A)) / 9
    CPS   = 0.35 V_R + 0.25 V_E + 0.20 V_S + 0.20 V_CIA

Perturbation removes the top 10 % / 20 % of CVEs under four orders (Pi(V), CVSS only, EPSS only,
random, mean of 100 draws with the fixed seed) and recomputes CPS.

**Exp. 5 (CWE -> CAPEC -> ATT&CK traversal)**: CWE 4.17 weakness entries (968, categories and views
excluded), CAPEC 3.9 (615 patterns), ATT&CK Enterprise 18.0 (691 active techniques). CAPEC-ATT&CK links
are counted from two sources and their union:

- `attack_side`: ATT&CK technique `external_references` with `source_name == "capec"`;
- `capec_side`: CAPEC `Taxonomy_Mappings` with `Taxonomy_Name == "ATTACK"`.

Revoked techniques are followed through `revoked-by` relationships to their active successor; deprecated
techniques count as inactive. A CVE has a complete path when one of its CWEs links to a CAPEC that links
to an active technique. Denominators are stated in every row of `exp5_traversal_coverage.csv`.

## 6. Expected headline values

| Quantity | Value | File |
|---|---|---|
| Matched / complete CVEs | 1,435 / 1,434 | `cohort.csv` |
| Mean CVSS / EPSS / R_w | 6.24 / 0.151 / 34.06 | `exp1_enrichment.csv` |
| KEV-listed / with EPSS > 0.9 | 13 / 11 | `RESULTS.md` |
| At least one exploit match | 330 (EDB 285, MSF 59, GitHub 79) | `exp1_enrichment.csv` |
| Spearman rho (CVSS vs R_w) | 0.7185 | `exp2_tie_rule_sensitivity.csv` |
| Mean / max abs shift, promoted, demoted | 222.58 / 1,210.5 / 413 / 864 | same |
| HIGH/CRITICAL, retained by filter | 556 / 230 (58.63 % reduction) | `exp3_filter_ablation.csv` |
| CPS baseline | 36.39 | `exp4_cps_profiles.csv` |
| Cohort CVEs with a complete path (union) | 344 (23.97 %) | `exp5_cohort_chain.csv` |
