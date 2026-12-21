# Verifying the results without the source code

Each step below needs only a shell, a spreadsheet, or a few lines in any language. The expected values
are those in `docs/METHOD_SPEC.md`, section 6, and in `results/RESULTS.md`.

## 1. Integrity of the files

```bash
shasum -a 256 -c CHECKSUMS.sha256                 # every file in this repository

# public snapshots, from the release asset
tar -xzf input-snapshots.tar.gz
cd input-snapshots && shasum -a 256 -c SHA256SUMS
```

The hashes also match `inputs/SNAPSHOTS.md`, which records each file's internally declared version and
date (for example the EPSS header `#model_version:v2025.03.14,score_date:2025-04-17T12:55:00Z`).

## 2. From the raw scans to the cohort

The scan files are plain text and can be opened in any editor. Each CVE of the cohort appears verbatim
in at least one of them:

```bash
grep -l "CVE-2017-5638" inputs/scans/*.txt         # which scan files report it
grep -oh "CVE-[0-9]\{4\}-[0-9]\{4,7\}" inputs/scans/*.txt | sort -u | wc -l     # 1436 identifiers
```

`results/derived/scan_findings.csv` gives, for every finding, the file, host, port, Nmap product, version
and CPE, and the NSE script that reported it, so any row can be found in the named file. Of the 1,436
identifiers, `CVE-2106-8748` has no NVD record; the other 1,435 form `cohort.csv`.

## 3. From public sources to each cohort value

For any CVE in `results/derived/cohort.csv`:

| Column | Where to check |
|---|---|
| `v3_base`, `v2_base`, `cwe_list`, `published` | `https://nvd.nist.gov/vuln/detail/<CVE>` or `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` |
| `epss`, `epss_percentile` | `https://api.first.org/data/v1/epss?cve=<CVE>&date=2025-04-17` |
| `kev`, `kev_date_added` | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` |
| `edb_available`, `msf_available`, `github_available` | Exploit-DB, Metasploit Framework module metadata, PoC-in-GitHub, by CVE id |

NVD may have re-analysed a record after our feed snapshot (2024-04 to 2025-04); the snapshot in the
release is the reference. `verification/EXTERNAL_CHECK.md` reports this check for the whole cohort
(EPSS, KEV) and for a fixed random sample plus all KEV records (NVD).

## 4. From the cohort to the reported numbers

In a spreadsheet, open `cohort.csv` and keep the rows with `complete = True` (1,434 rows).

| Step | Formula | Expected |
|---|---|---|
| R_w | `= 0.6*epss*100 + 0.4*cvss_score*10` | equals `risk_score` in every row |
| Means | `AVERAGE` of `cvss_score`, `epss`, R_w | 6.24, 0.151, 34.06 |
| CVSS rank | `= RANK.AVG(cvss_score, cvss_score_column, 0)` | |
| R_w rank | `= RANK.AVG(risk_score, risk_score_column, 0)` | |
| Spearman rho | `= CORREL(CVSS rank column, R_w rank column)` | 0.7185 |
| Delta_rank | `= CVSS rank - R_w rank` | mean abs 222.58, max abs 1,210.5 |
| Promoted / demoted | `COUNTIF(Delta >= 20)` / `COUNTIF(Delta <= -20)` | 413 / 864 |
| KEV-listed | `COUNTIF(kev, TRUE)` | 13 (11 with EPSS > 0.9) |

The per-CVE result of these steps is `results/tables/exp2_rank_shift_all.csv`.

Alert filter (Experiment 3): keep the 556 rows (of all 1,435) with `cvss_severity` HIGH or CRITICAL; a
row is retained when `epss > 0.1` OR `kev` OR `has_exploit`. Expected: 230 retained, 326 deprioritized.

Company Posture Score (Experiment 4): apply the four component formulas of `METHOD_SPEC.md`, section 5,
to the 1,434 complete rows. Expected: V_R 34.06, V_E 11.79, V_S 59.73, V_CIA 47.90, CPS 36.39. Applying
them to one host's rows (from `host_cve.csv`) gives `exp4_cps_per_host.csv`.

We recomputed this section with a script written only from `METHOD_SPEC.md`, independently of the
evaluation pipeline; it reproduced every expected value above.

## 5. Traversal (Experiment 5)

The CWE, CAPEC and ATT&CK snapshots are in the release. The two CAPEC-ATT&CK link sources are plain
XML/JSON fields that can be counted directly:

- ATT&CK side: technique objects (`type == "attack-pattern"`) whose `external_references` contain
  `source_name == "capec"`;
- CAPEC side: `Taxonomy_Mapping` elements with `Taxonomy_Name="ATTACK"` in `capec_latest.xml`.

The counts, active-technique resolution and denominators are in `results/tables/exp5_traversal_coverage.csv`.
