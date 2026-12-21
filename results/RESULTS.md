# Recomputed results

Snapshot manifest `5d7bb4843268c8280360f0b0a6e500c36cd26dfd069fc93746fbc08bd802776f` (2026-12-21T12:52:27+00:00).

## Testbed

- 16 scan files, 9 distinct hosts, scan dates ['2022-03-26']
- 1436 unique CVE identifiers; by NSE script: {'vulners': 247, 'vulscan': 1266}; only in one script: {'vulners': 170, 'vulscan': 1189}
- 28 host/port pairs with findings; CVEs per host: {'192.168.179.148': 1100, '192.168.179.145': 216, '192.168.179.132': 167, '192.168.179.143': 167, '192.168.179.135': 102, '192.168.179.140': 97, '192.168.179.137': 45, '192.168.179.129': 37, '192.168.179.142': 25}
- largest host 192.168.179.148 holds 76.6% of unique CVEs (970 found on no other host); hosts with identical CVE sets: [('192.168.179.132', '192.168.179.143')]
- Most frequent services: {'Sendmail': 2, 'Apache httpd 2.2.8': 2, 'Apache httpd 2.4.18': 2, 'ProFTPD 1.3.1': 2, 'ISC BIND 9.4.2': 2, 'MySQL 5.0.51a-3ubuntu5': 2, 'OpenSSH 4.7p1 Debian 8ubuntu1': 2, 'PostgreSQL DB 8.3.0 - 8.3.7': 2, 'Apache httpd': 1, 'OpenSSH 7.2p2 Ubuntu 4ubuntu2.2': 1, 'vsftpd 3.0.3': 1, 'OpenSSH 7.6p1 Ubuntu 4ubuntu0.5': 1, 'OpenSSH 5.9p1 Debian 5ubuntu1.1': 1, 'OpenSSH 7.2p2 Ubuntu 4ubuntu2.1': 1, 'OpenSSH 5.9p1 Debian 5ubuntu1.4': 1}
- OS guesses: {'192.168.179.145': 'Linux 2.6.17 - 2.6.36', '192.168.179.137': 'Linux 2.6.8 - 2.6.12', '192.168.179.132': 'Linux 2.6.9 - 2.6.33', '192.168.179.143': 'Linux 2.6.9 - 2.6.33', '192.168.179.135': 'Linux 3.2 - 4.9', '192.168.179.140': 'Linux 3.2 - 4.9', '192.168.179.142': 'Linux 2.6.32 - 3.10', '192.168.179.129': 'Linux 3.2 - 4.9', '192.168.179.148': 'Linux 3.2 - 4.9'}

## Cohort

- scanned ids 1436, matched 1435, unmatched ['CVE-2106-8748'], complete (CVSS and EPSS) 1434
- CVE years: {'1999': 46, '2000': 21, '2001': 29, '2002': 54, '2003': 45, '2004': 45, '2005': 36, '2006': 82, '2007': 92, '2008': 62, '2009': 76, '2010': 81, '2011': 74, '2012': 106, '2013': 82, '2014': 68, '2015': 72, '2016': 150, '2017': 127, '2018': 42, '2019': 19, '2020': 10, '2021': 12, '2022': 4}
- NVD corpus loaded: 285806 records, 0 rejected

## Experiment 1: enrichment

| Intelligence layer | Platform availability | Positive-match or summary value |
|---|---|---|
| Normalized CVSS base score | 1434/1435 | mean 6.24 |
| EPSS exploitation probability | 1434/1435 | mean 0.151 |
| CISA KEV lookup | 1435/1435 | 13 KEV-listed (0.9%) |
| Valid CWE association | 961/1435 | mean 1.02 CWEs per mapped CVE |
| Exploit-source lookup | 1435/1435 | 330 with at least one match (23.0%) |
|   Exploit-DB / Metasploit / GitHub PoC |  | 285 / 59 / 79 |
| Dynamic R_w(V) score | 1434/1435 | mean 34.06 |
| CVSS version used |  | v3: 449, v2-only: 985, none: 1 |

KEV/EPSS alignment: {"kev": 13, "kev_epss_gt_0_9": 11, "kev_min_epss": {"CVE-2006-1547": 0.09741, "CVE-2019-0211": 0.87032}, "kev_date_added": {"CVE-2016-4437": "2021-11-03", "CVE-2017-5638": "2021-11-03", "CVE-2017-9805": "2021-11-03", "CVE-2019-0211": "2021-11-03", "CVE-2021-40438": "2021-12-01", "CVE-2006-1547": "2022-01-21", "CVE-2012-0391": "2022-01-21", "CVE-2016-3088": "2022-02-10", "CVE-2017-9791": "2022-02-10", "CVE-2013-2251": "2022-03-25", "CVE-2017-12615": "2022-03-25", "CVE-2017-12617": "2022-03-25", "CVE-2016-8735": "2023-05-12"}}

Illustrative subset (rule: top 10 under Pi(V), then 5 largest non-KEV promotions):

| group | cve_id | cvss_score | cvss_severity | cvss_version | epss | epss_percentile | risk_score | kev | n_cwe | msf_available | edb_available | github_available |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Top 10 under Pi(V) | CVE-2017-5638 | 10 | CRITICAL | v3 | 0.9434 | 0.9994 | 96.6 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2017-9791 | 9.8 | CRITICAL | v3 | 0.9435 | 0.9994 | 95.81 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2016-3088 | 9.8 | CRITICAL | v3 | 0.9434 | 0.9994 | 95.8 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2016-8735 | 9.8 | CRITICAL | v3 | 0.941 | 0.9989 | 95.66 | True | 1 | False | False | True |
| Top 10 under Pi(V) | CVE-2013-2251 | 9.3 | HIGH | v2 | 0.9433 | 0.9994 | 93.8 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2021-40438 | 9 | CRITICAL | v3 | 0.9443 | 0.9998 | 92.66 | True | 1 | False | False | True |
| Top 10 under Pi(V) | CVE-2012-0391 | 9.3 | HIGH | v2 | 0.9101 | 0.996 | 91.81 | True | 1 | True | True | False |
| Top 10 under Pi(V) | CVE-2017-12617 | 8.1 | HIGH | v3 | 0.9439 | 0.9997 | 89.04 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2017-9805 | 8.1 | HIGH | v3 | 0.9439 | 0.9996 | 89.03 | True | 1 | True | True | True |
| Top 10 under Pi(V) | CVE-2017-12615 | 8.1 | HIGH | v3 | 0.9436 | 0.9995 | 89.02 | True | 1 | False | True | True |
| Largest non-KEV promotions (CVSS-EPSS divergence) | CVE-2006-3918 | 4.3 | MEDIUM | v2 | 0.9158 | 0.9964 | 72.15 | False | 1 | False | True | False |
| Largest non-KEV promotions (CVSS-EPSS divergence) | CVE-2008-2938 | 4.3 | MEDIUM | v2 | 0.9322 | 0.9978 | 73.13 | False | 1 | True | True | False |
| Largest non-KEV promotions (CVSS-EPSS divergence) | CVE-2011-1772 | 2.6 | LOW | v2 | 0.7549 | 0.988 | 55.69 | False | 1 | False | True | False |
| Largest non-KEV promotions (CVSS-EPSS divergence) | CVE-2011-4317 | 4.3 | MEDIUM | v2 | 0.9023 | 0.9955 | 71.34 | False | 1 | False | True | False |
| Largest non-KEV promotions (CVSS-EPSS divergence) | CVE-2013-1814 | 4 | MEDIUM | v2 | 0.8697 | 0.9937 | 68.18 | False | 1 | True | True | False |

## Experiment 2: prioritization shift

Summary (average ties): {"n": 1434, "spearman_rho": 0.7184686809090376, "spearman_p": 4.894750809288112e-228, "mean_abs_shift": 222.57601115760113, "median_abs_shift": 193.5, "max_abs_shift": 1210.5, "max_shift_cve": "CVE-2011-1772", "near_agreement": 157, "promoted": 413, "demoted": 864}

KEV among top 10 by R_w (no tier): 5/10

Tie-rule sensitivity:

| tie_method | n | spearman_rho | spearman_p | mean_abs_shift | median_abs_shift | max_abs_shift | max_shift_cve | near_agreement | promoted | demoted |
|---|---|---|---|---|---|---|---|---|---|---|
| average | 1434 | 0.7185 | 4.895e-228 | 222.6 | 193.5 | 1210 | CVE-2011-1772 | 157 | 413 | 864 |
| min | 1434 | 0.7185 | 4.895e-228 | 242.9 | 228.5 | 1200 | CVE-2011-1772 | 101 | 354 | 979 |
| max | 1434 | 0.7185 | 4.895e-228 | 218.7 | 163 | 1227 | CVE-2013-1814 | 183 | 570 | 681 |
| ordinal | 1434 | 0.7185 | 4.895e-228 | 226.6 | 196 | 1219 | CVE-2013-1814 | 156 | 428 | 850 |
| dense | 1434 | 0.7185 | 4.895e-228 | 678.5 | 686.5 | 1342 | CVE-2008-3259 | 28 | 0 | 1406 |

By CVSS version stratum:

| stratum | n | spearman_rho | spearman_p | mean_abs_shift | median_abs_shift | max_abs_shift | max_shift_cve | near_agreement | promoted | demoted |
|---|---|---|---|---|---|---|---|---|---|---|
| v2 | 985 | 0.6975 | 1.963e-144 | 160 | 138.5 | 835.5 | CVE-2011-1772 | 155 | 275 | 555 |
| v3 | 449 | 0.7434 | 4.127e-80 | 66.69 | 51.5 | 377.5 | CVE-2018-15473 | 110 | 115 | 224 |

Weight sensitivity (vs proposed w=0.6, no KEV tier):

| configuration | w_epss | w_cvss | spearman_vs_proposed | top20_jaccard | kev_in_top20 | kev_mean_rank | mean_abs_shift_vs_proposed | max_abs_shift_vs_proposed |
|---|---|---|---|---|---|---|---|---|
| CVSS-only | 0 | 1 | 0.7185 | 0 | 0/13 | 157.2 | 222.6 | 1210 |
| CVSS-dominant | 0.4 | 0.6 | 0.9684 | 0.8182 | 5/13 | 48.92 | 69.92 | 625 |
| Equal weight | 0.5 | 0.5 | 0.9909 | 1 | 7/13 | 48.77 | 36.01 | 365 |
| Proposed | 0.6 | 0.4 | 1 | 1 | 7/13 | 46.31 | 0 | 0 |
| EPSS-heavy | 0.7 | 0.3 | 0.99 | 0.9048 | 7/13 | 45.77 | 39.25 | 355 |
| EPSS-dominant | 0.8 | 0.2 | 0.9581 | 0.6 | 10/13 | 44.15 | 82.87 | 603 |
| EPSS-only | 1 | 0 | 0.677 | 0.3793 | 10/13 | 46 | 250 | 993 |

Ablation of Pi(V):

| condition | kev_tier | score | spearman_vs_full | kev_in_top20 | kev_mean_rank | top20_jaccard_vs_full |
|---|---|---|---|---|---|---|
| Full model: Pi(V) = (I_KEV, R_w) | True | risk_score | 1 | 13/13 | 7 | 1 |
| Without KEV tier: R_w(V) only | False | risk_score | 0.9997 | 7/13 | 46.31 | 0.5385 |
| Without EPSS: KEV tier + CVSS ordering | True | cvss_only | 0.7206 | 13/13 | 7 | 0.4815 |
| CVSS-only baseline | False | cvss_only | 0.7187 | 0/13 | 157.2 | 0 |
| EPSS-only (no KEV tier) | False | epss_only | 0.6769 | 10/13 | 46 | 0.6 |
| KEV tier + EPSS-only | True | epss_only | 0.6774 | 13/13 | 7 | 0.7391 |

Host-cluster bootstrap (9 hosts, 1000 resamples):

| index | mean | 2.5% | 50% | 97.5% |
|---|---|---|---|---|
| n_cves | 1048 | 261 | 1272 | 1434 |
| spearman_rho | 0.7035 | 0.6331 | 0.7053 | 0.7623 |
| mean_abs_shift | 166.5 | 44.05 | 206.5 | 222.6 |
| promoted_pct | 28.26 | 25.25 | 28.76 | 29.32 |
| demoted_pct | 56.68 | 45.75 | 59.2 | 60.62 |
| kev_in_top20 | 5.296 | 1.95 | 7 | 7 |

Leave-one-host-out (CVEs found only on the removed host are dropped; Exp. 2 and Exp. 3 headline numbers):

| host_removed | n_matched | n_complete | spearman_rho | mean_abs_shift | max_abs_shift | promoted_pct | demoted_pct | kev_total | kev_promoted | kev_in_top20 | high_critical | retained | reduction_pct |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 192.168.179.129 | 1431 | 1430 | 0.7181 | 222.2 | 1206 | 28.81 | 60.14 | 13 | 12 | 7 | 555 | 230 | 58.56 |
| 192.168.179.132 | 1435 | 1434 | 0.7185 | 222.6 | 1210 | 28.8 | 60.25 | 13 | 12 | 7 | 556 | 230 | 58.63 |
| 192.168.179.135 | 1430 | 1429 | 0.7193 | 221.4 | 1206 | 28.76 | 60.25 | 13 | 12 | 7 | 554 | 229 | 58.66 |
| 192.168.179.137 | 1434 | 1433 | 0.7184 | 222.4 | 1210 | 28.82 | 60.22 | 13 | 12 | 7 | 555 | 230 | 58.56 |
| 192.168.179.140 | 1435 | 1434 | 0.7185 | 222.6 | 1210 | 28.8 | 60.25 | 13 | 12 | 7 | 556 | 230 | 58.63 |
| 192.168.179.142 | 1434 | 1433 | 0.7199 | 221.7 | 1210 | 28.75 | 60.29 | 13 | 12 | 7 | 556 | 230 | 58.63 |
| 192.168.179.143 | 1435 | 1434 | 0.7185 | 222.6 | 1210 | 28.8 | 60.25 | 13 | 12 | 7 | 556 | 230 | 58.63 |
| 192.168.179.145 | 1274 | 1273 | 0.6976 | 206.9 | 1074 | 29.22 | 59.15 | 13 | 12 | 7 | 480 | 204 | 57.5 |
| 192.168.179.148 | 466 | 466 | 0.7021 | 75.72 | 370.5 | 27.25 | 52.36 | 2 | 2 | 2 | 182 | 86 | 52.75 |

## Experiment 3: exploitation-evidence filter

{"high_critical": 556, "retained": 230, "deprioritized": 326, "reduction_pct": 58.63309352517986, "retained_kev": 13, "retained_epss_gt_0_5": 91, "retained_exploit": 143, "retained_epss_gt_threshold": 182, "retained_by_exploit_only": 47, "retained_by_kev_only": 1, "deprioritized_max_epss": 0.09919, "deprioritized_any_kev_or_exploit": 0}

Threshold sweep:

| epss_threshold | retained | deprioritized | reduction_pct | retained_kev | retained_exploit |
|---|---|---|---|---|---|
| 0 | 556 | 0 | 0 | 13 | 143 |
| 0.01 | 416 | 140 | 25.18 | 13 | 143 |
| 0.02 | 361 | 195 | 35.07 | 13 | 143 |
| 0.05 | 279 | 277 | 49.82 | 13 | 143 |
| 0.1 | 230 | 326 | 58.63 | 13 | 143 |
| 0.2 | 206 | 350 | 62.95 | 13 | 143 |
| 0.3 | 194 | 362 | 65.11 | 13 | 143 |
| 0.5 | 168 | 388 | 69.78 | 13 | 143 |
| 0.7 | 155 | 401 | 72.12 | 13 | 143 |
| 0.9 | 146 | 410 | 73.74 | 13 | 143 |

Per-signal ablation:

| rule | retained | deprioritized | reduction_pct | kev_deprioritized | exploit_matched_deprioritized |
|---|---|---|---|---|---|
| Full rule (EPSS, KEV, exploit) | 230 | 326 | 58.63 | 0 | 0 |
| Without EPSS | 144 | 412 | 74.1 | 0 | 0 |
| Without KEV | 229 | 327 | 58.81 | 1 | 0 |
| Without exploit intelligence | 183 | 373 | 67.09 | 0 | 47 |
| EPSS only | 182 | 374 | 67.27 | 1 | 47 |
| Exploit intelligence only | 143 | 413 | 74.28 | 1 | 0 |
| KEV only | 13 | 543 | 97.66 | 0 | 131 |

Illustrative decisions (rule-based):

| group | cve_id | cvss_score | cvss_severity | epss | kev | has_exploit | msf_available | edb_available | github_available | meets |
|---|---|---|---|---|---|---|---|---|---|---|
| Deprioritized: 10 highest CVSS | CVE-2000-0999 | 10 | HIGH | 0.00418 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2000-0348 | 10 | HIGH | 0.00461 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-1999-0565 | 10 | HIGH | 0.00467 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-1999-0203 | 10 | HIGH | 0.00483 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-1999-0206 | 10 | HIGH | 0.00495 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2012-3506 | 10 | HIGH | 0.00539 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2013-1902 | 10 | HIGH | 0.00596 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2013-1903 | 10 | HIGH | 0.00596 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2017-7664 | 10 | CRITICAL | 0.00627 | False | False | False | False | False | False |
| Deprioritized: 10 highest CVSS | CVE-2007-4548 | 10 | HIGH | 0.00746 | False | False | False | False | False | False |
| Meets: KEV | CVE-2021-40438 | 9 | CRITICAL | 0.9443 | True | True | False | False | True | True |
| Meets: KEV | CVE-2017-12617 | 8.1 | HIGH | 0.9439 | True | True | True | True | True | True |
| Meets: exploit evidence only | CVE-1999-0204 | 10 | HIGH | 0.06712 | False | True | False | True | False | True |
| Meets: exploit evidence only | CVE-1999-0661 | 10 | HIGH | 0.09851 | False | True | False | True | False | True |
| Meets: EPSS only | CVE-2013-1966 | 9.3 | HIGH | 0.9258 | False | False | False | False | False | True |

## Experiment 4: Company Posture Score

Components (N=1434): {"N": 1434, "VR": 34.0599, "VE": 11.7852, "VS": 59.728, "VCIA": 47.9002, "mean_cvss": 6.2436, "max_cvss": 10.0, "high_epss_count": 169, "CPS": 36.3929}

Profiles:

| profile | weights | CPS |
|---|---|---|
| Baseline (Exploitation-First) | (0.35, 0.25, 0.2, 0.2) | 36.39 |
| Equal Distribution | (0.25, 0.25, 0.25, 0.25) | 38.37 |
| Exploit-Heavy | (0.45, 0.45, 0.05, 0.05) | 26.01 |
| Severity-Heavy | (0.1, 0.1, 0.4, 0.4) | 47.64 |

Contributions:

| component | weight | mean_value | weighted | share_pct |
|---|---|---|---|---|
| VR | 0.35 | 34.06 | 11.92 | 32.76 |
| VE | 0.25 | 11.79 | 2.946 | 8.096 |
| VS | 0.2 | 59.73 | 11.95 | 32.82 |
| VCIA | 0.2 | 47.9 | 9.58 | 26.32 |

Per host (n=9):

| host | N | VR | VE | VS | VCIA | mean_cvss | max_cvss | high_epss_count | CPS |
|---|---|---|---|---|---|---|---|---|---|
| 192.168.179.129 | 37 | 29.55 | 8.108 | 56.76 | 45.95 | 6.022 | 10 | 3 | 32.91 |
| 192.168.179.132 | 167 | 33.36 | 13.17 | 56.59 | 43.51 | 5.873 | 10 | 22 | 34.99 |
| 192.168.179.135 | 102 | 42.41 | 21.57 | 65.2 | 47.6 | 6.735 | 10 | 22 | 42.79 |
| 192.168.179.137 | 45 | 43.82 | 35.56 | 55 | 37.78 | 5.369 | 10 | 16 | 42.78 |
| 192.168.179.140 | 97 | 43.02 | 22.68 | 65.46 | 48.68 | 6.781 | 10 | 22 | 43.56 |
| 192.168.179.142 | 25 | 46.06 | 28 | 65 | 47.11 | 6.536 | 9.8 | 7 | 45.54 |
| 192.168.179.143 | 167 | 33.36 | 13.17 | 56.59 | 43.51 | 5.873 | 10 | 22 | 34.99 |
| 192.168.179.145 | 216 | 34.57 | 12.96 | 59.61 | 54.73 | 6.301 | 10 | 28 | 38.21 |
| 192.168.179.148 | 1098 | 34.2 | 12.2 | 59.74 | 46.64 | 6.211 | 10 | 134 | 36.3 |

Component correlation across hosts (descriptive, n=9):

| index | VR | VE | VS | VCIA |
|---|---|---|---|---|
| VR | 1 | 0.9145 | 0.6148 | -0.1236 |
| VE | 0.9145 | 1 | 0.2487 | -0.4238 |
| VS | 0.6148 | 0.2487 | 1 | 0.5419 |
| VCIA | -0.1236 | -0.4238 | 0.5419 | 1 |

Perturbation (remove top 10/20 % under each order):

| order | removed_pct | N | VR | VE | VS | VCIA | mean_cvss | max_cvss | high_epss_count | CPS |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 0 | 1434 | 34.06 | 11.79 | 59.73 | 47.9 | 6.244 | 10 | 169 | 36.39 |
| by Pi(V) (KEV, R_w) | 10 | 1291 | 29.12 | 2.479 | 58.58 | 45.99 | 6.106 | 10 | 32 | 31.72 |
| by CVSS | 10 | 1291 | 31.65 | 10.3 | 56.53 | 42.17 | 5.846 | 9.1 | 133 | 33.39 |
| by EPSS | 10 | 1291 | 29.16 | 2.014 | 58.95 | 46.42 | 6.147 | 10 | 26 | 31.78 |
| random (mean of 100) | 10 | 1291 | 34.06 | 11.76 | 59.72 | 47.9 | 6.245 | 10 | 151.8 | 36.39 |
| by Pi(V) (KEV, R_w) | 20 | 1147 | 26.46 | 0.08718 | 57.06 | 44.01 | 5.927 | 10 | 1 | 29.5 |
| by CVSS | 20 | 1147 | 29.81 | 8.806 | 53.99 | 37.89 | 5.564 | 7.5 | 101 | 31.01 |
| by EPSS | 20 | 1147 | 26.79 | 0 | 58.5 | 46.83 | 6.124 | 10 | 0 | 30.44 |
| random (mean of 100) | 20 | 1147 | 34.07 | 11.8 | 59.73 | 47.93 | 6.245 | 10 | 135.4 | 36.41 |

## Experiment 5: cross-taxonomy traversal

Denominators: CWE weaknesses 968 (all CWE entries incl. categories/views 1432); weaknesses with any CAPEC link 336 (CWE-side only 336); NVD CVEs with a valid CWE weakness 175073

| link_source | capec_with_any_link | capec_with_active_link | capec_total | capec_pct_active_link | techniques_referenced_raw | techniques_active_after_resolution | techniques_active_total | techniques_pct_active_covered | cwe_weakness_with_path | cwe_weakness_total | cwe_pct_with_path | cve_with_complete_path | cve_corpus | cve_pct_complete_path |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| attack_side | 32 | 29 | 615 | 4.715 | 36 | 31 | 691 | 4.486 | 31 | 968 | 3.202 | 26932 | 285806 | 9.423 |
| capec_side | 177 | 177 | 615 | 28.78 | 189 | 187 | 691 | 27.06 | 149 | 968 | 15.39 | 48781 | 285806 | 17.07 |
| union | 179 | 178 | 615 | 28.94 | 225 | 191 | 691 | 27.64 | 149 | 968 | 15.39 | 48781 | 285806 | 17.07 |

Cohort chain completion:

| link_source | cohort | reach_cwe | reach_capec | reach_active_technique | pct_complete |
|---|---|---|---|---|---|
| attack_side | 1435 | 739 | 683 | 277 | 19.3 |
| capec_side | 1435 | 739 | 683 | 344 | 23.97 |
| union | 1435 | 739 | 683 | 344 | 23.97 |

Case study: {"cve_id": "CVE-2017-5638", "cvss": 10.0, "epss": 0.94341, "risk_score": 96.60459999999999, "kev": true, "kev_date_added": "2021-11-03", "chain": {"cwes": ["CWE-20"], "capecs": ["CAPEC-10", "CAPEC-101", "CAPEC-104", "CAPEC-108", "CAPEC-109", "CAPEC-110", "CAPEC-120", "CAPEC-13", "CAPEC-135", "CAPEC-136", "CAPEC-14", "CAPEC-153", "CAPEC-182", "CAPEC-209", "CAPEC-22", "CAPEC-23", "CAPEC-230", "CAPEC-231", "CAPEC-24", "CAPEC-250", "CAPEC-261", "CAPEC-267", "CAPEC-28", "CAPEC-3", "CAPEC-31", "CAPEC-42", "CAPEC-43", "CAPEC-45", "CAPEC-46", "CAPEC-47", "CAPEC-473", "CAPEC-52", "CAPEC-53", "CAPEC-588", "CAPEC-63", "CAPEC-64", "CAPEC-664", "CAPEC-67", "CAPEC-7", "CAPEC-71", "CAPEC-72", "CAPEC-73", "CAPEC-78", "CAPEC-79", "CAPEC-8", "CAPEC-80", "CAPEC-81", "CAPEC-83", "CAPEC-85", "CAPEC-88", "CAPEC-9"], "techniques_raw": ["T1027", "T1036.001", "T1148", "T1539", "T1553.002", "T1562.003", "T1574.006", "T1574.007"], "techniques_active": ["T1027", "T1036.001", "T1539", "T1553.002", "T1562.003", "T1574.006", "T1574.007"], "capecs_with_link": ["CAPEC-13", "CAPEC-267", "CAPEC-31", "CAPEC-473"]}, "techniques": {"T1027": {"name": "Obfuscated Files or Information", "tactics": ["defense-evasion"], "d1_counts": {"d1_intrusion-set": 18, "d1_tool": 8, "d1_malware": 122, "d1_attack-pattern": 17, "d1_campaign": 4, "d1_course-of-action": 4, "d1_x-mitre-detection-strategy": 1}, "d1_examples": {"attack-pattern": ["Binary Padding", "Command Obfuscation", "Compile After Delivery", "Compression", "Dynamic API Resolution"], "campaign": ["2016 Ukraine Electric Power Attack", "3CX Supply Chain Attack", "C0015", "C0017"], "course-of-action": ["Antivirus/Antimalware", "Audit", "Behavior Prevention on Endpoint", "User Training"], "intrusion-set": ["APT-C-36", "APT3", "APT37", "APT41", "BackdoorDiplomacy"], "malware": ["ADVSTORESHELL", "Action RAT", "Agent Tesla", "Amadey", "Anchor"], "tool": ["Brute Ratel C4", "CARROTBALL", "Imminent Monitor", "MCMD", "Out1"], "x-mitre-detection-strategy": ["Behavioral Detection of Obfuscated Files or Information"]}}, "T1036.001": {"name": "Invalid Code Signature", "tactics": ["defense-evasion"], "d1_counts": {"d1_malware": 6, "d1_course-of-action": 1, "d1_intrusion-set": 2, "d1_attack-pattern": 1, "d1_tool": 1, "d1_x-mitre-detection-strategy": 1}, "d1_examples": {"attack-pattern": ["Masquerading"], "course-of-action": ["Code Signing"], "intrusion-set": ["APT37", "Windshift"], "malware": ["BADNEWS", "Gelsemium", "NETWIRE", "Regin", "SplatCloak"], "tool": ["PcShare"], "x-mitre-detection-strategy": ["Invalid Code Signature Execution Detection via Metadata and Behavioral Context"]}}, "T1539": {"name": "Steal Web Session Cookie", "tactics": ["credential-access"], "d1_counts": {"d1_intrusion-set": 8, "d1_course-of-action": 6, "d1_malware": 16, "d1_campaign": 1, "d1_x-mitre-detection-strategy": 1}, "d1_examples": {"campaign": ["SolarWinds Compromise"], "course-of-action": ["Audit", "Multi-factor Authentication", "Restrict Web-Based Content", "Software Con


## Figures

- fig_architecture.pdf
- fig_attack_chain.pdf
- fig_attack_neighbourhood.pdf
- fig_cps_per_host.pdf
- fig_cps_perturbation.pdf
- fig_filter_sweep.pdf
- fig_ingestion.pdf
- fig_mitigation.pdf
- fig_rank_shift.pdf
- fig_risk_landscape.pdf
- fig_schema.pdf
- fig_traversal_coverage.pdf
