# Check against the upstream public services

Run on 2026-12-21T12:54:46Z against the live public services, independently of the evaluation pipeline.
Machine-readable result: `external_check.json`.

| Check | Scope | Result |
|---|---|---|
| Cohort CVE ids found verbatim in the raw scans | all 1435 | 1435 / 1435 |
| `scan_findings.csv` rows whose CVE appears in the named scan file | all 2488 | 2488 / 2488 |
| EPSS and percentile equal to FIRST API for date 2025-04-17 | all 1434 scored CVEs | 1434 / 1434 exact |
| KEV membership equal to the live CISA catalog (entries added up to 2025-11-21) | all 1435 | identical set (13 CVEs) |
| KEV `dateAdded` equal to the live catalog | 13 KEV CVEs | 13 / 13 |
| CVSS v3 base score equal to NVD API 2.0 | 34 CVEs with a v3 score | 29 / 34 |
| CVSS v2 base score equal to NVD API 2.0 | 63 CVEs with a v2 score | 63 / 63 |

NVD sample: 50 CVEs drawn with `random.Random(20220326).sample` from the non-KEV cohort ids in file order, plus all 13 KEV-listed CVEs. The NVD API is queried one CVE at a time under the public rate limit, which is why it is a sample.

Live KEV catalog version at check time: 2026.12.18 (1861 entries). Cohort CVEs added to KEV after our snapshot: CVE-2016-3081 (2026-10-08).

All 50 randomly drawn records match NVD exactly. The five differences below are KEV-listed records that NVD
modified on 2026-06-16/17, after our feed snapshot (feed timestamps 2024-04 to 2025-04), mostly by adding
CVSS v3 scores to records that had only v2 scores at snapshot time. The released values are those of the
snapshot, which is attached to the release.

| CVE | released v3 | NVD v3 | released v2 | NVD v2 | NVD lastModified |
|---|---|---|---|---|---|
| CVE-2006-1547 | None | 7.5 | 7.8 | 7.8 | 2026-06-16T22:23:10.577 |
| CVE-2012-0391 | None | 9.8 | 9.3 | 9.3 | 2026-06-16T23:37:12.150 |
| CVE-2013-2251 | None | 9.8 | 9.3 | 9.3 | 2026-06-16T23:53:01.530 |
| CVE-2016-4437 | 8.1 | 9.8 | 6.8 | 6.8 | 2026-06-17T00:47:33.310 |
| CVE-2017-5638 | 10.0 | 9.8 | 10.0 | 10.0 | 2026-06-17T01:20:54.013 |

Per-CVE NVD sample:

| CVE | KEV | v3 released / NVD | v2 released / NVD |
|---|---|---|---|
| CVE-2002-1630 | False | None / None | 7.5 / 7.5 |
| CVE-2003-0866 | False | None / None | 5.0 / 5.0 |
| CVE-2006-0042 | False | None / None | 5.0 / 5.0 |
| CVE-2006-1393 | False | None / None | 4.3 / 4.3 |
| CVE-2006-2743 | False | None / None | 5.1 / 5.1 |
| CVE-2007-0086 | False | None / None | 7.8 / 7.8 |
| CVE-2007-0098 | False | None / None | 6.8 / 6.8 |
| CVE-2007-1491 | False | None / None | 5.2 / 5.2 |
| CVE-2007-5342 | False | None / None | 6.4 / 6.4 |
| CVE-2008-0732 | False | None / None | 2.1 / 2.1 |
| CVE-2008-2939 | False | None / None | 4.3 / 4.3 |
| CVE-2008-5301 | False | None / None | 6.4 / 6.4 |
| CVE-2009-0796 | False | None / None | 2.6 / 2.6 |
| CVE-2010-1849 | False | None / None | 5.0 / 5.0 |
| CVE-2010-2952 | False | None / None | 4.3 / 4.3 |
| CVE-2011-2712 | False | None / None | 2.6 / 2.6 |
| CVE-2011-3481 | False | None / None | 4.3 / 4.3 |
| CVE-2011-3923 | False | 9.8 / 9.8 | 7.5 / 7.5 |
| CVE-2011-4130 | False | None / None | 9.0 / 9.0 |
| CVE-2012-0047 | False | None / None | 4.3 / 4.3 |
| CVE-2012-0490 | False | None / None | 4.0 / 4.0 |
| CVE-2012-1667 | False | None / None | 8.5 / 8.5 |
| CVE-2012-3526 | False | None / None | 5.0 / 5.0 |
| CVE-2012-3546 | False | None / None | 4.3 / 4.3 |
| CVE-2012-4458 | False | None / None | 5.0 / 5.0 |
| CVE-2012-5616 | False | None / None | 1.5 / 1.5 |
| CVE-2013-1896 | False | None / None | 4.3 / 4.3 |
| CVE-2013-1976 | False | None / None | 6.9 / 6.9 |
| CVE-2013-4156 | False | None / None | 6.8 / 6.8 |
| CVE-2014-0230 | False | None / None | 7.8 / 7.8 |
| CVE-2015-8797 | False | 6.1 / 6.1 | 4.3 / 4.3 |
| CVE-2016-0709 | False | 7.2 / 7.2 | 9.0 / 9.0 |
| CVE-2016-0783 | False | 7.5 / 7.5 | 5.0 / 5.0 |
| CVE-2016-4979 | False | 7.5 / 7.5 | 5.0 / 5.0 |
| CVE-2016-6794 | False | 5.3 / 5.3 | 5.0 / 5.0 |
| CVE-2016-6804 | False | 7.8 / 7.8 | 9.3 / 9.3 |
| CVE-2016-6805 | False | 5.9 / 5.9 | 4.3 / 4.3 |
| CVE-2016-6811 | False | 8.8 / 8.8 | 9.0 / 9.0 |
| CVE-2016-6816 | False | 7.1 / 7.1 | 6.8 / 6.8 |
| CVE-2016-8750 | False | 6.5 / 6.5 | 4.0 / 4.0 |
| CVE-2017-15707 | False | 6.2 / 6.2 | 5.0 / 5.0 |
| CVE-2017-15717 | False | 6.1 / 6.1 | 4.3 / 4.3 |
| CVE-2017-5662 | False | 7.3 / 7.3 | 7.9 / 7.9 |
| CVE-2017-7667 | False | 7.5 / 7.5 | 5.0 / 5.0 |
| CVE-2017-7685 | False | 5.3 / 5.3 | 5.0 / 5.0 |
| CVE-2017-9802 | False | 6.1 / 6.1 | 4.3 / 4.3 |
| CVE-2018-1301 | False | 5.9 / 5.9 | 4.3 / 4.3 |
| CVE-2018-1321 | False | 7.2 / 7.2 | 6.5 / 6.5 |
| CVE-2018-15919 | False | 5.3 / 5.3 | 5.0 / 5.0 |
| CVE-2020-35452 | False | 7.3 / 7.3 | 6.8 / 6.8 |
| CVE-2006-1547 | True | None / 7.5 | 7.8 / 7.8 |
| CVE-2012-0391 | True | None / 9.8 | 9.3 / 9.3 |
| CVE-2013-2251 | True | None / 9.8 | 9.3 / 9.3 |
| CVE-2016-3088 | True | 9.8 / 9.8 | 7.5 / 7.5 |
| CVE-2016-4437 | True | 8.1 / 9.8 | 6.8 / 6.8 |
| CVE-2016-8735 | True | 9.8 / 9.8 | 7.5 / 7.5 |
| CVE-2017-12615 | True | 8.1 / 8.1 | 6.8 / 6.8 |
| CVE-2017-12617 | True | 8.1 / 8.1 | 6.8 / 6.8 |
| CVE-2017-5638 | True | 10.0 / 9.8 | 10.0 / 10.0 |
| CVE-2017-9791 | True | 9.8 / 9.8 | 7.5 / 7.5 |
| CVE-2017-9805 | True | 8.1 / 8.1 | 6.8 / 6.8 |
| CVE-2019-0211 | True | 7.8 / 7.8 | 7.2 / 7.2 |
| CVE-2021-40438 | True | 9.0 / 9.0 | 6.8 / 6.8 |
