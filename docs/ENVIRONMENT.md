# Hardware, software and execution procedure

## 1. Testbed and scan acquisition (2022-03-26)

| Item | Value |
|---|---|
| Network | isolated virtual lab network 192.168.179.0/24 |
| Targets | 9 virtual hosts: .129, .132, .135, .137, .140, .142, .143, .145, .148 |
| Scanner | Nmap service/version detection with the `vulscan.nse` and `vulners.nse` NSE scripts |
| Scan window | 2022-03-26 15:32:26 to 16:51:01 (timestamps inside each file) |
| Output | 16 files, one per (scan round, host), 1.1 MB in total, in `inputs/scans/` |
| Scan options | service/version detection; the scanned port list of each host is the first field of its file |

File names are `<prefix> - <host>.txt`; several hosts were scanned more than once on the same day,
which is why 16 files cover 9 hosts. Per host, the files record the open ports and the Nmap service fields:

| Host | Open ports | Services reported by Nmap | OS guess |
|---|---:|---|---|
| .129 | 1 | OpenSSH 5.9p1 Debian 5ubuntu1.1 | Linux 3.2 - 4.9 |
| .132 | 30 | Apache httpd 2.2.8, ProFTPD 1.3.1, MySQL 5.0.51a, OpenSSH 4.7p1, PostgreSQL 8.3, ISC BIND 9.4.2, Tomcat, ... | Linux 2.6.9 - 2.6.33 |
| .135 | 3 | Apache httpd 2.4.18, OpenSSH 7.2p2, vsftpd 3.0.3 | Linux 3.2 - 4.9 |
| .137 | 1 | Apache httpd 2.0.54 | Linux 2.6.8 - 2.6.12 |
| .140 | 2 | Apache httpd 2.4.18, OpenSSH 7.2p2 | Linux 3.2 - 4.9 |
| .142 | 17 | Apache httpd 2.2.22, OpenSSH 5.9p1, Nagios NSCA, ... | Linux 2.6.32 - 3.10 |
| .143 | 13 | same service set as .132 on fewer ports (identical CVE set) | Linux 2.6.9 - 2.6.33 |
| .145 | 6 | Apache httpd 2.2.14, Sendmail, Dovecot imapd, xrdp | Linux 2.6.17 - 2.6.36 |
| .148 | 2 | OpenSSH 7.6p1 Ubuntu 4ubuntu0.5, Apache httpd (no version string) | Linux 3.2 - 4.9 |

On .148, Nmap returned no version for Apache httpd, and `vulscan.nse` matched the bare product name
against its database: 1,065 of the 1,100 distinct CVEs on that host come from this single port. This is
the main reason the cohort is concentrated on one host. 970 CVEs are reported only by this port. These
are product-name matches, not version-confirmed findings, and they include 11 of the 13 KEV-listed CVEs
of the cohort (Apache Struts, Tomcat, ActiveMQ and Shiro records matched through the "Apache" product
string). The two remaining KEV records (CVE-2019-0211, CVE-2021-40438) are version-matched by
`vulners.nse` on Apache httpd 2.4.18 (.135, .140). `exp2_leave_one_host_out.csv` reports every headline
statistic with .148 removed (466 CVEs, 2 KEV-listed, Spearman rho 0.7021).

The scan output files do not record the hypervisor, the scanning machine or the Nmap and NSE script
versions, so these are not listed here.

## 2. Analysis environment (used for every number in the manuscript)

| Item | Value |
|---|---|
| Machine | Apple M3 (8 cores), 16 GB RAM |
| OS | macOS 26.7.3 |
| Python | 3.9.6 |
| Libraries | pandas 2.2.3, numpy 2.0.2, scipy 1.13.1, matplotlib 3.9.4 |
| Database | none: the evaluation pipeline reads the snapshot files directly; PostgreSQL is not used |
| Network access during the run | none: all inputs are local snapshot files |
| Runtime | about 110 s for all five experiments and figures (NVD parsing dominates) |

## 3. Input snapshots

All 35 public input files are frozen. Their sizes, SHA-256 hashes and internally declared versions and
dates are listed in `inputs/SNAPSHOTS.md` and `inputs/snapshot_manifest.json`. The files themselves are
attached to the GitHub release of this repository as `input-snapshots.tar.gz` (see the README), because
several upstream sources no longer serve these versions (the NVD JSON 1.1 feeds have been retired, and
the exploit repositories are moving heads).

| Source | Version / date |
|---|---|
| NVD CVE feeds, JSON 1.1 (2002-2025; 1999-2001 files are empty) | feed timestamps 2024-04-11 to 2025-04-16; 285,806 records |
| FIRST EPSS | daily file 2025-04-17, model v2025.03.14 |
| CISA KEV | 1,463 entries, last `dateAdded` 2025-11-21 |
| MITRE CWE | 4.17 (2025-04-03) |
| MITRE CAPEC | 3.9 (2023-01-24) |
| MITRE ATT&CK Enterprise (STIX 2.1) | 18.0 (2025-10-28) |
| Exploit-DB, Metasploit, PoC-in-GitHub exports | 46,944 / 6,078 / 18,718 rows, written 2025-12-25 |

## 4. Execution procedure followed by the authors

1. Verify the inputs: `shasum -a 256 -c input-snapshots/SHA256SUMS` next to the extracted `input-snapshots/` folder, and
   compare `inputs/scans/*` with `CHECKSUMS.sha256`.
2. Run the evaluation pipeline once (one command, no parameters; all parameters are fixed in
   `docs/METHOD_SPEC.md`, section 1).
3. The pipeline writes the derived files, tables, figures and `RESULTS.md` that are published here
   under `results/`. The manuscript's numbers are copied from `RESULTS.md`.
4. Determinism: the pipeline was run on 2026-12-05 and again on 2026-12-21 on the same inputs; all 25
   derived CSV/JSON outputs are byte-identical (`verification/rerun/`).

The VulnAI platform source code is not part of this package. Section 3 of `docs/VERIFY.md` describes
how every reported number can be recomputed from the published files without it.
