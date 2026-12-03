# Cyber Portfolio — Practicals

[![tests](https://github.com/sonaldilmith/cyber-portfolio/actions/workflows/test.yml/badge.svg)](https://github.com/sonaldilmith/cyber-portfolio/actions/workflows/test.yml)

A set of small, tested, self-contained security tools I built while studying.
Each folder is one practical: a working tool, tests, sample data, and a writeup
explaining the concept it demonstrates.

Everything here is **defensive or lab-scoped**. Nothing in this repo is an
implant, backdoor, loader, or credential stealer, and nothing targets any
system I do not own or have written authorisation to test.

## Practicals

| # | Practical | Concept demonstrated | Stack | Status |
|---|-----------|----------------------|-------|--------|
| 01 | [IOC extraction pipeline](01-ioc-pipeline/) | Indicator hygiene, defanging/refanging, STIX 2.1 export | Node, zero deps | ✅ done |
| 02 | Subdomain & attack-surface recon | Passive recon, dedup, scope enforcement | Node + subfinder/httpx | planned |
| 03 | [Detection-as-code](03-detection-as-code/) | Sigma rules, labelled fixtures, CI quality gate | Node + js-yaml | ✅ done |
| 04 | ATT&CK coverage heatmap | Adversary emulation mapping, gap analysis | Python | planned |
| 05 | Hash-cracking lab | Password policy strength, cost analysis | hashcat wrapper | planned |
| 06 | TLS configuration auditor | Certificate chain, protocol/cipher posture | Node/Python | planned |
| 07 | SBOM + CVE triage | Dependency risk, EPSS/KEV prioritisation | Python | planned |
| 08 | Honeytoken management | Canary deployment, alerting | Python | planned |
| 09 | Phishing-simulation reporting | Campaign metrics, training follow-up | Python + GoPhish API | planned |
| 10 | Malware sample triage (static) | PE/ELF basics, YARA authoring, safe handling | YARA + Python | planned |

## Design rules I hold myself to

1. **Runnable, not illustrative.** Every practical runs end to end and has tests.
2. **Standard library first.** Fewer dependencies means the concept is visible.
3. **Say what it cannot do.** Each README has a limitations section — a tool that
   overstates its coverage is worse than no tool.
4. **Safe by default.** Indicators are defanged in output, internal/private
   ranges are dropped, and no sample data is live malicious infrastructure.

## Running anything

```bash
git clone <your-repo-url>
cd cyber-portfolio/01-ioc-pipeline
node --test test/iocforge.test.js
node iocforge.js --in samples/report.txt --out out --format all

cd ../03-detection-as-code
npm install
npm test
node run.js --strict
```

Node 18+ is required. No `npm install` needed for practical 01.

## Licence

MIT — see [LICENSE](LICENSE).
