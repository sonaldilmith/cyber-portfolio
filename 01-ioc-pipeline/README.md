# 01 — IOC extraction pipeline

Turns messy text (incident reports, phishing emails, chat logs, Zeek output)
into clean, deduplicated, **defanged** indicators, then exports them as JSON,
a Markdown report, and a STIX 2.1 bundle.

**Why this is a real job:** every SOC gets indicators as prose. Copy-pasting
them by hand produces typos, live clickable links in tickets, and duplicate
entries across reports. This tool is the boring automation that prevents that.

## What it demonstrates

- **Type classification** — MD5/SHA-1/SHA-256 by length, IPv4/IPv6, domain,
  URL, email — with validation, not just regex matching.
- **Refang → work → defang** — the analyst convention `hxxp://evil[.]com`
  is parsed correctly and re-defanged on output so tickets stay non-clickable.
- **Noise suppression** — RFC1918/loopback/link-local/CGNAT addresses and a
  vendor allowlist are dropped, so `192.168.1.1` and `microsoft.com` never
  become "threat intel". Filenames like `invoice.pdf` are not mistaken for domains.
- **STIX 2.1 export** — valid `bundle` of `indicator` objects with deterministic
  IDs, so re-running on the same report produces stable output for diffing.

## Usage

```bash
# from a file
node iocforge.js --in samples/report.txt --out out --format all

# from a pipe
cat report.txt | node iocforge.js --stdin --format md

# just JSON
node iocforge.js -i report.txt -f json
```

Outputs land in `--out` (default `./out`):

| File | Content |
|------|---------|
| `iocs.json` | Normalised indicator list with types and offsets |
| `stix.json` | STIX 2.1 bundle |
| `report.md` | Defanged tables grouped by type |

Exit codes: `0` indicators found, `1` none found, `2` usage error — so it
drops straight into a CI step or a shell pipeline.

## Example

Input line:

```
The link pointed to hxxps://secure-invoice-portal[.]co[.]uk/track/login.php?ref=88213
resolved to 45.155.204[.]117 and 2a02:6ea0:c9a1::1f
```

Output:

```
url     hxxps://secure-invoice-portal[.]co[.]uk/track/login[.]php?ref=88213
ipv4    45[.]155[.]204[.]117
ipv6    2a02:6ea0:c9a1::1f
```

## Tests

```bash
node --test test/iocforge.test.js
```

11 tests covering refang/defang round-trips, reserved-range rejection, IPv4
octet validation, filename-vs-domain disambiguation, email-domain
suppression, compressed IPv6 capture, and STIX bundle structure.

## Limitations (read this before trusting it)

- **IOC type is not a verdict.** A domain in a report is a lead, not a
  confirmation. There is no enrichment or reputation lookup here by design —
  add that as a separate, rate-limited step.
- **The allowlist is opinionated.** `BENIGN_ALLOWLIST` covers common vendor
  noise; tune it to your environment or you will suppress a real finding one day.
- **Domain validation is heuristic.** It checks the TLD against a curated list,
  so brand-new TLDs need adding. Punycode is accepted but **not** decoded —
  homoglyph detection is not implemented.
- **No file extraction.** It reads text; it does not parse binaries, PDFs or
  OOXML. Feed it extracted text.
- **Deterministic STIX IDs are for diffing**, not for cross-org correlation —
  they are not UUIDv5 against a shared namespace.

## Next steps I'd add

- Reputation enrichment (VirusTotal / abuse.ch) behind an explicit `--enrich` flag.
- YARA rule generation from hash + string indicators.
- A `--baseline` mode that only emits indicators not seen in previous runs.
