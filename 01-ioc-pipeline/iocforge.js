#!/usr/bin/env node
/**
 * iocforge - indicator extraction, normalisation, defanging and STIX 2.1 export.
 *
 * Zero dependencies. Reads free text (reports, email headers, chat logs, CSVs,
 * Zeek output) and pulls out indicators, then emits analyst-safe artifacts.
 *
 * Usage:
 *   node iocforge.js --in samples/report.txt --out out/ --format all
 *   cat report.txt | node iocforge.js --stdin --format md
 *
 * Exit codes: 0 = indicators found, 1 = none found, 2 = usage error.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// Reference data
// ---------------------------------------------------------------------------

// Domains that appear in every report and are never worth an alert.
const BENIGN_ALLOWLIST = new Set([
  'microsoft.com', 'windows.com', 'windowsupdate.com', 'office.com',
  'google.com', 'gstatic.com', 'googleapis.com', 'youtube.com',
  'cloudflare.com', 'amazonaws.com', 'akamai.net', 'apple.com',
  'mozilla.org', 'w3.org', 'schema.org', 'example.com', 'localhost',
  'github.com', 'githubusercontent.com', 'python.org', 'nodejs.org',
]);

// Second-level labels that make a suffix a registrable domain boundary.
const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
  'co.jp', 'or.jp', 'co.nz', 'co.za', 'com.br', 'com.mx', 'com.tr',
  'com.cn', 'com.hk', 'com.sg', 'co.in', 'co.il', 'com.ar', 'com.pl',
]);

// File-extension-looking suffixes that are almost always filenames, not TLDs.
const FILE_EXTENSIONS = new Set([
  'exe', 'dll', 'js', 'vbs', 'ps1', 'bat', 'cmd', 'scr', 'msi', 'jar',
  'txt', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'zip', 'rar', '7z', 'gz',
  'png', 'jpg', 'jpeg', 'gif', 'html', 'htm', 'php', 'asp', 'aspx',
  'json', 'xml', 'csv', 'log', 'py', 'sh', 'bin', 'dat', 'tmp', 'lnk',
  'hta', 'iso', 'img', 'one', 'rtf', 'svg', 'ico', 'css', 'map', 'wasm',
]);

const VALID_TLDS = new Set([
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name',
  'pro', 'mobi', 'asia', 'tel', 'travel', 'jobs', 'cat', 'coop', 'aero',
  'museum', 'io', 'co', 'ai', 'app', 'dev', 'cloud', 'xyz', 'top', 'site',
  'online', 'shop', 'store', 'club', 'live', 'life', 'world', 'space',
  'website', 'tech', 'digital', 'agency', 'solutions', 'services', 'network',
  'systems', 'email', 'support', 'link', 'click', 'download', 'stream',
  'icu', 'cyber', 'buzz', 'monster', 'rest', 'bar', 'wiki', 'work', 'fit',
  'uk', 'de', 'fr', 'nl', 'ru', 'cn', 'jp', 'in', 'br', 'au', 'ca', 'us',
  'it', 'es', 'se', 'no', 'fi', 'dk', 'pl', 'tr', 'il', 'kr', 'sg', 'hk',
  'mx', 'ar', 'za', 'nz', 'ie', 'be', 'at', 'ch', 'cz', 'gr', 'pt', 'ro',
  'ua', 'kz', 'su', 'cc', 'tv', 'me', 'ly', 'gd', 'tk', 'ml', 'ga', 'cf',
  'gq', 'pw', 'ws', 'nu', 'fm', 'am', 'az', 'by', 'ee', 'lt', 'lv', 'md',
  'mk', 'rs', 'si', 'sk', 'bg', 'hr', 'hu', 'is', 'lu', 'mt', 'ng', 'ke',
  'pk', 'bd', 'lk', 'np', 'ph', 'id', 'my', 'th', 'vn', 'tw', 'cl', 'pe',
  'ec', 'uy', 've', 'py', 'bo', 'cr', 'pa', 'do', 'gt', 'sv', 'hn',
]);

// ---------------------------------------------------------------------------
// Defang / refang
// ---------------------------------------------------------------------------

/** Make an indicator safe to paste into a ticket, chat or report. */
function defang(value) {
  return value
    .replace(/^http:/i, 'hxxp:')
    .replace(/^https:/i, 'hxxps:')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]')
    .replace(/^(\d+)\[\.\](\d+)\[\.\](\d+)\[\.\](\d+)$/, '$1[.]$2[.]$3[.]$4');
}

/** Undo the common defanging conventions so indicators become usable. */
function refang(value) {
  return value
    .replace(/\[\.\]|\(\.\)|\{\.\}|\s*\.\s*/g, '.')
    .replace(/\[@\]|\(@\)|\{@\}/g, '@')
    .replace(/\[\:\]|\(:\)/g, ':')
    .replace(/hxxps?/gi, (m) => m.toLowerCase().replace('xx', 'tt'))
    .replace(/\[\/\]/g, '/');
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function isIPv4(value) {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    if (p.length > 1 && p.startsWith('0')) return false;
    return Number(p) <= 255;
  });
}

/** RFC1918 / loopback / link-local / CGNAT / multicast / reserved. */
function isNonRoutableIPv4(ip) {
  const [a, b] = ip.split('.').map(Number);
  if (a === 10) return true;                       // 10.0.0.0/8
  if (a === 127) return true;                      // loopback
  if (a === 0) return true;                        // this-network
  if (a === 169 && b === 254) return true;         // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true;         // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 192 && b === 0) return true;           // TEST-NET-1
  if (a === 198 && b === 51) return true;          // TEST-NET-2
  if (a === 203 && b === 0) return true;           // TEST-NET-3
  if (a >= 224) return true;                       // multicast + reserved
  return false;
}

function isIPv6(value) {
  // Deliberately strict-but-practical: 2+ groups, hex only, no zone index.
  if (!/^[0-9a-f:]+$/i.test(value)) return false;
  if ((value.match(/:/g) || []).length < 2) return false;
  if (value.includes(':::')) return false;
  // A 6x2-hex-group value is a MAC address, not an address on the wire.
  if (/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value)) return false;
  try {
    // URL parsing is the most reliable stdlib IPv6 normaliser in Node.
    const u = new URL(`http://[${value}]/`);
    return u.hostname.startsWith('[');
  } catch {
    return false;
  }
}

function isNonRoutableIPv6(ip) {
  const lower = ip.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80') || // link-local
    lower.startsWith('fc') ||   // ULA
    lower.startsWith('fd')      // ULA
  );
}

function isHash(value) {
  if (!/^[a-fA-F0-9]+$/.test(value)) return false;
  return [32, 40, 64].includes(value.length);
}

function hashType(value) {
  return { 32: 'md5', 40: 'sha1', 64: 'sha256' }[value.length] || null;
}

function registrableDomain(host) {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length < 2) return null;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isDomain(value) {
  const host = value.toLowerCase();
  if (host.length > 253 || !host.includes('.')) return false;
  const labels = host.split('.');
  if (labels.some((l) => l.length === 0 || l.length > 63)) return false;
  if (!labels.every((l) => /^[a-z0-9-]+$/.test(l) && !l.startsWith('-') && !l.endsWith('-') && !l.includes('--'))) {
    // allow punycode xn-- prefixes
    if (!labels.every((l) => /^[a-z0-9-]+$/.test(l))) return false;
  }
  const tld = labels[labels.length - 1];
  if (FILE_EXTENSIONS.has(tld)) return false;
  if (!/^[a-z]{2,}$/.test(tld) && !tld.startsWith('xn--')) return false;
  return VALID_TLDS.has(tld) || tld.startsWith('xn--');
}

function isEmail(value) {
  const at = value.split('@');
  if (at.length !== 2) return false;
  if (!/^[^\s@]+$/.test(at[0]) || at[0].length > 64) return false;
  return isDomain(at[1]);
}

function isBenign(value) {
  const host = value.toLowerCase().replace(/^www\./, '');
  const root = registrableDomain(host) || host;
  return BENIGN_ALLOWLIST.has(host) || BENIGN_ALLOWLIST.has(root);
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

const PATTERNS = [
  // Hashes first: they must win over the domain/IP heuristics on hex-ish text.
  { type: 'hash', re: /\b[a-fA-F0-9]{64}\b/g },
  { type: 'hash', re: /\b[a-fA-F0-9]{40}\b/g },
  { type: 'hash', re: /\b[a-fA-F0-9]{32}\b/g },
  { type: 'url', re: /\bh(?:tt|xx)ps?:\/\/[^\s<>"'`)\]]+/gi },
  { type: 'email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g },
  { type: 'ipv4', re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g },
  // Allows empty groups so compressed forms (2a02:6ea0:c9a1::1f) match.
  { type: 'ipv6', re: /\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b/g },
  { type: 'domain', re: /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b/g },
];

/** Pull indicators out of a blob of text. */
function extract(rawText) {
  const text = refang(rawText);
  const byKey = new Map();

  for (const { type, re } of PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const value = m[0].replace(/[.,;:!?)\]}'"]+$/, '');
      if (!value) continue;

      const verdict = classify(value, type);
      if (!verdict) continue;

      // A domain that only ever appears as the right half of an email is
      // already represented by that email indicator - do not double-report.
      const insideEmail = type === 'domain' && text[m.index - 1] === '@';

      const key = `${verdict.type}:${verdict.canonical}`;
      const existing = byKey.get(key);
      if (existing) {
        existing.insideEmail = existing.insideEmail && insideEmail;
        continue;
      }

      byKey.set(key, {
        type: verdict.type,
        value: verdict.canonical,
        raw: value,
        defanged: defang(verdict.canonical),
        source_offset: m.index,
        insideEmail,
      });
    }
  }

  return [...byKey.values()]
    .filter((i) => !(i.type === 'domain' && i.insideEmail))
    .map(({ insideEmail, ...rest }) => rest);
}

/** Validate a candidate against its claimed type; return a canonical form. */
function classify(value, claimedType) {
  if (claimedType === 'hash' || isHash(value)) {
    if (!isHash(value)) return null;
    return { type: hashType(value), canonical: value.toLowerCase() };
  }

  if (claimedType === 'url' || /^h(?:tt|xx)ps?:\/\//i.test(value)) {
    try {
      const u = new URL(refang(value));
      // Normalise: lowercase host, strip default port and trailing dot.
      const host = u.hostname.toLowerCase().replace(/\.$/, '');
      if (!host) return null;
      // Same allowlist applies to the host behind a URL, not just bare domains.
      if (isBenign(host)) return null;
      const canonical = `${u.protocol.toLowerCase()}//${host}${u.port ? ':' + u.port : ''}${u.pathname}${u.search}`;
      return { type: 'url', canonical };
    } catch {
      return null;
    }
  }

  if (claimedType === 'email' || value.includes('@')) {
    if (!isEmail(value)) return null;
    return { type: 'email', canonical: value.toLowerCase() };
  }

  if (claimedType === 'ipv4' || isIPv4(value)) {
    if (!isIPv4(value)) return null;
    if (isNonRoutableIPv4(value)) return null; // internal noise, not an IOC
    return { type: 'ipv4', canonical: value };
  }

  if (claimedType === 'ipv6' || isIPv6(value)) {
    if (!isIPv6(value)) return null;
    if (isNonRoutableIPv6(value)) return null;
    return { type: 'ipv6', canonical: value.toLowerCase() };
  }

  if (claimedType === 'domain' || value.includes('.')) {
    if (!isDomain(value)) return null;
    const canonical = value.toLowerCase().replace(/\.$/, '');
    if (isBenign(canonical)) return null; // drop report boilerplate
    if (isIPv4(canonical)) return null;   // already handled as ipv4
    return { type: 'domain', canonical };
  }

  return null;
}

// ---------------------------------------------------------------------------
// Output formats
// ---------------------------------------------------------------------------

function toStix(indicators, sourceName) {
  const now = new Date().toISOString();
  const objects = indicators.map((ioc) => {
    const pattern = stixPattern(ioc);
    return {
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${uuidv5(pattern)}`,
      created: now,
      modified: now,
      name: ioc.value,
      description: `${ioc.type} extracted from ${sourceName}`,
      pattern,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: now,
      labels: ['malicious-activity'],
    };
  });

  return {
    type: 'bundle',
    id: `bundle--${uuidv5(sourceName + now)}`,
    spec_version: '2.1',
    objects,
  };
}

function stixPattern(ioc) {
  const esc = (s) => s.replace(/'/g, "\\'");
  switch (ioc.type) {
    case 'ipv4':
    case 'ipv6':
      return `[ipv4-addr:value = '${esc(ioc.value)}']`.replace('ipv4', ioc.type === 'ipv6' ? 'ipv6' : 'ipv4');
    case 'domain':
      return `[domain-name:value = '${esc(ioc.value)}']`;
    case 'url':
      return `[url:value = '${esc(ioc.value)}']`;
    case 'email':
      return `[email-addr:value = '${esc(ioc.value)}']`;
    case 'md5':
    case 'sha1':
    case 'sha256':
      return `[file:hashes.'${ioc.type.toUpperCase()}' = '${esc(ioc.value)}']`;
    default:
      return `[x-unknown:value = '${esc(ioc.value)}']`;
  }
}

/** Deterministic UUIDv5-ish id so re-runs produce stable STIX ids. */
function uuidv5(name) {
  const h = crypto.createHash('sha1').update(name).digest('hex');
  const variant = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function toMarkdown(indicators, meta) {
  const groups = groupBy(indicators, (i) => i.type);
  const lines = [];

  lines.push(`# IOC Report: ${meta.source}`);
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push(`Indicators: ${indicators.length}`);
  lines.push('');
  lines.push('> All indicators below are **defanged**. Refang before use in tooling.');
  lines.push('');

  for (const [type, items] of Object.entries(groups).sort()) {
    lines.push(`## ${type} (${items.length})`);
    lines.push('');
    lines.push('| Indicator |');
    lines.push('|---|');
    for (const i of items) lines.push(`| \`${i.defanged}\` |`);
    lines.push('');
  }

  return lines.join('\n');
}

function groupBy(items, keyFn) {
  return items.reduce((acc, item) => {
    const k = keyFn(item);
    (acc[k] = acc[k] || []).push(item);
    return acc;
  }, {});
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = { format: 'all', out: null, input: null, stdin: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--in' || a === '-i') args.input = argv[++i];
    else if (a === '--out' || a === '-o') args.out = argv[++i];
    else if (a === '--format' || a === '-f') args.format = argv[++i];
    else if (a === '--stdin') args.stdin = true;
    else if (a === '--help' || a === '-h') args.help = true;
  }
  return args;
}

const HELP = `iocforge - extract, normalise, defang and export indicators

  node iocforge.js --in <file> [--out <dir>] [--format json|stix|md|all]
  cat <file> | node iocforge.js --stdin [--format md]

Outputs are written to --out (default: ./out) as iocs.json, stix.json, report.md.`;

function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.help) {
    console.log(HELP);
    return 0;
  }

  let text;
  let source;

  if (args.stdin) {
    text = fs.readFileSync(0, 'utf8');
    source = 'stdin';
  } else if (args.input) {
    if (!fs.existsSync(args.input)) {
      console.error(`error: no such file: ${args.input}`);
      return 2;
    }
    text = fs.readFileSync(args.input, 'utf8');
    source = path.basename(args.input);
  } else {
    console.error(HELP);
    return 2;
  }

  const indicators = extract(text);

  if (indicators.length === 0) {
    console.error('no indicators found');
    return 1;
  }

  const outDir = args.out || path.join(process.cwd(), 'out');
  fs.mkdirSync(outDir, { recursive: true });

  const written = [];
  const wantAll = args.format === 'all';

  if (wantAll || args.format === 'json') {
    const p = path.join(outDir, 'iocs.json');
    fs.writeFileSync(p, JSON.stringify({ source, count: indicators.length, indicators }, null, 2));
    written.push(p);
  }
  if (wantAll || args.format === 'stix') {
    const p = path.join(outDir, 'stix.json');
    fs.writeFileSync(p, JSON.stringify(toStix(indicators, source), null, 2));
    written.push(p);
  }
  if (wantAll || args.format === 'md') {
    const p = path.join(outDir, 'report.md');
    fs.writeFileSync(p, toMarkdown(indicators, { source }));
    written.push(p);
  }

  const counts = groupBy(indicators, (i) => i.type);
  console.log(`source: ${source}`);
  console.log(`indicators: ${indicators.length}`);
  for (const [t, v] of Object.entries(counts).sort()) {
    console.log(`  ${t.padEnd(8)} ${v.length}`);
  }
  console.log('written:');
  for (const p of written) console.log(`  ${path.relative(process.cwd(), p)}`);

  return 0;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = { extract, defang, refang, isIPv4, isNonRoutableIPv4, isDomain, isEmail, toStix, toMarkdown };
