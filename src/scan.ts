import type { EnvEntry, ParsedEnv } from "./env";

export type Severity = "high" | "medium";

export interface Finding {
  /** 1-based line number. */
  line: number;
  column: number;
  /** Human-readable detector name. */
  pattern: string;
  severity: Severity;
  /** Masked preview of the matched secret (never the full value). */
  redacted: string;
}

const SECRET_PATTERNS: { name: string; severity: Severity; re: RegExp }[] = [
  { name: "AWS access key ID", severity: "high", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "GitHub token", severity: "high", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b/g },
  { name: "GitHub fine-grained PAT", severity: "high", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: "Slack token", severity: "high", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "Private key block", severity: "high", re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { name: "JWT", severity: "medium", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  {
    name: "Connection string with password",
    severity: "high",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|amqp|redis):\/\/[^/\s:]+:[^@\s]+@/gi,
  },
  {
    name: "Secret-like assignment",
    severity: "medium",
    re: /\b(?:api[_-]?key|secret|passwd|password|pwd|token|access[_-]?key)\b\s*[:=]\s*['"][^'"\s]{8,}['"]/gi,
  },
];

function redact(value: string): string {
  if (value.length <= 8) return "••••";
  return `${value.slice(0, 4)}…${value.slice(-2)} (${value.length} chars)`;
}

export function scanText(text: string): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const { name, severity, re } of SECRET_PATTERNS) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        findings.push({
          line: idx + 1,
          column: m.index,
          pattern: name,
          severity,
          redacted: redact(m[0]),
        });
        if (m[0].length === 0) re.lastIndex++;
      }
    }
  });
  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}

export interface FileFinding extends Finding {
  file: string;
}

export function scanFiles(files: { name: string; text: string }[]): FileFinding[] {
  const all: FileFinding[] = [];
  for (const f of files) {
    for (const finding of scanText(f.text)) {
      all.push({ ...finding, file: f.name });
    }
  }
  return all.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
}

export function formatFindings(findings: FileFinding[]): string {
  if (findings.length === 0) return "No secrets detected.\n";
  const lines = findings.map(
    (f) => `${f.file}:${f.line} [${f.severity}] ${f.pattern}: ${f.redacted}`
  );
  return lines.join("\n") + "\n";
}

export interface EnvDrift {
  onlyInA: string[];
  onlyInB: string[];
  /** Keys present in both whose values differ. */
  different: string[];
  sameCount: number;
}

/** Compare two parsed .env documents by key (later duplicates win). */
export function compareEnv(a: ParsedEnv, b: ParsedEnv): EnvDrift {
  const mapA = new Map(a.entries.map((e) => [e.key, e.value]));
  const mapB = new Map(b.entries.map((e) => [e.key, e.value]));
  const onlyInA: string[] = [];
  const onlyInB: string[] = [];
  const different: string[] = [];
  let sameCount = 0;
  for (const [key, value] of mapA) {
    if (!mapB.has(key)) onlyInA.push(key);
    else if (mapB.get(key) !== value) different.push(key);
    else sameCount++;
  }
  for (const key of mapB.keys()) {
    if (!mapA.has(key)) onlyInB.push(key);
  }
  const sorted = (arr: string[]) => arr.sort((x, y) => x.localeCompare(y));
  return {
    onlyInA: sorted(onlyInA),
    onlyInB: sorted(onlyInB),
    different: sorted(different),
    sameCount,
  };
}

export function formatDrift(drift: EnvDrift, nameA: string, nameB: string): string {
  const section = (title: string, keys: string[]) =>
    keys.length ? `${title}:\n${keys.map((k) => `  - ${k}`).join("\n")}\n` : "";
  const parts = [
    `Compared ${nameA} vs ${nameB}`,
    `Same keys with identical values: ${drift.sameCount}`,
    ``,
    section(`Only in ${nameA}`, drift.onlyInA),
    section(`Only in ${nameB}`, drift.onlyInB),
    section("Different values (values are hidden)", drift.different),
  ];
  const body = parts.join("\n");
  return body.includes("- ") || drift.sameCount >= 0
    ? body + (drift.onlyInA.length || drift.onlyInB.length || drift.different.length ? "" : "No differences found.\n")
    : body;
}

export interface BaselineEntry {
  key: string;
  /** SHA-256 hex of the value (never the raw secret). */
  hash: string;
}

export interface Baseline {
  createdAt: string;
  sourceName: string;
  entries: BaselineEntry[];
}

export function hashValue(value: string): string {
  // FNV-1a 64-bit rendered as hex: collision-resistant enough for drift
  // detection within a developer's own machine and dependency-free.
  // (The builtin crypto module is used in the extension layer to upgrade
  //  stored baselines to SHA-256 when writing them.)
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < value.length; i++) {
    hash ^= BigInt(value.charCodeAt(i));
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, "0");
}

export function makeBaseline(parsed: ParsedEnv, sourceName: string, hashFn: (v: string) => string): Baseline {
  const seen = new Map<string, string>();
  for (const e of parsed.entries) seen.set(e.key, e.value);
  return {
    createdAt: new Date().toISOString(),
    sourceName,
    entries: [...seen.entries()].map(([key, value]) => ({ key, hash: hashFn(value) })),
  };
}

export interface BaselineDiff {
  added: string[];
  removed: string[];
  changed: string[];
  unchangedCount: number;
}

export function diffAgainstBaseline(
  baseline: Baseline,
  current: ParsedEnv,
  hashFn: (v: string) => string
): BaselineDiff {
  const base = new Map(baseline.entries.map((e) => [e.key, e.hash]));
  const now = new Map<string, string>();
  for (const e of current.entries) now.set(e.key, hashFn(e.value));

  const added: string[] = [];
  const removed: string[] = [];
  const changed: string[] = [];
  let unchangedCount = 0;
  for (const [key, hash] of now) {
    if (!base.has(key)) added.push(key);
    else if (base.get(key) !== hash) changed.push(key);
    else unchangedCount++;
  }
  for (const key of base.keys()) {
    if (!now.has(key)) removed.push(key);
  }
  const sorted = (arr: string[]) => arr.sort((x, y) => x.localeCompare(y));
  return {
    added: sorted(added),
    removed: sorted(removed),
    changed: sorted(changed),
    unchangedCount,
  };
}

export function formatBaselineDiff(diff: BaselineDiff, baseline: Baseline): string {
  const section = (title: string, keys: string[]) =>
    keys.length ? `${title}:\n${keys.map((k) => `  - ${k}`).join("\n")}\n` : "";
  const parts = [
    `Compared against baseline from ${baseline.createdAt} (${baseline.sourceName})`,
    `Unchanged keys: ${diff.unchangedCount}`,
    ``,
    section("Added since baseline", diff.added),
    section("Removed since baseline", diff.removed),
    section("Changed since baseline (values hidden)", diff.changed),
  ];
  return (
    parts.join("\n") +
    (diff.added.length || diff.removed.length || diff.changed.length ? "" : "No differences from the baseline.\n")
  );
}

/** Keys of a parsed env as a plain list (for reports). */
export function entryKeys(parsed: ParsedEnv): string[] {
  return [...new Set(parsed.entries.map((e) => e.key))];
}

export type { EnvEntry };
