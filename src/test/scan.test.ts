import { strict as assert } from "node:assert";
import { test } from "node:test";
import { parseEnv } from "../env";
import {
  compareEnv,
  diffAgainstBaseline,
  hashValue,
  makeBaseline,
  scanText,
} from "../scan";

test("detects common secret shapes without leaking full values", () => {
  const text = [
    "const key = 'AKIAIOSFODNN7EXAMPLE';",
    "export GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx",
    "const url = 'postgres://user:s3cr3tpass@db.internal:5432/app';",
    "const harmless = 'hello world';",
  ].join("\n");
  const findings = scanText(text);
  assert.ok(findings.some((f) => f.pattern === "AWS access key ID" && f.line === 1));
  assert.ok(findings.some((f) => f.pattern === "GitHub token" && f.line === 2));
  assert.ok(findings.some((f) => f.pattern === "Connection string with password"));
  assert.ok(!findings.some((f) => f.line === 4));
  const joined = findings.map((f) => f.redacted).join(" ");
  assert.ok(!joined.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!joined.includes("s3cr3tpass"));
});

test("compareEnv reports only-in sets and differing values", () => {
  const a = parseEnv("A=1\nB=2\nC=3");
  const b = parseEnv("B=2\nC=99\nD=4");
  const drift = compareEnv(a, b);
  assert.deepEqual(drift.onlyInA, ["A"]);
  assert.deepEqual(drift.onlyInB, ["D"]);
  assert.deepEqual(drift.different, ["C"]);
  assert.equal(drift.sameCount, 1);
});

test("baseline round-trip detects added, removed and changed keys", () => {
  const baseline = makeBaseline(parseEnv("A=1\nB=2\nC=3"), ".env", hashValue);
  const diff = diffAgainstBaseline(baseline, parseEnv("A=1\nB=22\nD=4"), hashValue);
  assert.deepEqual(diff.added, ["D"]);
  assert.deepEqual(diff.removed, ["C"]);
  assert.deepEqual(diff.changed, ["B"]);
  assert.equal(diff.unchangedCount, 1);
});

test("hashValue is stable and value-sensitive", () => {
  assert.equal(hashValue("secret"), hashValue("secret"));
  assert.notEqual(hashValue("secret"), hashValue("secret2"));
});
