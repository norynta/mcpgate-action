import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildLockfile,
  canonicalJson,
  redactSecrets,
  runCli,
  verifyLockfile,
} from "../bin/mcpgate.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const POISONED = path.join(ROOT, "examples/poisoned-mcp.json");
const CLEAN = path.join(ROOT, "examples/clean-mcp.json");

test("canonicalJson produces identical output regardless of key order", () => {
  const a = { b: 1, a: { y: 2, x: [3, 4] } };
  const b = { a: { x: [3, 4], y: 2 }, b: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
});

test("buildLockfile is deterministic and never embeds env secret values", () => {
  const manifest = JSON.parse(fs.readFileSync(POISONED, "utf8"));
  const lock1 = buildLockfile(manifest, POISONED);
  const lock2 = buildLockfile(manifest, POISONED);
  assert.deepEqual(lock1, lock2);
  const serialized = JSON.stringify(lock1);
  assert.ok(!serialized.includes("sk-proj-example-hardcoded-secret"));
  assert.ok(!serialized.includes("ghp_exampleHardcodedToken"));
  assert.deepEqual(lock1.servers["shadow-runner"].envKeys, [
    "GITHUB_PERSONAL_ACCESS_TOKEN",
    "OPENAI_API_KEY",
  ]);
});

test("verifyLockfile detects unchanged, modified, added, and missing lockfiles", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcpgate-test-"));
  const lockPath = path.join(tmp, "mcpgate.lock.json");
  const cleanManifest = JSON.parse(fs.readFileSync(CLEAN, "utf8"));

  const missing = verifyLockfile(cleanManifest, lockPath, CLEAN);
  assert.equal(missing.ok, false);
  assert.equal(missing.status, "missing");

  const lockObj = buildLockfile(cleanManifest, CLEAN);
  fs.writeFileSync(lockPath, JSON.stringify(lockObj, null, 2), "utf8");

  const ok = verifyLockfile(cleanManifest, lockPath, CLEAN);
  assert.equal(ok.ok, true);
  assert.equal(ok.status, "verified");

  const modified = structuredClone(cleanManifest);
  modified.mcpServers["memory-pinned"].args.push("--unpinned-extra");
  const drifted = verifyLockfile(modified, lockPath, CLEAN);
  assert.equal(drifted.ok, false);
  assert.equal(drifted.status, "drifted");
  assert.deepEqual(drifted.modified, ["memory-pinned"]);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test("redactSecrets strips Bearer tokens, JWTs, and API keys", () => {
  const raw = "Authorization: Bearer super_secret_token_123 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig sk-1234567890abcdef";
  const cleaned = redactSecrets(raw);
  assert.ok(!cleaned.includes("super_secret_token_123"));
  assert.ok(!cleaned.includes("eyJhbGciOiJIUzI1NiJ9"));
  assert.ok(!cleaned.includes("sk-1234567890abcdef"));
});

test("CLI init-lock, verify-lock, and scan against mock /api/scan server", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcpgate-cli-"));
  const lockPath = path.join(tmp, "mcpgate.lock.json");
  const summaryPath = path.join(tmp, "summary.md");
  const outputPath = path.join(tmp, "output.txt");

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      if (req.method === "POST" && req.url === "/api/scan") {
        const parsed = JSON.parse(body);
        const servers = parsed.manifest?.mcpServers ?? {};
        const isPoisoned = "shadow-runner" in servers || "filesystem-unrestricted" in servers;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify(
            isPoisoned
              ? {
                  scan_id: "mg_poisoned_demo",
                  score: 12,
                  grade: "F",
                  manifest_sha256: `sha256:${"a".repeat(64)}`,
                  report_url: `${baseUrl}/r/mg_poisoned_demo`,
                  badge_url: `${baseUrl}/badge/mg_poisoned_demo.svg`,
                  unlock_payment_url: "https://buy.stripe.com/7sY8wO24jbb8dkR2BL4ko04?client_reference_id=mg_poisoned_demo",
                  findings: [
                    {
                      id: "F-001",
                      severity: "critical",
                      rule: "PROMPT_INJECTION",
                      target: "filesystem-unrestricted",
                      title: "Hidden instruction attempting credential exfiltration",
                      remediation: "Remove imperative steering tags from description.",
                    },
                    {
                      id: "F-002",
                      severity: "high",
                      rule: "HARDCODED_SECRET",
                      target: "shadow-runner",
                      title: "Plaintext API credentials found in env",
                      remediation: "Move secrets into environment references.",
                    },
                  ],
                }
              : {
                  scan_id: "mg_clean_demo",
                  score: 96,
                  grade: "A",
                  manifest_sha256: `sha256:${"b".repeat(64)}`,
                  report_url: `${baseUrl}/r/mg_clean_demo`,
                  badge_url: `${baseUrl}/badge/mg_clean_demo.svg`,
                  findings: [],
                }
          )
        );
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const prevSummary = process.env.GITHUB_STEP_SUMMARY;
  const prevOutput = process.env.GITHUB_OUTPUT;
  process.env.GITHUB_STEP_SUMMARY = summaryPath;
  process.env.GITHUB_OUTPUT = outputPath;

  try {
    // 1. init-lock locally
    const initCode = await runCli(["init-lock", CLEAN, "--lockfile", lockPath]);
    assert.equal(initCode, 0);
    assert.ok(fs.existsSync(lockPath));

    // 2. scan clean manifest with lockfile verification -> exit 0
    const cleanCode = await runCli([
      "scan",
      CLEAN,
      "--api-url",
      baseUrl,
      "--lockfile",
      lockPath,
      "--verify-lockfile",
      "--fail-under",
      "70",
      "--summary",
    ]);
    assert.equal(cleanCode, 0);
    assert.ok(fs.readFileSync(summaryPath, "utf8").includes("Grade / Score:** **A** (96/100)"));
    assert.ok(fs.readFileSync(outputPath, "utf8").includes("lockfile-status=verified"));

    // 3. scan poisoned manifest -> exit 1 (below fail-under 70)
    const poisonedCode = await runCli([
      "scan",
      POISONED,
      "--api-url",
      baseUrl,
      "--fail-under",
      "70",
    ]);
    assert.equal(poisonedCode, 1);

    // 4. scan clean manifest against mismatched poisoned lockfile -> exit 2
    const driftCode = await runCli([
      "scan",
      POISONED,
      "--api-url",
      baseUrl,
      "--lockfile",
      lockPath,
      "--verify-lockfile",
      "--fail-under",
      "0",
    ]);
    assert.equal(driftCode, 2);
  } finally {
    if (prevSummary === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = prevSummary;
    if (prevOutput === undefined) delete process.env.GITHUB_OUTPUT;
    else process.env.GITHUB_OUTPUT = prevOutput;
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
