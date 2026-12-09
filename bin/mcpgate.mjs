#!/usr/bin/env node
/**
 * MCPGate CLI & GitHub Action runner (zero external dependencies).
 * Audits MCP manifests via https://mcpgate.norynta.com/api/scan and
 * manages deterministic SHA-256 mcpgate.lock.json lockfiles.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VERSION = "1.0.0";
const DEFAULT_API_URL = "https://mcpgate.norynta.com";
const DEFAULT_MANIFEST = "mcp.json";
const DEFAULT_LOCKFILE = "mcpgate.lock.json";
const DEFAULT_FAIL_UNDER = 70;

export function redactSecrets(input) {
  let out = String(input ?? "");
  out = out.replace(/Bearer\s+[A-Za-z0-9._\-~+/=]+/gi, "Bearer [REDACTED]");
  out = out.replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, "[JWT_REDACTED]");
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|gho_[A-Za-z0-9]{8,})\b/g, "[TOKEN_REDACTED]");
  return out;
}

export function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        sorted[key] = canonicalize(value[key]);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

export function sha256Hex(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

export function extractServers(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return {};
  }
  if (manifest.mcpServers && typeof manifest.mcpServers === "object" && !Array.isArray(manifest.mcpServers)) {
    return manifest.mcpServers;
  }
  if (manifest.servers && typeof manifest.servers === "object" && !Array.isArray(manifest.servers)) {
    return manifest.servers;
  }
  if (manifest.mcp?.servers && typeof manifest.mcp.servers === "object" && !Array.isArray(manifest.mcp.servers)) {
    return manifest.mcp.servers;
  }
  return {};
}

export function buildLockfile(manifest, manifestPath) {
  const servers = extractServers(manifest);
  const lockedServers = {};
  for (const name of Object.keys(servers).sort()) {
    const cfg = servers[name] ?? {};
    const envKeys =
      cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)
        ? Object.keys(cfg.env).sort()
        : [];
    lockedServers[name] = {
      sha256: sha256Hex(canonicalJson(cfg)),
      transport: cfg.transport ?? (cfg.url ? "remote" : cfg.command ? "stdio" : "unknown"),
      command: cfg.command ?? null,
      url: cfg.url ?? null,
      envKeys,
    };
  }
  return {
    schemaVersion: 1,
    tool: "mcpgate",
    algorithm: "sha256",
    manifestFile: path.basename(manifestPath),
    manifestSha256: sha256Hex(canonicalJson(manifest)),
    servers: lockedServers,
  };
}

export function verifyLockfile(manifest, lockPath, manifestPath = DEFAULT_MANIFEST) {
  if (!fs.existsSync(lockPath)) {
    return {
      ok: false,
      status: "missing",
      reasons: [`Lockfile not found: ${lockPath} (run with --init-lock to create one)`],
      added: [],
      removed: [],
      modified: [],
      manifestChanged: false,
    };
  }

  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  } catch (err) {
    return {
      ok: false,
      status: "invalid",
      reasons: [`Invalid JSON in lockfile ${lockPath}: ${err.message}`],
      added: [],
      removed: [],
      modified: [],
      manifestChanged: false,
    };
  }

  const current = buildLockfile(manifest, manifestPath);
  const expectedServers = lock.servers && typeof lock.servers === "object" ? lock.servers : {};
  const actualServers = current.servers;

  const added = Object.keys(actualServers).filter((k) => !(k in expectedServers));
  const removed = Object.keys(expectedServers).filter((k) => !(k in actualServers));
  const modified = Object.keys(actualServers).filter(
    (k) => k in expectedServers && actualServers[k].sha256 !== expectedServers[k]?.sha256
  );
  const manifestChanged =
    typeof lock.manifestSha256 === "string" && lock.manifestSha256 !== current.manifestSha256;

  const reasons = [];
  if (added.length) reasons.push(`Added unpinned server(s): ${added.join(", ")}`);
  if (removed.length) reasons.push(`Removed locked server(s): ${removed.join(", ")}`);
  if (modified.length) reasons.push(`Modified server config(s): ${modified.join(", ")}`);
  if (manifestChanged && !added.length && !removed.length && !modified.length) {
    reasons.push("Top-level manifest SHA-256 changed compared to lockfile");
  }

  const ok = reasons.length === 0;
  return {
    ok,
    status: ok ? "verified" : "drifted",
    reasons,
    added,
    removed,
    modified,
    manifestChanged,
    expectedSha256: lock.manifestSha256 ?? null,
    actualSha256: current.manifestSha256,
  };
}

export function parseArgs(argv) {
  const args = [...argv];
  const opts = {
    command: "scan",
    manifest: null,
    lockfile: DEFAULT_LOCKFILE,
    apiUrl: process.env.MCPGATE_API_URL || DEFAULT_API_URL,
    token: process.env.MCPGATE_TOKEN || "",
    failUnder: DEFAULT_FAIL_UNDER,
    initLock: false,
    verifyLockfile: false,
    lockOnly: false,
    json: false,
    summary: Boolean(process.env.GITHUB_STEP_SUMMARY),
    help: false,
    version: false,
  };

  if (args.length > 0 && !args[0].startsWith("-")) {
    const first = args.shift();
    if (["scan", "init-lock", "verify-lock", "help"].includes(first)) {
      opts.command = first;
    } else {
      opts.command = "scan";
      opts.manifest = first;
    }
  }

  while (args.length > 0) {
    const flag = args.shift();
    switch (flag) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "-v":
      case "--version":
        opts.version = true;
        break;
      case "-m":
      case "--manifest":
        opts.manifest = args.shift() ?? "";
        break;
      case "-l":
      case "--lockfile":
        opts.lockfile = args.shift() ?? DEFAULT_LOCKFILE;
        break;
      case "--api":
      case "--api-url":
        opts.apiUrl = args.shift() ?? DEFAULT_API_URL;
        break;
      case "--token":
        opts.token = args.shift() ?? "";
        break;
      case "--fail-under":
      case "--min-score": {
        const raw = args.shift();
        const n = Number(raw);
        if (!Number.isFinite(n) || n < 0 || n > 100) {
          throw new Error(`Invalid --fail-under value: ${raw}`);
        }
        opts.failUnder = n;
        break;
      }
      case "--init-lock":
        opts.initLock = true;
        break;
      case "--lock-only":
        opts.lockOnly = true;
        break;
      case "--verify-lockfile":
      case "--verify-lock":
        opts.verifyLockfile = true;
        break;
      case "--json":
        opts.json = true;
        break;
      case "--summary":
        opts.summary = true;
        break;
      default:
        if (flag.startsWith("-")) {
          throw new Error(`Unknown option: ${flag}`);
        }
        if (!opts.manifest) {
          opts.manifest = flag;
        } else {
          throw new Error(`Unexpected positional argument: ${flag}`);
        }
    }
  }

  if (!opts.manifest) {
    opts.manifest = DEFAULT_MANIFEST;
  }
  if (opts.command === "init-lock") {
    opts.initLock = true;
    opts.lockOnly = true;
  }
  if (opts.command === "verify-lock") {
    opts.verifyLockfile = true;
    opts.lockOnly = true;
  }
  return opts;
}

export function normalizeScanResponse(data, apiBase) {
  const root = data && typeof data === "object" ? data : {};
  const result = root.result && typeof root.result === "object" ? root.result : root;
  const rawScore = result.score ?? result.securityScore ?? root.score ?? null;
  const score = rawScore !== null && rawScore !== undefined ? Number(rawScore) : null;
  const grade = result.grade ?? result.letterGrade ?? root.grade ?? (score !== null ? scoreToGrade(score) : "?");
  const rawFindings = result.findings ?? result.issues ?? result.risks ?? root.findings ?? [];
  const findings = Array.isArray(rawFindings) ? rawFindings : [];
  const scanId = result.scan_id ?? result.id ?? result.scanId ?? root.scan_id ?? root.id ?? root.scanId ?? null;
  const base = apiBase.replace(/\/+$/, "");
  const badgeUrl = result.badge_url ?? result.badgeUrl ?? root.badge_url ?? root.badgeUrl ?? (scanId ? `${base}/badge/${scanId}.svg` : null);
  const reportUrl = result.report_url ?? result.reportUrl ?? result.url ?? root.report_url ?? root.reportUrl ?? (scanId ? `${base}/r/${scanId}` : null);
  const receiptSha256 = result.manifest_sha256 ?? result.receiptSha256 ?? result.receipt_sha256 ?? result.sha256 ?? root.manifest_sha256 ?? root.receiptSha256 ?? null;
  const unlockPaymentUrl = result.unlock_payment_url ?? root.unlock_payment_url ?? null;
  const lockedFindingsCount = Number(result.locked_findings_count ?? root.locked_findings_count ?? 0);

  return {
    score,
    grade,
    findings,
    scanId,
    badgeUrl,
    reportUrl,
    receiptSha256,
    unlockPaymentUrl,
    lockedFindingsCount,
    raw: root,
  };
}

function scoreToGrade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

export async function scanRemote({ apiUrl, manifestObj, token }) {
  const base = apiUrl.replace(/\/+$/, "");
  const endpoint = `${base}/api/scan`;
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": `mcpgate-cli/${VERSION}`,
  };
  if (token && token.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }

  const payload = JSON.stringify({
    manifest: manifestObj,
  });

  let res;
  try {
    res = await fetch(endpoint, {
      method: "POST",
      headers,
      body: payload,
      signal: AbortSignal.timeout(20000),
    });
  } catch (err) {
    throw new Error(`Failed to reach MCPGate API (${endpoint}): ${redactSecrets(err.message)}`);
  }

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`MCPGate API returned HTTP ${res.status}: ${redactSecrets(text.slice(0, 300))}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`MCPGate API returned non-JSON response (${text.slice(0, 120)})`);
  }

  return normalizeScanResponse(parsed, base);
}

export function buildMarkdownSummary({ manifestPath, scan, lockResult, failUnder }) {
  const lines = ["## MCPGate Audited Manifest Report", ""];
  if (scan) {
    const scoreText = scan.score !== null ? `${scan.score}/100` : "N/A";
    const passIcon = scan.score === null || scan.score >= failUnder ? "PASS" : "FAIL";
    lines.push(`- **Manifest:** \`${manifestPath}\``);
    lines.push(`- **Grade / Score:** **${scan.grade}** (${scoreText}) — **${passIcon}** (threshold: ${failUnder})`);
    lines.push(`- **Findings:** ${scan.findings.length}`);
    if (scan.receiptSha256) lines.push(`- **Tamper-Evident SHA-256 Receipt:** \`${scan.receiptSha256}\``);
    if (scan.reportUrl) lines.push(`- **Report:** ${scan.reportUrl}`);
    if (scan.badgeUrl) lines.push(`- **Badge:** \`![MCPGate](${scan.badgeUrl})\``);
    if (scan.unlockPaymentUrl && scan.lockedFindingsCount > 0) {
      lines.push(`- **Locked Findings:** ${scan.lockedFindingsCount} ([Unlock Pro Audit & Lockfile Pass — \$49](${scan.unlockPaymentUrl}))`);
    }
    lines.push("");

    if (scan.findings.length > 0) {
      lines.push("| Severity | Rule / Check | Target | Detail |");
      lines.push("|---|---|---|---|");
      for (const f of scan.findings.slice(0, 30)) {
        const sev = String(f.severity ?? f.level ?? "warn").toUpperCase();
        const rule = String(f.rule ?? f.code ?? f.id ?? "finding").replace(/\|/g, "\\|");
        const srv = String(f.target ?? f.server ?? "-").replace(/\|/g, "\\|");
        const msg = String(f.title ?? f.message ?? f.description ?? f.detail ?? "").replace(/\|/g, "\\|").replace(/\n+/g, " ");
        lines.push(`| ${sev} | ${rule} | ${srv} | ${msg} |`);
      }
      lines.push("");
    }
  }

  if (lockResult) {
    lines.push(`- **Pinned Lockfile Status:** \`${lockResult.status}\``);
    for (const reason of lockResult.reasons ?? []) {
      lines.push(`  - ${reason}`);
    }
    lines.push("");
  }

  lines.push("_Powered by [MCPGate](https://mcpgate.norynta.com) (Norynta, Inc.) — Audited Manifest & Pinned Lockfile Guard._");
  return lines.join("\n");
}

function writeGithubOutput(key, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const str = String(value ?? "");
  fs.appendFileSync(outPath, `${key}=${str}\n`, "utf8");
}

function printHelp() {
  console.log(`mcpgate v${VERSION} — Audited MCP Manifest Scanner & SHA-256 Lockfile Guard

Usage:
  mcpgate scan [manifest] [options]
  mcpgate init-lock [manifest] [--lockfile mcpgate.lock.json]
  mcpgate verify-lock [manifest] [--lockfile mcpgate.lock.json]

Options:
  -m, --manifest <path>   Path to MCP JSON manifest (default: mcp.json)
  -l, --lockfile <path>   Path to deterministic lockfile (default: mcpgate.lock.json)
      --init-lock         Write deterministic SHA-256 mcpgate.lock.json locally
      --verify-lockfile   Fail CI (exit 2) if manifest drifts from lockfile
      --lock-only         Run lockfile init/verify locally without calling remote API
      --fail-under <n>    Fail CI (exit 1) if score < n (default: 70, 0 = report-only)
      --api-url <url>     MCPGate API base URL (default: https://mcpgate.norynta.com)
      --token <token>     Optional MCPGate Pro Pass bearer token (or env MCPGATE_TOKEN)
      --json              Output JSON report
      --summary           Write Markdown summary to $GITHUB_STEP_SUMMARY
  -h, --help              Show this help
  -v, --version           Show version`);
}

export async function runCli(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    return 1;
  }

  if (opts.help || opts.command === "help") {
    printHelp();
    return 0;
  }
  if (opts.version) {
    console.log(VERSION);
    return 0;
  }

  if (!fs.existsSync(opts.manifest)) {
    console.error(`Error: Manifest file not found: ${opts.manifest}`);
    return 1;
  }

  const rawText = fs.readFileSync(opts.manifest, "utf8");
  let manifestObj;
  try {
    manifestObj = JSON.parse(rawText);
  } catch (err) {
    console.error(`Error: Invalid JSON in ${opts.manifest}: ${err.message}`);
    return 1;
  }

  let lockResult = null;
  let lockStatus = "skipped";

  if (opts.initLock) {
    const lockObj = buildLockfile(manifestObj, opts.manifest);
    fs.writeFileSync(opts.lockfile, `${JSON.stringify(lockObj, null, 2)}\n`, "utf8");
    lockStatus = "created";
    lockResult = {
      ok: true,
      status: "created",
      reasons: [`Wrote deterministic SHA-256 lockfile to ${opts.lockfile} (${Object.keys(lockObj.servers).length} server(s), manifestSha256=${lockObj.manifestSha256})`],
    };
    if (!opts.json) {
      console.log(`Lockfile written: ${opts.lockfile}`);
      console.log(`Manifest SHA-256: ${lockObj.manifestSha256}`);
      console.log(`Locked servers: ${Object.keys(lockObj.servers).length}`);
    }
  } else if (opts.verifyLockfile) {
    lockResult = verifyLockfile(manifestObj, opts.lockfile, opts.manifest);
    lockStatus = lockResult.status;
    if (!opts.json) {
      if (lockResult.ok) {
        console.log(`Lockfile verified: ${opts.lockfile} (${lockResult.actualSha256})`);
      } else {
        console.error(`Lockfile verification failed (${lockResult.status}):`);
        for (const r of lockResult.reasons) {
          console.error(`  - ${r}`);
        }
      }
    }
  }

  let scan = null;
  if (!opts.lockOnly) {
    try {
      scan = await scanRemote({
        apiUrl: opts.apiUrl,
        manifestObj,
        token: opts.token,
      });
    } catch (err) {
      console.error(`Error: ${redactSecrets(err.message)}`);
      return 1;
    }
  }

  writeGithubOutput("score", scan?.score ?? "");
  writeGithubOutput("grade", scan?.grade ?? "");
  writeGithubOutput("findings-count", scan ? scan.findings.length : 0);
  writeGithubOutput("report-url", scan?.reportUrl ?? "");
  writeGithubOutput("badge-url", scan?.badgeUrl ?? "");
  writeGithubOutput("lockfile-status", lockStatus);

  if (opts.summary && process.env.GITHUB_STEP_SUMMARY) {
    const md = buildMarkdownSummary({
      manifestPath: opts.manifest,
      scan,
      lockResult,
      failUnder: opts.failUnder,
    });
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${md}\n`, "utf8");
  }

  if (opts.json) {
    console.log(JSON.stringify({ manifest: opts.manifest, scan, lockfile: lockResult }, null, 2));
  } else if (scan) {
    const scoreDisplay = scan.score !== null ? `${scan.score}/100` : "N/A";
    console.log(`\nMCPGate Audit: Grade ${scan.grade} (Score: ${scoreDisplay})`);
    if (scan.receiptSha256) console.log(`Receipt SHA-256: ${scan.receiptSha256}`);
    if (scan.reportUrl) console.log(`Report URL: ${scan.reportUrl}`);
    if (scan.badgeUrl) console.log(`Badge URL: ${scan.badgeUrl}`);
    if (scan.findings.length === 0) {
      console.log("Findings: 0");
    } else {
      console.log(`Findings (${scan.findings.length}):`);
      for (const f of scan.findings) {
        const sev = String(f.severity ?? f.level ?? "WARN").toUpperCase();
        const rule = f.rule ?? f.code ?? f.id ?? "finding";
        const srv = f.target ?? f.server ? ` [${f.target ?? f.server}]` : "";
        const msg = f.title ?? f.message ?? f.description ?? f.detail ?? "";
        console.log(`  - [${sev}] ${rule}${srv}: ${msg}`);
        if (f.remediation) console.log(`    Fix: ${f.remediation}`);
      }
      if (scan.lockedFindingsCount > 0 && scan.unlockPaymentUrl) {
        console.log(`\nLocked findings: ${scan.lockedFindingsCount} (Unlock Pro Pass: ${scan.unlockPaymentUrl})`);
      }
    }
  }

  if (lockResult && !lockResult.ok) {
    return 2;
  }
  if (scan && scan.score !== null && opts.failUnder > 0 && scan.score < opts.failUnder) {
    if (!opts.json) {
      console.error(`\nFAIL: Score ${scan.score} is below --fail-under threshold ${opts.failUnder}.`);
    }
    return 1;
  }
  return 0;
}

const isEntrypoint = (() => {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isEntrypoint) {
  const code = await runCli();
  process.exit(code);
}
