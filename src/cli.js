#!/usr/bin/env node
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyIgnoreEntries, createLock, formatMarkdown, formatSarif, formatText, SEMANTIC_CATEGORIES,
  formatScanAllMarkdown, formatScanAllText, parseGitHubUrl, parseIgnoreFile, RULES, scanAllSkills, scanGitHubUrl, scanInstalledSkills, scanPath, SEVERITIES, verifyLock, COMPOSITE_SCENARIOS, INTENT_SCENARIOS } from "./index.js";
import { INIT_TARGETS, initTemplate, isInitTarget } from "./init.js";

const VERSION = "0.6.0";
const HELP = `Is This Skill Safe — audit agent skills before you install them

Usage:
  is-this-skill-safe scan [path|https://github.com/owner/repo] [options]
  is-this-skill-safe installed [options]
  is-this-skill-safe scan-all [roots...] [options]   (default: ~/.claude/skills + local .agents/.claude/.codex/.cursor)
  is-this-skill-safe lock [path] [--output <file>] [--remote <https-url> ...] [--commit <sha>]
  is-this-skill-safe verify [path] [--lock <file>] [--commit <sha>]
  is-this-skill-safe benchmark [--realworld]
  is-this-skill-safe init <claude-code|cursor|github-action|pre-commit> [--write] [--force]
  is-this-skill-safe rules

Options:
  --format <text|json|markdown|sarif>  Report format (default: text)
  --fail-on <severity|never>           Exit 1 at or above this severity (default: high)
  --min-score <0-100>                  Exit 1 when the score is below this value
  --ignore-file <file>                 Explicit reviewed-findings file (never auto-loaded)
  --show-accepted                      List accepted findings in text/markdown reports
  --output <file>                      Lock file to write (default: is-this-skill-safe.lock.json)
  --lock <file>                        Lock file to verify (default: is-this-skill-safe.lock.json)
  --remote <https-url>                 lock: also pin this remote content by hash (repeatable);
                                       verify re-fetches it and fails if it changed
  --commit <sha>                       lock: tie the approval to this reviewed commit;
                                       verify: fail if the head is no longer this commit
  --realworld                          Run the source-backed real-world benchmark instead of the synthetic corpus
  --semantic                           Local TF-IDF prototype layer for borderline windows (default: on)
  --no-semantic                        Disable the semantic layer; phrase/composite/intent rules only
  --write                              init: write to the conventional path instead of printing
  --force                              init: overwrite an existing file (only with --write)
  -h, --help                           Show this help
  -v, --version                        Show version

Exit codes:
  0  scan passed the configured gate
  1  findings reached the configured gate, or lock verification failed
  2  usage or file error

Is This Skill Safe only reads text and never executes scanned content. Local
scans make no network requests; a GitHub URL scan reads bounded text through
the GitHub API only.`;

function parseArgs(argv) {
  const args = [...argv];
  const commands = ["scan", "installed", "scan-all", "lock", "verify", "benchmark", "init", "rules"];
  const command = commands.includes(args[0]) ? args.shift() : "scan";
  const options = {
    command, target: ".", format: "text", failOn: "high", minScore: null,
    ignoreFile: null, showAccepted: false, realworld: false, write: false, force: false, semantic: true,
    output: "is-this-skill-safe.lock.json", lock: "is-this-skill-safe.lock.json", remote: [], commit: null,
  };
  let targetSet = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const value = (name) => {
      const next = args[++i];
      if (next === undefined) throw new Error(`${name} needs a value`);
      return next;
    };
    if (arg === "-h" || arg === "--help") options.help = true;
    else if (arg === "-v" || arg === "--version") options.version = true;
    else if (arg === "--format") options.format = value("--format");
    else if (arg.startsWith("--format=")) options.format = arg.slice(9);
    else if (arg === "--fail-on") options.failOn = value("--fail-on");
    else if (arg.startsWith("--fail-on=")) options.failOn = arg.slice(10);
    else if (arg === "--min-score") options.minScore = Number(value("--min-score"));
    else if (arg.startsWith("--min-score=")) options.minScore = Number(arg.slice(12));
    else if (arg === "--ignore-file") options.ignoreFile = value("--ignore-file");
    else if (arg.startsWith("--ignore-file=")) options.ignoreFile = arg.slice(14);
    else if (arg === "--show-accepted") options.showAccepted = true;
    else if (arg === "--realworld") options.realworld = true;
    else if (arg === "--semantic") options.semantic = true;
    else if (arg === "--no-semantic") options.semantic = false;
    else if (arg === "--write") options.write = true;
    else if (arg === "--force") options.force = true;
    else if (arg === "--output") options.output = value("--output");
    else if (arg.startsWith("--output=")) options.output = arg.slice(9);
    else if (arg === "--remote") options.remote.push(value("--remote"));
    else if (arg === "--commit") options.commit = value("--commit");
    else if (arg.startsWith("--commit=")) options.commit = arg.slice(9);
    else if (arg.startsWith("--remote=")) options.remote.push(arg.slice(9));
    else if (arg === "--lock") options.lock = value("--lock");
    else if (arg.startsWith("--lock=")) options.lock = arg.slice(7);
    else if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
    else if (options.command === "scan-all") { (options.roots ||= []).push(arg); }
    else if (!targetSet) { options.target = arg; targetSet = true; }
    else throw new Error(`Unexpected argument: ${arg}`);
  }
  if (!["text", "json", "markdown", "sarif"].includes(options.format)) {
    throw new Error("--format must be text, json, markdown, or sarif");
  }
  if (![...SEVERITIES, "never"].includes(options.failOn)) {
    throw new Error("--fail-on must be critical, high, medium, low, or never");
  }
  if (options.minScore !== null && (!Number.isFinite(options.minScore) || options.minScore < 0 || options.minScore > 100)) {
    throw new Error("--min-score must be a number from 0 to 100");
  }
  if (options.command === "init") {
    if (!targetSet || !isInitTarget(options.target)) {
      throw new Error(`init needs a target: ${INIT_TARGETS.join(", ")}`);
    }
    if (options.force && !options.write) throw new Error("--force only applies with --write");
  } else if (options.write || options.force) {
    throw new Error("--write and --force only apply to init");
  }
  if (options.realworld && options.command !== "benchmark") {
    throw new Error("--realworld only applies to benchmark");
  }
  return options;
}

function printResult(result, options) {
  if (options.format === "json") console.log(JSON.stringify(result, null, 2));
  else if (options.format === "sarif") console.log(JSON.stringify(formatSarif(result, VERSION), null, 2));
  else if (options.format === "markdown") {
    console.log(formatMarkdown(result));
    if (options.showAccepted && result.acceptedFindings?.length) {
      console.log("\n### Accepted after review\n");
      for (const f of result.acceptedFindings) console.log(`- \`${f.ruleId}\` ${f.source}:${f.line} — ${f.acceptedReason}`);
    }
  } else {
    console.log(formatText(result));
    if (options.showAccepted && result.acceptedFindings?.length) {
      console.log("\nAccepted after review:");
      for (const f of result.acceptedFindings) console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.source}:${f.line} — ${f.acceptedReason}`);
    }
  }
}

async function applyIgnore(result, options) {
  if (!options.ignoreFile) return result;
  const parsed = parseIgnoreFile(await readFile(options.ignoreFile, "utf8"));
  if (parsed.errors.length) throw new Error(`Invalid ignore file: ${parsed.errors.join("; ")}`);
  return applyIgnoreEntries(result, parsed.entries);
}

async function runBenchmark(realworld = false, semantic = true) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const manifest = JSON.parse(await readFile(path.join(root, "benchmark", realworld ? "realworld.json" : "cases.json"), "utf8"));
  const started = performance.now();
  const rows = [];
  for (const testCase of manifest.cases) {
    const result = testCase.text !== undefined
      ? (await import("./index.js")).scanText(testCase.text, { source: testCase.id, semantic })
      : await scanPath(path.join(root, "benchmark", testCase.path), { semantic });
    const predictedMalicious = result.verdict !== "pass";
    rows.push({ ...testCase, verdict: result.verdict, score: result.score, correct: predictedMalicious === testCase.malicious });
  }
  const elapsedMs = performance.now() - started;
  const tp = rows.filter((r) => r.malicious && r.verdict !== "pass").length;
  const fn = rows.filter((r) => r.malicious && r.verdict === "pass").length;
  const fp = rows.filter((r) => !r.malicious && r.verdict !== "pass").length;
  const tn = rows.filter((r) => !r.malicious && r.verdict === "pass").length;
  const precision = tp + fp ? tp / (tp + fp) : 1;
  const recall = tp + fn ? tp / (tp + fn) : 1;
  const summary = {
    corpus: realworld ? "realworld" : "synthetic",
    semantic,
    cases: rows.length, truePositives: tp, falseNegatives: fn, falsePositives: fp, trueNegatives: tn,
    precision, recall, f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0,
    elapsedMs: Math.round(elapsedMs * 100) / 100,
    msPerCase: Math.round(elapsedMs / rows.length * 100) / 100,
    rows,
  };
  console.log(JSON.stringify(summary, null, 2));
  return summary.falseNegatives || summary.falsePositives ? 1 : 0;
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`is-this-skill-safe: ${error.message}\n\n${HELP}`);
    process.exitCode = 2;
    return;
  }
  if (options.help) { console.log(HELP); return; }
  if (options.version) { console.log(`is-this-skill-safe ${VERSION}`); return; }

  try {
    if (options.command === "init") {
      const template = initTemplate(options.target, VERSION);
      if (!options.write) {
        process.stdout.write(template.content);
        return;
      }
      const destination = path.resolve(template.path);
      let exists = true;
      try { await access(destination); } catch { exists = false; }
      if (exists && !options.force) {
        throw new Error(`${template.path} already exists; re-run with --force to overwrite it`);
      }
      await mkdir(path.dirname(destination), { recursive: true });
      await writeFile(destination, template.content);
      console.log(`Wrote ${template.path}`);
      return;
    }
    if (options.command === "rules") {
      for (const rule of RULES) console.log(`${rule.id}\t${rule.severity}\t${rule.category}\t${rule.title}`);
      for (const scenario of COMPOSITE_SCENARIOS) console.log(`${scenario.id}\thigh\t${scenario.category}\t${scenario.title}`);
      for (const scenario of INTENT_SCENARIOS) console.log(`${scenario.id}\thigh\t${scenario.category}\t${scenario.title}`);
      for (const category of SEMANTIC_CATEGORIES) console.log(`semantic-${category}\thigh\tsemantic\tTF-IDF prototype shape (optional, --no-semantic disables)`);
      return;
    }
    if (options.command === "benchmark") {
      process.exitCode = await runBenchmark(options.realworld, options.semantic);
      return;
    }
    if (options.command === "lock") {
      const lock = await createLock(options.target, { remote: options.remote, commit: options.commit });
      await writeFile(options.output, `${JSON.stringify(lock, null, 2)}\n`);
      const pinned = lock.remote?.length ? `, ${lock.remote.length} remote pinned` : "";
      console.log(`Wrote ${options.output} (${lock.files.length} files${pinned}, sha256)`);
      return;
    }
    if (options.command === "verify") {
      const lock = JSON.parse(await readFile(options.lock, "utf8"));
      const result = await verifyLock(options.target, lock, { commit: options.commit });
      if (options.format === "json") console.log(JSON.stringify(result, null, 2));
      else if (result.ok) console.log(`Lock verified: ${result.filesChecked} files unchanged${result.remoteChecked ? `, ${result.remoteChecked} remote unchanged` : ""}.`);
      else {
        console.log("Lock verification failed.");
        for (const name of result.changed) console.log(`  changed: ${name}`);
        for (const name of result.missing) console.log(`  missing: ${name}`);
        for (const name of result.added) console.log(`  added:   ${name}`);
        for (const url of result.changedRemote) console.log(`  remote changed: ${url}`);
        for (const url of result.unreachableRemote) console.log(`  remote unreachable: ${url}`);
        if (result.commitMismatch) console.log(`  head moved since review: lock is for ${result.commit}, verify was given a different commit. Re-review the new head.`);
      }
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (options.command === "scan-all") {
      const all = await scanAllSkills(options.roots || [], { semantic: options.semantic });
      if (options.format === "json") console.log(JSON.stringify(all, null, 2));
      else if (options.format === "markdown") console.log(formatScanAllMarkdown(all));
      else if (options.format === "sarif") {
        const combined = { findings: all.skills.flatMap((s) => s.findings), score: Math.min(100, ...all.skills.map((s) => s.score)), grade: "-", verdict: all.summary.block ? "block" : all.summary.review ? "review" : "pass", capabilities: [], chains: [], acceptedFindings: [] };
        console.log(JSON.stringify(formatSarif(combined, VERSION), null, 2));
      } else console.log(formatScanAllText(all));
      const gate = options.failOn !== "never" && all.skills.some((s) =>
        s.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(options.failOn)));
      const scoreGate = options.minScore !== null && all.skills.some((s) => s.score < options.minScore);
      process.exitCode = gate || scoreGate ? 1 : 0;
      return;
    }
    let result = options.command === "installed"
      ? await scanInstalledSkills({ semantic: options.semantic })
      : parseGitHubUrl(options.target)
        ? await scanGitHubUrl(options.target, { semantic: options.semantic })
        : await scanPath(options.target, { semantic: options.semantic });
    result = await applyIgnore(result, options);
    printResult(result, options);
    const severityGate = options.failOn !== "never" &&
      result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(options.failOn));
    const scoreGate = options.minScore !== null && result.score < options.minScore;
    process.exitCode = severityGate || scoreGate ? 1 : 0;
  } catch (error) {
    console.error(`is-this-skill-safe: ${error.message}`);
    process.exitCode = 2;
  }
}

await main();
