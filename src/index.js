import { createHash } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { combineResults, scanA2aText, scanMcpText, scanText } from "./core.js";

export * from "./core.js";
export { INIT_TARGETS, initTemplate, isInitTarget } from "./init.js";

const TEXT_EXTENSIONS = new Set([
  ".md", ".markdown", ".mdx", ".rst", ".adoc", ".txt", ".json", ".jsonl", ".yml", ".yaml", ".toml",
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".sh", ".bash",
  ".zsh", ".ps1", ".bat", ".cmd", ".html", ".xml", ".ini", ".cfg",
]);
const SKIPPED_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo"]);
const MAX_FILE_BYTES = 1024 * 1024;

async function collectFiles(target) {
  const info = await stat(target);
  if (info.isFile()) return [target];
  if (!info.isDirectory()) return [];
  const files = [];
  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) await walk(full);
      } else if (entry.isFile() && TEXT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        files.push(full);
      }
    }
  }
  await walk(target);
  return files;
}

/**
 * Scan a file or directory without executing anything in it.
 * Binary files and files over 1 MiB are skipped when scanning a directory;
 * an explicitly named file is always read as UTF-8 text.
 */
export async function scanPath(target, options = {}) {
  const root = path.resolve(target);
  const files = await collectFiles(root);
  const results = [];
  for (const file of files) {
    const info = await stat(file);
    if (files.length > 1 && info.size > MAX_FILE_BYTES) continue;
    const text = await readFile(file, "utf8");
    const source = options.relative === false ? file : path.relative(process.cwd(), file) || path.basename(file);
    const structured = /\.jsonl?$/i.test(file) ? (scanMcpText(text, { source }) || scanA2aText(text, { source })) : null;
    results.push(structured || scanText(text, { source, semantic: options.semantic }));
  }
  return combineResults(results, target);
}

const INSTALLED_SKILL_DIRS = [
  [".agents", "skills"],
  [".claude", "skills"],
  [".codex", "skills"],
  [".cursor", "skills"],
  [".config", "agents", "skills"],
];

async function findSkillFiles(dir, depth = 0, found = []) {
  if (depth > 4) return found;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return found;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory() && !SKIPPED_DIRS.has(entry.name)) await findSkillFiles(full, depth + 1, found);
    else if (entry.isFile() && entry.name === "SKILL.md") found.push(full);
  }
  return found;
}

/** Discover locally installed skills in the conventional agent skill folders. */
export async function discoverInstalledSkills(options = {}) {
  const home = options.home || os.homedir();
  const cwd = options.cwd || process.cwd();
  const roots = [
    ...INSTALLED_SKILL_DIRS.map((parts) => path.join(home, ...parts)),
    path.join(cwd, ".agents", "skills"),
    path.join(cwd, ".claude", "skills"),
    path.join(cwd, ".codex", "skills"),
    path.join(cwd, ".cursor", "skills"),
  ];
  const uniqueRoots = [...new Set(roots)];
  const files = [];
  for (const root of uniqueRoots) files.push(...await findSkillFiles(root));
  return [...new Set(files)].sort();
}

export async function scanInstalledSkills(options = {}) {
  const files = await discoverInstalledSkills(options);
  const results = [];
  for (const file of files) {
    results.push(scanText(await readFile(file, "utf8"), { source: file, semantic: options.semantic }));
  }
  return { ...combineResults(results, "<installed-skills>"), skillFiles: files };
}

async function hashFiles(target) {
  const root = path.resolve(target);
  const files = await collectFiles(root);
  const entries = [];
  for (const file of files.sort()) {
    const content = await readFile(file);
    entries.push({
      path: path.relative(root, file) || path.basename(file),
      sha256: createHash("sha256").update(content).digest("hex"),
      bytes: content.length,
    });
  }
  return entries;
}

// Remote content a skill points at (a script or reference fetched at
// run time) is not in the folder, so the file lock cannot see it
// change. Pinning its hash at review time closes that gap: verify
// re-fetches and fails if the bytes differ from the approved copy.
// It cannot intercept an agent fetching on its own — verify has to
// run before the skill does, same as the file lock.
const MAX_REMOTE_BYTES = 1024 * 1024;

function checkRemoteUrl(raw) {
  let url;
  try { url = new URL(String(raw)); } catch { throw new Error(`Not a URL: ${raw}`); }
  if (url.protocol !== "https:") throw new Error(`Remote lock URLs must be https: ${raw}`);
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) {
    throw new Error(`Refusing to pin a local or raw-IP address: ${raw}`);
  }
  return url.toString();
}

async function hashRemote(raw, { fetchImpl, timeoutMs = 10000 } = {}) {
  const url = checkRemoteUrl(raw);
  const doFetch = fetchImpl || globalThis.fetch;
  if (typeof doFetch !== "function") throw new Error("fetch is not available in this Node version");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await doFetch(url, {
      signal: controller.signal,
      headers: { "user-agent": "is-this-skill-safe" },
    });
    if (!response.ok) throw new Error(`Remote fetch failed (${response.status}) for ${url}`);
    const declared = Number(response.headers?.get?.("content-length") || 0);
    if (declared > MAX_REMOTE_BYTES) throw new Error(`Remote content exceeds ${MAX_REMOTE_BYTES} bytes: ${url}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > MAX_REMOTE_BYTES) throw new Error(`Remote content exceeds ${MAX_REMOTE_BYTES} bytes: ${url}`);
    return { url, sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length };
  } finally { clearTimeout(timer); }
}

/**
 * Create a deterministic SHA-256 lock for the text files in a skill.
 * Pass { remote: [url, ...] } to also pin remote content the skill
 * fetches, hashed from the copy approved at lock time.
 */
export async function createLock(target, options = {}) {
  const lock = {
    format: "is-this-skill-safe-lock",
    version: 1,
    algorithm: "sha256",
    files: await hashFiles(target),
  };
  if (options.commit) {
    // Tie the approval to the exact commit that was reviewed, not
    // just to the folder contents. A later push moves the head and
    // verify fails until someone reviews the new head.
    const commit = String(options.commit).trim().toLowerCase();
    if (!/^[0-9a-f]{7,64}$/.test(commit)) throw new Error(`Not a commit SHA: ${options.commit}`);
    lock.commit = commit;
  }
  const remote = options.remote || [];
  if (remote.length) {
    lock.remote = [];
    for (const url of remote) lock.remote.push(await hashRemote(url, options));
  }
  return lock;
}

export async function verifyLock(target, lock, options = {}) {
  if (!lock || lock.format !== "is-this-skill-safe-lock" || !Array.isArray(lock.files)) {
    throw new Error("Invalid is-this-skill-safe lock file");
  }
  const current = await hashFiles(target);
  const expected = new Map(lock.files.map((f) => [f.path, f]));
  const actual = new Map(current.map((f) => [f.path, f]));
  const missing = [...expected.keys()].filter((name) => !actual.has(name)).sort();
  const added = [...actual.keys()].filter((name) => !expected.has(name)).sort();
  const changed = [...expected.keys()]
    .filter((name) => actual.has(name) && actual.get(name).sha256 !== expected.get(name).sha256)
    .sort();
  const changedRemote = [];
  const unreachableRemote = [];
  for (const pinned of lock.remote || []) {
    try {
      const now = await hashRemote(pinned.url, options);
      if (now.sha256 !== pinned.sha256) changedRemote.push(pinned.url);
    } catch {
      // Unreachable is not unchanged. Fail closed, but say which.
      unreachableRemote.push(pinned.url);
    }
  }
  const commitMismatch = Boolean(lock.commit && options.commit &&
    String(options.commit).trim().toLowerCase() !== lock.commit);
  const commitUnchecked = Boolean(lock.commit && !options.commit);
  return {
    ok: !missing.length && !added.length && !changed.length && !changedRemote.length && !unreachableRemote.length && !commitMismatch,
    missing, added, changed, changedRemote, unreachableRemote,
    commit: lock.commit || null, commitMismatch, commitUnchecked,
    filesChecked: current.length,
    remoteChecked: (lock.remote || []).length,
  };
}


const GITHUB_TEXT_EXTENSIONS = TEXT_EXTENSIONS;

export function parseGitHubUrl(input) {
  let url;
  try { url = new URL(String(input)); } catch { return null; }
  if (url.protocol !== "https:" || url.hostname !== "github.com") return null;
  const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts.length < 2) return null;
  const [owner, repoRaw] = parts;
  const repo = repoRaw.replace(/\.git$/, "");
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) return null;
  let ref = null;
  let subpath = "";
  if (parts[2] === "tree" || parts[2] === "blob") {
    ref = parts[3] || null;
    subpath = parts.slice(4).join("/");
  }
  return { owner, repo, ref, subpath };
}

async function fetchBounded(fetchImpl, url, { timeoutMs, maxBytes, accept }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      signal: controller.signal, redirect: "error",
      headers: { accept, "user-agent": "is-this-skill-safe" },
    });
    if (!response.ok) throw new Error(`GitHub request failed (${response.status}) for ${url}`);
    const declared = Number(response.headers?.get?.("content-length") || 0);
    if (declared > maxBytes) throw new Error(`GitHub response exceeds ${maxBytes} bytes`);
    const text = await response.text();
    if (new TextEncoder().encode(text).length > maxBytes) throw new Error(`GitHub response exceeds ${maxBytes} bytes`);
    return text;
  } finally { clearTimeout(timer); }
}

/**
 * Scan a public GitHub repository, tree, or file by reading text through the
 * GitHub API. Nothing is executed, cloned, or written to disk. Requests are
 * limited to api.github.com with timeouts and byte/file caps.
 */
export async function scanGitHubUrl(input, options = {}) {
  const parsed = parseGitHubUrl(input);
  if (!parsed) throw new Error("Expected an https://github.com/<owner>/<repo> URL");
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new Error("fetch is not available in this Node version");
  const timeoutMs = options.timeoutMs ?? 10000;
  const maxFiles = options.maxFiles ?? 100;
  const maxTotalBytes = options.maxTotalBytes ?? 2 * 1024 * 1024;
  const maxFileBytes = options.maxFileBytes ?? 256 * 1024;
  const api = `https://api.github.com/repos/${parsed.owner}/${parsed.repo}`;
  let ref = parsed.ref;
  if (!ref) {
    const meta = JSON.parse(await fetchBounded(fetchImpl, api, {
      timeoutMs, maxBytes: 256 * 1024, accept: "application/vnd.github+json",
    }));
    ref = meta.default_branch;
    if (!ref) throw new Error("GitHub repository has no default branch");
  }
  const tree = JSON.parse(await fetchBounded(fetchImpl,
    `${api}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
    { timeoutMs, maxBytes: 4 * 1024 * 1024, accept: "application/vnd.github+json" }));
  const prefix = parsed.subpath ? `${parsed.subpath.replace(/\/$/, "")}/` : "";
  const candidates = (tree.tree || []).filter((entry) => entry.type === "blob" &&
    (!parsed.subpath || entry.path === parsed.subpath || entry.path.startsWith(prefix)) &&
    GITHUB_TEXT_EXTENSIONS.has(path.posix.extname(entry.path).toLowerCase()) &&
    (entry.size ?? 0) <= maxFileBytes);
  if (!candidates.length) throw new Error("No readable text files found at that GitHub URL");
  const selected = candidates.slice(0, maxFiles);
  const results = [];
  let total = 0;
  for (const entry of selected) {
    const encodedPath = entry.path.split("/").map(encodeURIComponent).join("/");
    const text = await fetchBounded(fetchImpl,
      `${api}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
      { timeoutMs, maxBytes: maxFileBytes, accept: "application/vnd.github.raw+json" });
    total += new TextEncoder().encode(text).length;
    if (total > maxTotalBytes) throw new Error(`GitHub scan exceeds ${maxTotalBytes} total bytes`);
    const source = `${parsed.owner}/${parsed.repo}@${ref}:${entry.path}`;
    const structured = /\.jsonl?$/i.test(entry.path)
      ? (scanMcpText(text, { source }) || scanA2aText(text, { source })) : null;
    results.push(structured || scanText(text, { source, semantic: options.semantic }));
  }
  return {
    ...combineResults(results, input),
    github: { ...parsed, ref, filesAvailable: candidates.length, filesScanned: selected.length, truncated: candidates.length > selected.length || Boolean(tree.truncated) },
  };
}

export function defaultSkillRoots(options = {}) {
  const home = options.home || os.homedir();
  const cwd = options.cwd || process.cwd();
  return [
    path.join(home, ".claude", "skills"),
    path.join(cwd, ".agents", "skills"),
    path.join(cwd, ".claude", "skills"),
    path.join(cwd, ".codex", "skills"),
    path.join(cwd, ".cursor", "skills"),
  ];
}

async function skillDirsUnder(root) {
  const dirs = [];
  let entries;
  try { entries = await readdir(root, { withFileTypes: true }); } catch { return dirs; }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.isFile() && entry.name === "SKILL.md") dirs.push(root);
    else if (entry.isDirectory() && !SKIPPED_DIRS.has(entry.name)) {
      const sub = path.join(root, entry.name);
      try {
        const info = await stat(path.join(sub, "SKILL.md"));
        if (info.isFile()) dirs.push(sub);
      } catch { /* not a skill folder */ }
    }
  }
  return [...new Set(dirs)];
}

/**
 * Scan every skill folder under the given roots (default: ~/.claude/skills
 * plus local .agents/.claude/.codex/.cursor skill folders). Each skill's
 * whole folder is scanned, not just its SKILL.md. Missing roots are
 * reported as skipped instead of failing.
 */
export async function scanAllSkills(roots, options = {}) {
  const rootList = (roots && roots.length ? roots : defaultSkillRoots(options))
    .map((r) => path.resolve(String(r).replace(/^~(?=\/|$)/, os.homedir())));
  const rootReports = [];
  const skills = [];
  const seen = new Set();
  for (const root of [...new Set(rootList)]) {
    let exists = true;
    try { exists = (await stat(root)).isDirectory(); } catch { exists = false; }
    rootReports.push({ path: root, exists });
    if (!exists) continue;
    for (const dir of await skillDirsUnder(root)) {
      if (seen.has(dir)) continue;
      seen.add(dir);
      const result = await scanPath(dir, { relative: false, semantic: options.semantic });
      skills.push({
        name: path.basename(dir) === "skills" ? path.basename(path.dirname(dir)) : path.basename(dir),
        path: dir,
        verdict: result.verdict, score: result.score, grade: result.grade,
        filesScanned: result.filesScanned, counts: result.counts,
        capabilities: result.capabilities, chains: result.chains,
        findings: result.findings,
      });
    }
  }
  skills.sort((a, b) => a.score - b.score || a.name.localeCompare(b.name));
  const summary = {
    skills: skills.length,
    pass: skills.filter((s) => s.verdict === "pass").length,
    review: skills.filter((s) => s.verdict === "review").length,
    block: skills.filter((s) => s.verdict === "block").length,
  };
  return { roots: rootReports, skills, summary };
}
