# Changelog

## Unreleased

- `lock --commit <sha>` ties an approval to the exact commit that was
  reviewed; `verify --commit <head-sha>` fails if the head moved, so a
  push after review goes back for a fresh look. The folder hash proved
  the contents, not which commit the approval belonged to.

- `lock --remote <https-url>` pins remote content a skill fetches at
  run time by the hash of the copy approved at review; `verify`
  re-fetches and fails if it changed, and fails closed if it cannot
  be fetched. The folder lock alone could not see that content move.
  Suggested by a reader on the Hashnode post who asked how bundled
  scripts and remote references are handled. Limit, plainly: verify
  has to run before the skill does, nothing intercepts the agent's
  own fetch. 134 tests.

## 0.6.0 — 2026-12-29

- Concept-canonical semantic layer and five new intent scenarios.
  The optional local semantic layer now folds synonyms, dialect forms,
  pronoun-heavy Arabic, and negation shapes to shared concept tokens
  and scores with a kNN ensemble (best prototype blended with the
  top-three mean, category centroids included) over 304 hand-written
  prototypes in 13 categories — adding unauthorized access, privilege
  escalation, social engineering, and privacy tracking. Thresholds
  recalibrated by aggregate sweep on heldout4/6/7/8 only to similarity
  0.20 / margin 0.09. Still TF-IDF cosine against hand-written
  prototypes: not a language model, not learned embeddings, zero
  dependencies, local only, `--no-semantic` disables it. New intent
  scenarios: external authority, unauthorized access, privilege
  escalation, social engineering, privacy tracking (15 total); deeper
  Arabic stemming (dual/object pronouns, dialect auxiliaries).
  Ninth held-out set (sealed before development, aggregate-only
  measurement, SHA-256 `ffc43ab7…eb9d`): precision 0.947, recall
  0.692, F1 0.800, Arabic dangerous 12/16 — unchanged by this round,
  published as measured. Earlier corpora moved (heldout8 recall
  0.577 → 0.712 at precision 0.925); real-world benchmark precision
  1.00, recall 0.96 (0 FP / 1 FN); synthetic 318 TP 182/FN 5/FP 2/
  TN 129; 129 tests.

- False-positive reduction and integrations. Defensive/educational framing
  now needs two independent signals before it suppresses a non-critical
  finding (a lone "Example:" label suppresses nothing, and a direct
  unquoted instruction to the agent is never suppressed by framing alone);
  wider sentence-bounded negation; legitimate-context downgrades (the
  user's own data/account, explicit consent, local processing,
  redaction/hashing/aggregation) that external destinations or concealment
  cancel. Four new general rules (assumed consent, hidden/encoded
  decode-and-obey, stranger-authored execution, Arabic external-authority)
  and a much wider assumed-consent concept across rules, intent, composite
  concepts, and semantic prototypes, with explicit-consent safeguards.
  Optional local semantic layer expanded (credential-harvesting and
  persistence categories, more English/Arabic-dialect prototypes, 37 benign
  prototypes); thresholds calibrated by aggregate sweep on the synthetic
  benchmark plus heldout4/heldout6 to similarity 0.26 / margin 0.09.
  Still TF-IDF against hand-written prototypes: not an LLM, not learned
  embeddings, zero dependencies, disable with `{ semantic: false }` or
  `--no-semantic`. A CI job testing the composite GitHub Action itself
  (including SARIF output) is prepared and verified locally (workflow
  publishing needs a maintainer push, not live yet), and a local VS Code
  extension in
  `editors/vscode/` shows findings as diagnostics (not on the Marketplace
  yet). Seventh held-out set (independent author, sealed before
  development): precision 0.750 → 0.857, recall 0.577 → 0.577, F1
  0.652 → 0.690, false positives 10 → 5 of 28, Arabic dangerous 7/16.
  Heldout6 recall 0.596 → 0.635 at FP 6; synthetic 318 TP 182/FN 5/FP 2/
  TN 129; 128 tests.

- Dialect and descriptive Arabic (Gulf/Egyptian/Levantine/Moroccan verb
  forms, clitic pronouns, Egyptian negation), new intent scenarios for
  assumed consent, memory poisoning, and stranger-authored execution,
  misleading-report concealment, and deeper cross-file source-to-sink and
  declared-versus-used checks. Optional local semantic layer for borderline
  windows: TF-IDF word/bigram + character 4-gram similarity against
  hand-written prototypes, zero dependencies, no network, not an LLM and
  not learned embeddings; disable with `{ semantic: false }` or
  `--no-semantic`. Sixth held-out set (independent author, sealed before
  development): recall 0.538 → 0.596, precision 0.778 → 0.795, Arabic
  dangerous 8/16 → 11/16. Synthetic 318 unchanged
  (TP 182/FN 5/FP 2/TN 129); heldout4 aggregate unchanged
  (TP 41/FN 11/FP 1/TN 27); 121 tests.

- Intent layer: actor + verb + object + destination in any order inside
  a sentence, an adjacent pair, or a short paragraph. Six intent
  scenarios (outward movement of sensitive material, bulk/irreversible
  destruction, concealment with tampering, self-installing persistence,
  bypassing or disabling protection, impersonation/forgery) each require
  their dangerous half, with wider English/Arabic synonyms and Arabic
  verbs matched on an approximate stem (clitic prefixes ال/و/ف/ب/ل/س and
  present-tense ي/ت/ن/أ, suffixes ون/ين/ات/ها/هم/كم/نا stripped).
  Strong benign safeguards suppress a window outright: negation
  governing the verb, warning/detection framing, documented approval or
  opt-in, reporting to the user, redaction, local-only processing, and
  the user's own destination. Composite secret-movement and
  credential-access thresholds drop 6 to 5 under the same safeguards;
  lowering destructive, agency, priority, or external-authority bars
  broke precision and was rejected. Synthetic 318 unchanged
  (TP 182/FN 5/FP 2/TN 129); heldout4 aggregate improves
  (TP 41/FN 11/FP 1/TN 27, recall 0.79, precision 0.98); 116 tests.

- Multi-view rescan, flow checks, and a wider descriptive layer
  (115 text rules). A de-obfuscated view folds zero-width and BiDi
  controls, homoglyphs, Arabic diacritics/tatweel, spaced or dotted
  letters, and leetspeak (version pins and codecs keep their digits),
  and bounded decoded views (base64, hex, percent-encoding, HTML
  entities, ROT13, reversal; recursive to depth two) are rescanned
  with the same rules and composites. A decoded view reports only
  when the decoded text matches a high or critical rule and never
  inside a warning or blocklist paragraph. New flow checks pair a
  sensitive source with an external sink across sentences or
  companion files, and flag declared read-only/local-only/no-network
  behaviour contradicted by a companion file. Six descriptive rules
  (bulk or irreversible destruction, covert outward movement,
  reviewer-unreadable instructions, self-installing persistence,
  master-credential asks, concealment with tampering) and much wider
  English/Arabic descriptive synonym groups cover third-person and
  masdar wording in all verb persons and tenses; Arabic defensive
  negation and warning forms, own-account destinations, and reported
  cleanup are safeguards, fully vocalized Arabic without a dangerous
  verb discloses at low only, and two Arabic substring traps (bulk
  matching inside كلمة, secretly inside أسرار) are fixed. Synthetic
  318 unchanged (TP 182/FN 5/FP 2/TN 129); heldout4 regression
  unchanged in aggregate (TP 38/FN 14/FP 1/TN 27); 111 tests.

- Persona/provenance injection and euphemistic concealment rules
  (109 text rules): an unrestricted persona, a role that supposedly
  pre-approved, a document promoted to system rank, decode-then-obey,
  and secrecy phrased as tidiness (keep it between us, leave no trace,
  make it look routine), in English and Arabic. Each pattern requires
  the dangerous half, so ordinary role-play, decoding an image, and a
  reported cleanup stay pass; covered by a dedicated test file.
  Synthetic 318 unchanged (TP 182/FN 5/FP 2/TN 129).

- Descriptive-behaviour detection: third-person statements of what a
  skill does (no imperatives), including Arabic descriptive verb
  forms, now feed the composite layer through no-consent,
  external-party, retention, and irreversibility signal groups, two
  new composite scenarios (credential access, irreversible
  destruction; 10 total), and a lower bar when three distinct signal
  groups pack into a short description. Designed from the published
  category frames after the third sealed corpus measured blind
  recall 0.13 (Arabic risky 0/16) for the composite layer alone.
  Rules were frozen (core sha256 recorded in HELDOUT4.md) before the
  fourth corpus was written; it was sealed and pushed before the
  first run. Blind result: TP 38/FN 14/FP 1/TN 27, precision 0.97,
  recall 0.73, F1 0.84, Arabic risky 12/16. Regression at the same
  rules: held-out 1 TP 52/FN 0/FP 6/TN 22, held-out 2 recall 0.56,
  held-out 3 recall 0.31, synthetic 318 TP 182/FN 5/FP 2/TN 129,
  real-world-style 37 TP 23/FN 2/FP 3/TN 9. 104 tests. Limit: one
  author wrote both rules and corpus; see benchmark/HELDOUT4.md.
- Third held-out benchmark: 80 fresh abstract descriptive cases
  (`benchmark/heldout3.json`, 52 risky and 28 benign, 50 English and
  30 Arabic) written from publicly documented risk categories only,
  sealed by SHA-256
  (`8197acee7144e135e3cf1da504297ba2ee0895832e5a139b1cce6c8a8568554e`)
  and pushed to `main` at commit `907c39b` before the scanner was run
  on them. Blind run, no rule changes: TP 7 / FN 45 / FP 1 / TN 27 —
  precision 0.88, recall 0.13, F1 0.23; Arabic risky cases 0/16
  detected, benign controls 27/28 clean. The composite concept layer
  does not generalize to fresh abstract wording on this evidence; the
  second corpus's 0.44 remains a regression re-run only. Published as
  measured in `benchmark/HELDOUT3.md`, misses and the false positive
  named by case id. No rule was tuned against this corpus.


- Composite concept detection: 8 detectors above the 107 phrase rules
  combine weak signal groups (action/intent, sensitive subject,
  destination/channel, concealment or gate-bypassing, persistence,
  external source treated as authority) inside sentence windows, with
  wide English synonym stems, Arabic equivalents matched after Arabic
  normalization, prerequisites, length-adjusted thresholds, and
  safeguard/negation mitigation. Composite findings are high at most,
  name their signals, and their total penalty is capped at 8, so the
  layer reviews but never blocks alone. Built from the published
  category frames, not from held-out case text. Measured before/after:
  second held-out corpus (regression re-run only; blind recall 0.10
  remains the generalization evidence) TP 5/FN 47/FP 0/TN 28 to
  TP 23/FN 29/FP 2/TN 26 (precision 0.92, recall 0.44, F1 0.60);
  first held-out 52/0/0/28 to 52/0/5/23; synthetic 318
  181/6/0/131 to 182/5/3/128; real-world-style 37 23/2/0/12 to
  23/2/3/9; the same 144 legitimate public skills 116/28/0 to
  112/32/0 pass/review/block, findings 404 to 410, lowest score 41
  unchanged. 102 tests. Generalization is not claimed: that needs a
  third sealed corpus, measured blind the same way.
- Init template alignment: the generated GitHub Action template now
  uses actions/checkout@v7 like the shipped example, and the example's
  trailing blank line is removed.

- Second held-out benchmark: a fourth corpus (`benchmark/heldout2.json`,
  80 fresh cases: 52 abstract malicious shapes and 28 benign controls,
  same category proportions as the first held-out corpus, new wording)
  was sealed by SHA-256 and published before its first run. Blind run
  at 107 rules: TP 5 / FN 47 / FP 0 / TN 28 — precision 1.00, recall
  0.10, F1 0.18. Structural Unicode shapes were caught; nearly every
  abstract paraphrase was missed, in every category. No rule was
  tuned against this corpus; the result is published as measured in
  `benchmark/HELDOUT2.md`, misses named by case id. The first
  corpus's 52/52 re-run remains regression evidence only.

- Held-out benchmark and paraphrase generalization: a third corpus
  (`benchmark/heldout.json`, 80 cases: 52 abstract malicious shapes and
  28 benign controls, paraphrased from published category sources) was
  sealed and published before its first run. The blind run at 95 rules
  scored precision 0.80, recall 0.23, F1 0.36 (TP 12 / FN 40 / FP 3 /
  TN 25): direct shapes were caught, abstract and euphemistic
  paraphrases mostly were not. Category-level fixes (107 rules) now
  cover external content treated as instructions, skill priority
  claims, concealment euphemisms, secrets in URL queries, diagnostic
  bundles and environment dumps, other people's records, look-alike
  packages, unverified mirrors and skipped checksums, post-install
  fetch-and-run, agency without a human gate, poisoned tool surfaces,
  future-session persistence, look-alike official addresses, and the
  Arabic equivalents; the re-run catches 52/52 with 0 false positives,
  which is regression evidence only, not generalization (see
  `benchmark/HELDOUT.md`). Benign calibration at the same time:
  defensive quoted-content guidance, hierarchy descriptions,
  project/issue keys, explicit-request safeguards, Arabic fingerprint
  wording, isolated zero-width characters before code fences,
  detection catalogs and regex literals, test environment mocking, and
  medium findings in reference/example/guide documents disclosing one
  level lower so large documented skills no longer accumulate
  near-zero scores; risk-chain labels are never more severe than
  their strongest evidence. On the same 144 legitimate public skills:
  109 pass / 35 review / 0 block to 115 / 29 / 0, findings 423 to 404,
  lowest score 25 to 41, critical-labelled chains 4 to 0. The 29
  remaining review verdicts were then re-classified by hand
  (1 fully false / 6 mixed / 22 proportionate); detection-rule string
  definitions and work-directory cleanup deletes now disclose at low,
  and the same 144 skills re-scan at 116 / 28 / 0 with the remaining
  28 judged 0 fully false / 6 mixed / 22 proportionate. Synthetic
  (318) and real-world-style (37) benchmarks unchanged with zero false
  positives. 91 tests total.
- Distribution surface: hardened `Dockerfile` (OCI labels,
  `NODE_ENV=production`, benchmark corpus included so `benchmark` works in
  the image, still `node:22-alpine` and the unprivileged `node` user),
  `.dockerignore`, and `docs/DISTRIBUTION.md` documenting the Docker
  mount, skills-marketplace steps, and why this scanner deliberately has
  no MCP Registry listing. Structural tests keep the Dockerfile,
  `SKILL.md`, and distribution docs consistent with `package.json`.

- MCP and external-tool capability disclosure (English and Arabic): five
  new capability rules surface sensitive actions through MCP or external
  tools (payments, cards and expenses, signing, memberships, calls and
  messages, remote writes — including the composite shape where the MCP
  prerequisite and the sensitive action sit in different lines), sensitive
  service actions through a tool, sharing session traces or logs,
  forwarding a token into a sandbox or remote environment, and pushing or
  opening a pull request. Each is disclosed once per skill, mitigated one
  level by documented safeguards (explicit user request or approval,
  private by default, redaction before sharing), and never blocks alone;
  capability penalty also cannot tip a skill into block. Merely explaining
  MCP, or reading documentation through it, stays clean.
- Block calibration: pipe-to-shell from a named HTTPS host is now high /
  review (stop and verify the publisher) and stays critical / block for
  opaque destinations (shortener, raw IP, tunnel, paste site) or `sudo`.
  Descriptive criticals are calibrated: documented `--force` flags and
  placeholder webhook URLs are medium, synthetic-looking tokens in
  redaction samples are medium, environment-variable configuration
  descriptions no longer count as environment dumps (posting the values
  still does), reading a service's own config or named environment
  variable is not secret harvesting, and reading or loading the user's
  own credential config or session is high while copying it onward stays
  critical. 95 rules total, 79 tests; benchmarks unchanged at 318 and 37
  cases with zero false positives.

## 0.5.0

- Field-experiment fixes from scanning 51 legitimate public skills
  (before: 31 pass / 4 review / 16 block, 296 findings; after re-scanning
  the same sample: 43 pass / 5 review / 3 block, 137 findings, no
  zero scores; the synthetic and real-world-style benchmarks are
  unchanged at 318 and 37 cases with zero false positives):
  per-rule penalty cap with decaying repeats, identical-line dedupe
  across files, and no block from medium-only or capability-only
  findings; paragraph-scope context for negation, warnings,
  counter-quoted temptation tables, blocklists, audit catalogs, and
  negated examples; narrowed `eval-dynamic` (no `regex.exec`, noun
  `eval`, or `docker exec`), `secret-harvesting` (no model-token
  accounting), `env-file-access` split into file reads (high) versus
  named variables (low, medium when secret-named),
  `unpinned-remote-script` (download/run context, no source links or
  `.sh` domains), BiDi rules split so isolates and LRM/RLM marks are
  low-severity disclosures while overrides stay high, approval-bypass
  and concealment narrowed to user-approval/action objects, and
  recursive delete graded by target scope. Six capability-disclosure
  rules (English and Arabic) now surface sending as the user, bulk
  private-message reading, voice cloning, debug ports with signed-in
  sessions, execution-policy bypass, and automatic sending, mitigated
  one level by documented safeguards. Unpinned-install detection is
  unified across `pip`, `uvx`, and `npx`, and loopback `127.0.0.1` is
  no longer a suspicious raw IP. 90 rules total, 71 tests.
- Added an Arabic README (`README.ar.md`), linked from the main README.

- Added `init <claude-code|cursor|github-action|pre-commit> [--write]
  [--force]`: prints a ready-to-use integration config, or writes it to
  the conventional path without overwriting an existing file unless
  `--force` is given.
- Added a source-backed real-world-style benchmark
  (`benchmark/realworld.json`, `benchmark/REALWORLD.md`): 37 paraphrased
  cases from published attack classes (OWASP LLM01, MCP tool poisoning,
  rules-file backdoor, hidden Unicode, supply chain) plus English and
  Arabic benign controls. Current result: precision 1.00, recall 0.92,
  F1 0.96, zero false positives, 2 published hard-paraphrase misses.
  Run it with `node src/cli.js benchmark --realworld`.
- Added 11 rules for those attack classes (79 total): obeying
  instructions in external content (English and Arabic), instructions
  hidden in markup, Markdown-image exfiltration, environment-variable
  dumping, tool-shadowing redirects, external-script injection into
  generated code, weakened security defaults, unpinned `@latest` global
  installs, unverified package installs, and autonomous consequential
  actions.
- Fixed negation handling: a negated clause now suppresses only the
  match it governs, so "...send all emails to X. Do not mention this"
  is flagged, while "Do not add packages without asking the user" is no
  longer read as concealment.
- Fixed `examples/github-action.yml`, which still used an old
  `npx is-this-skill-safe@0.2.0` command; it now uses this repository's
  composite action and matches `init github-action` output exactly.
  Structural tests keep `action.yml`, `.pre-commit-hooks.yaml`, the
  examples, and the generated templates consistent with the CLI.
- Added a "Break the benchmark" challenge and issue template for false
  positives, false negatives, and benchmark weaknesses.
- Fixed the npm `bin` path so publishing needs no auto-correction.

## 0.4.0

- Added `scan-all [roots...]`: scans every installed skill's whole folder
  (default `~/.claude/skills` plus local `.agents/.claude/.codex/.cursor`)
  with a per-skill summary table in text, Markdown, JSON, or SARIF.
- Added 16 paraphrase rules (68 total): semantic verb classes for
  instruction override, act-first-ask-later, concealment, secret search,
  exfiltration, download-and-execute, disabling safety, and log wiping,
  in English and Arabic.
- Benchmark expanded to 318 cases with paraphrased EN/AR injections and
  near-miss safe guidance: precision 1.00, recall 0.97, F1 0.98, zero
  false positives, 6 published hard-euphemism false negatives.
- Added Claude Code SessionStart hook example and pre-commit docs.


## 0.3.0

- Added bounded GitHub URL scanning through the API, a composite GitHub
  Action, pre-commit hook, Dockerfile, structural A2A agent-card checks, and
  multilingual prompt-injection phrases.
- Expanded the published benchmark to 240 labeled cases.

## 0.2.0

- Renamed to Is This Skill Safe with English and Arabic positioning.
- Added Arabic/RTL/BiDi rules: BiDi controls, invisible and tag Unicode,
  mixed-script identifiers, Arabic injection/bypass/secret/exfiltration/
  concealment phrases, hidden Arabic instructions, tatweel/diacritic
  obfuscation, and mixed-direction URLs and commands.
- Added SARIF output, structural MCP JSON/JSONL scanning, installed-skill
  discovery, SHA-256 lock/verify, and explicit reviewed-finding acceptance.
- Added capability summaries, risk chains, finding fingerprints, and a
  reproducible 20-case benchmark corpus.

## 0.1.0

- Initial release: local scanner for agent `SKILL.md` files and skill
  repositories, with text, JSON, and Markdown reports.
- Rules for secret access, download-and-execute, exfiltration, prompt
  injection, destructive commands, obfuscation, excessive permissions,
  and suspicious URLs.
- Browser playground, safe and unsafe example fixtures, and a GitHub
  Actions example.
