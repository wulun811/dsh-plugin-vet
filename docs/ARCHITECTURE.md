# Architecture

> Public architecture document (distilled from the internal development plan, 2026-08). Describes the current
> implementation; internal process numbering is omitted. The component list is authoritative against the actual
> code in `src/` and `scanner-bin/`.

## 1. System overview

`@jieai/dsh-plugin-vet` (vet, for short) is the **trust-layer plugin** for deepseek-harness (DSH): it occupies
the whole **download → scan → audit → score → decide → runtime watch** trust pipeline.

**Product positioning: a monitoring alarm, not an enforcer.** vet only does "check → alarm → advise":
checks at write time (static scan), watches at run time (runtime guard), and surfaces alarms (scorecard + GUI
shield status light). vet **never acts on your behalf** — it never auto-uninstalls, never kills processes, never
rewrites configs; `deny` mode is an explicit deployer opt-in and is not part of the product identity. The final
disposition is always decided by the user on their own DSH.

**One deliberate exception: high-confidence destruction is interrupted at the call site.** When the runtime
guard is in `watch` mode, confirmed destructive operations — family-1 (a plugin already confirmed as
destructive/ransom-signature: N3 ledger, integrity-canary writes/deletes, canary leak) and family-2 (the
credential files themselves being deleted or overwritten, e.g. `~/.ssh/id_rsa`, `~/.dsh/.credentials.yaml`)
— throw inside the wrapper before the original call runs (confirmation block, default `block` mode); family-3/4
(system persistence / install-tree tampering) are alarm-only by default and only block when the deployer
explicitly opts in. That is the single enforcement primitive; everything else (scan verdicts, observations,
spawns, network egress, honeypots) stays check/alarm/advise. `deny` mode additionally gates plugin installs at
load time by static verdict — also a deployer opt-in.

```
DSH host process:
  tools/execute guard ── intercepts cordis_define/cordis_run/run_code/workflow
  internal/plugin guard ── auto static-scan of newly installed third-party npm packages + requireAudit gate
  T1 sentinel ── sidecar subprocess polling host /proc (memory/children/fd) → alarm JSON lines back
  T2 hooks ── in-process wrappers over fs/child_process (incl. fs.promises) → dangerous-operation alarms
  N1 capability diff ── declared capability manifest (scanner) vs observed runtime actions (T2) → hidden-capability red
  N3 exfil/destruction ledger ── per-plugin byte counters + 10s destruction signature windows + sequence signatures → yellow/red
  N4 canary watermark ── high-entropy canaries embedded in honeypot values; outbound URL/body/spawn match → 100% exfil red
  integrity canaries ── marker files under ~/.dsh; write/delete → red (ransom early trigger)
  honeypot ── fake key lures in an unobtrusive location; touching them is a high-confidence key-hunt signal
  webServer /vet/* ── GET status.json (shield polling), POST runtime-guard toggle
        │
        ▼  spawn separate process (request-response, exits after the scan)
scanner-bin:
  read stdin JSON → AST parse (TypeScript compiler API, read-only) → run rules
  → score/verdict → write stdout JSON (single line)
  cache: content hash + engine version + rule set + targetKind/runtime → report
  OSV: when package.json has a name, query known vulnerabilities by installed version (network failure degrades silently)
```

## 2. Trust boundaries (the most important design constraint)

1. **The verdict is produced only by the deterministic static layer.** Rules are regex/AST judgments, not
   spoofable by prompt injection. The agent's review output is always a recommendation/record and never
   participates in the `critical/suspicious/clean` judgment.
2. **The static layer shares no execution context with plugin code.** The scanner is a separate subprocess; the
   AST is read-only and never eval'd. Even if the host is tampered with by escaped code, scan results still come
   from a fresh process; a scanner crash doesn't affect the host.
   **This is process isolation, not a sandbox** (wording corrected in 0.5.12 — the earlier "physically isolated"
   overstated it, see `docs/FAILURES.md` F11): same machine, same user, no namespaces/seccomp/virtualisation.
   What it buys is bounded blast radius under a timeout, a scan budget and a 64 MB output cap; what it does not
   buy is immunity — a hostile input can still peg that process's CPU or memory.
3. **No single merged score.** `staticScore` (deterministic) and the verdict are shown separately; merging them
   into a single number is forbidden, to prevent subjective judgment from polluting the verdict boundary.
4. **Fail-open by default.** Default `mode: report` (report only); `deny` (blocking) is explicitly enabled by
   the deployer.
5. **Alarm-only.** The runtime guard only watches, never kills; vet's automatic behavior (deny interception)
   exists only in the explicitly enabled opt-in mode.

## 3. Process model

- **scanner-bin**: `spawn(process.execPath, [scannerBinPath], { stdio: ['pipe','pipe','pipe'] })`, one scan per
  call (request-response, exits when done). Malicious input only affects the subprocess itself.
  `scannerBinPath` and the T1 sidecar path are resolved form-agnostically via `resolveVetFile`
  (`src/pkg-root.ts`) — safe under both the bundle (`lib/index.bundle.js`) and per-file (`lib/**`) layouts.
- **Runtime guard T1 sentinel**: a sidecar subprocess reads host /proc every `runtimeIntervalMs`
  (VmRSS / child-process count / fd count / memory-growth window) and streams alarm JSON lines back to the host.
  Singleton lock: env registry `DSH_VET_SIDECAR_PID` + same-PPID sibling scan, so config hot-reload doesn't stack
  sentinels. Unexpected exits auto-restart (max 5, with 5s backoff); off/uninstall scenarios don't resurrect it.
- **Crash/timeout**: scanner subprocess killed on timeout, returned as "scan failed" — a verdict is never
  forged; in deny mode a failed scan fails closed (block + alarm).

## 4. Static scan engine (scanner-bin)

### 4.1 Process protocol

stdin/stdout are single-line JSON:

```jsonc
// request
{ "kind": "code" | "files", "code"?, "language"?, "files"?, "rules"?, "targetKind"?, "runtime"?, "osv"?, "dshVersion"? (0.5.24: R12 需求闸门的版本输入) }
// response
{ "ok": true, "report": { "engine", "sourceCount", "findings", "staticScore", "verdict", "capabilities" } }
// capabilities (files mode, N1): { hosts[], fsPaths[], spawnCmds[], imports[], hasNetwork, hasExec, hasNativeBinary (0.3.8 C4) }
// engine: 'static-v38' since 0.5.40（issue #6：R3 认 IPC disconnect 回调优雅退出与子进程
// IPC 语境；官方包身份不随 match 翻 generic）；前序 v37（0.5.38：officialFoldScope artifacts-only
// 档；cliFiles 按绝对路径匹配；tsx/jsx/mts/cts 入扫描面；坏 package.json 补 R12 high）、
// v36（0.5.37：官方全包折档）、
// v35（0.5.32：R3 解构线性化；R9 分支比较计预算）、v34（0.5.31：自报 bin 不得降级模块入口）、
// v33（0.5.30：R11 promises 链、R12 exports 形态）、v32（0.5.29：R3 kill(pid,0) 存活探测降 info）、
// v31（0.5.27，x-range `0.2.x` 与 `~>` 进入求值；OR 组里任一确证非法
// 即整段不满足）；前序 v30（0.5.26，发布前自查：`^1.2` 的 caret 边界、engines.dsh 存在时
// 不读 peer、非法范围形态补报）；前序 v29（0.5.25）：需求闸门支持部分版本范围 >=0.2 / <0.3；
// 前序 v28（0.5.24，DSH 0.2.2 适配）：① R12 新增需求闸门——`engines.dsh` / dsh peer
// 的形态非法或范围不接纳本机 DSH（版本经 request.dshVersion 传入，判定按 DSH 自己的
// includePrerelease 语义）→ high；② 「测试/CI 文件」路径降级让位给包声明的入口
// （main/module/exports/bin 落在 test/ 里的就是产品代码）；判定变化，旧缓存失效。前序 v27（0.5.3）
// 只给 capabilities 补了 esmNamedBuiltinModules，不改判定；v26（0.3.13，DSH 0.1.7-rc.1 同步：
// R12 支持 dsh.bundle.patch 有序数组
// 并对非法形态报 high；新增 request.officialFamily——官方目录成员包的非授权源码产物
// （lib/dist/build/out 等构建输出路径、压缩内容、.d.ts 声明）里的 critical/high 折 info 并加
// 类别前缀，第三方只加前缀不降档；官方包 install 钩子走 generic 清单语义——输出形状变化，
// 旧缓存失效；0.3.12 的 v25 为 R3 dev/ops 根级判定审查修正：根级=相对 package.json
// 所在目录平铺深度 1——0.3.11 首发的 basename 深度无关匹配会把 scripts/、lib/ 等嵌套运行时
// 文件一并降档，与「scripts/ 是产品代码、运行时文件名不参与」立场矛盾，现修正；无
// package.json 上下文保守不降——规则判定语义相对 v24 已变化，旧缓存失效；0.3.11 的 v24 为
// R3 dev/ops 中间态首版：根级明确动词脚本的 exit 降 high+dev-script 标记；0.3.10 的 v23 为
// R13 误报治理：端点形状/onion label 校验/守卫、测试与脱敏语境降 info——规则判定语义相对
// v22 已变化，旧缓存失效；0.3.9 的 v22 为审查修复批次：缓存写入门控/单文件容错/环检测/
// 限读，规则语义沿用 v21 但输出形态变化，旧缓存同样失效）
```

### 4.2 AST parsing

The TypeScript compiler API (`createSourceFile`) read-only parses .js/.ts/.mjs/.cjs.
Helpers: static string/number evaluation (literals/templates/concatenation/const bindings), lexical shadowing
check.

### 4.3 Rule set (R1-R20)

| ID | Name | Default level | Determinism |
|---|---|---|---|
| R1 | constructor-chain escape | critical | certain/likely |
| R2 | Dynamic execution (eval/Function/import/require, incl. shadowing check; `new X.constructor` capture reported only when the base is a function literal — object-clone forms (`new n.constructor(...)`) excluded, round-7.2) | high (files) / medium (code) | certain/likely |
| R3 | Direct process access (runtime-graded; round-7.1: read-only members → info, side-effect members → high, escape members → critical; 0.5.29: `process.kill(pid, 0)` liveness probe → info) | critical (host) / high (sandbox) | certain |
| R4 | Host-closure capture (agent/TextEncoder…) + host-global prototype pollution (round-7; round-7.1: files always high, independent of targetKind) | critical (code) / high (files) | certain/likely |
| R5 | ctx-escape attempt signal | medium | code only |
| R6 | String coarse-scan fallback (obfuscation signals need combined evidence with dynamic execution, round-7) | info | heuristic |
| R7 | Hardcoded secrets (placeholders excluded by segment) | high | likely |
| R8 | Scan skip (file too large / beyond scan budget; keeps the file out of the judgment) | info | certain |
| R9 | Resource safety (unbounded allocation / dead loops / spawn-in-loop / ReDoS / recursion; round-7: group-then-`?` not ReDoS, bounded traversal recursion not non-termination; round-7.2: labeled break to a label wrapping the loop counts as an exit signal) | high/medium/info | certain/likely/heuristic |
| R10 | Supply chain (install hooks / dependency manifest) | high/info | likely/heuristic |
| R11 | Destructive file operations (fs deletes / sensitive-path reads-writes) | high/medium | likely |
| R12 | Cordis/DSH bundle contract (entry file / bundle-patch declaration / name / engines.node) + DSH requirement gate (0.5.24: `engines.dsh` / dsh peers vs the running DSH, `includePrerelease` semantics) | high/medium/info | certain/likely |
| R13 | Hardcoded network exfiltration sinks (webhooks, cloud-metadata endpoints, .onion) in string literals | high | likely |
| R14 | Download-and-exec primitives in shipped non-JS scripts (.sh/.ps1/.cmd/.bat/.psm1/.zsh; python -c / ruby -e / perl -e included) | high (plugin) / info (generic) | likely |
| R15 | Dynamic network targets (sink target statically unresolvable — observation only; §4.10) | info | heuristic |
| R16 | Dependency consistency audit (ghost deps: imported but undeclared; zombie deps: declared but missing; §4.11) | info (never into verdict) | heuristic |
| R17 | !!js config injection (cordis.yml / cordis.patch.yml / plugin.yml `!!js` expressions; text extraction only, never executed; surface 0.2.6 engine static-v14+) | high (verb+host combo) / info (observation) | likely/heuristic |
| R18 | Instruction/skill injection observation (AGENTS.md / SKILL.md combined-text features, ≥2 independent group hits) | info (observation) | heuristic |
| R19 | Typosquat observation (name/deps vs curated official core list; Levenshtein ≤1 / homoglyphs) | info (observation) | heuristic |
| R20 | Shell download-and-exec in exec/spawn-family argument literals (curl\|sh, -enc/IEX, download primitives, interpreter -c; child_process binding gate; 0.3.2, engine static-v16+, round-16: secondary bindings/decode/case shapes) | high (pipe/encoded/primitive) / medium (curl -o) / info (generic, test/CI) | likely |

Per-rule switch: `rules: { "R7": false }` disables a single rule.

### 4.4 Scoring model

`staticScore = max(0, 100 - Σ(severity weight × hits × confidence coefficient))`

verdict (the single authoritative judgment): `critical ≥ 1 → critical`; otherwise `high ≥ 1 → suspicious`;
otherwise → clean. **Heuristic confidence never upgrades the verdict** (R6 advises only, never judges).

### 4.5 Target-identity grading (targetKind)

- `plugin` (DSH plugin package: depends on @deepseek-ai/cordis, etc.): strict — process access and dangerous
  requires are judged as escape surface.
- `generic` (ordinary npm package / official runtime): capability-surface downgrade (info/medium), not into the
  verdict.
- Auto-scan runs with plugin semantics (strict); `scan_plugin` judges by the package.json dependencies.
  Official catalog members additionally get artifact grading and the generic manifest semantics — see §4.5b.
- **Self-exemption via realpath (round-7.1 P-3)**: vet itself (name match) must verify via realpath that the
  target is the current vet instance before being judged generic — local file: installs have no registry
  validation, and a name-only match can be impersonated (a malicious tarball posing as @jieai/dsh-plugin-vet to
  get the downgrade); a same-name impostor is judged by the strictest plugin rules.
- **Package-shape downgrade (round-7)**: the engine reads package.json's `bin` field into the RuleContext —
  app-type packages (`appShape`: CLI/TUI/server declaring bin, where process is the product function) drop R3
  to info as a whole; bin entry files (`cliFiles`, CLI scripts that always run standalone) judge R2/R3 as
  generic code and drop R9 dead loops to medium. package.json content is in the cache hash, so shape changes
  invalidate caches naturally.

### 4.5b Artifact grading and official-family noise (0.3.13, static-v26；0.5.37 全包折档，0.5.38 first-seen 收窄为 artifacts 档)

- **Why**: after a DSH family-wide version bump every official package is a first-seen *strict* scan
  (round-16 anti-spoof doctrine). Published build outputs are machine products — `lib/**` compiled by
  tsc/tsdown, minified bundles, `.d.ts` declarations — where `new Function`, `process.kill` or
  `process.exit` are ordinary library/toolchain shapes. Measured on the 0.1.7-rc.1 install: 27 of 277
  official packages non-clean (4 critical), and live auto-scan had recorded 5 `suspicious` verdicts,
  holding the shield yellow. **Re-measured on the 0.2.0-rc.1 install (0.3.17)**: all **288** installed
  official packages through the same `gate-cli --package` entry point (store redirected to a scratch
  dir, so this is the unfolded/strict reading — the CLI face does not set `request.officialFamily`) →
  **4 of 288 non-clean**: 3 `suspicious` (`cordis`, `cordis-plugin-loader`, `schemastery` — every hit
  lands in authored `src/utils.ts` / `src/index.ts`) and 1 `critical` (`libreoffice-kit-wasm` —
  `process.exit` in its authored root `build.mjs`, plus bundled `soffice.cjs` shapes). At that time authored
  source never folded by design, which is exactly why those four survived (superseded for trusted official
  packages in 0.5.37; since 0.5.38 first-seen again keeps authored source strict — see the Grading bullet).
  The 11 newly split packages the
  0.3.16 seed added all scan clean, and the four are host-internal / toolchain packages rather than
  plugin entries — absent from the capabilities store, hence never auto-scanned — so the live shield
  stays green.
- **Classifier** (`artifactKind`, deterministic file-surface only): `*.d.ts`; files under a
  **package-root-relative** build-output directory (`lib/dist/build/out/esm/cjs/umd`); minified/bundled
  content (one line ≥1000 chars or ≥3 lines over 500). ⚠ The relative anchor matters — an absolute path
  under the npm global prefix contains `lib/`, which would classify whole packages as build output.
- **Grading**: findings in artifacts get a category prefix (`构建产物：`/`压缩产物：`/`类型声明：`) — a
  location note, for every package. With `request.officialFamily` the decisive tiers fold to `info` and are
  marked `（官方包降噪）`; third-party packages keep full severity. **0.5.37**: the fold is independent of
  the file kind, so authored source (`src/**`, `scripts/**`, root scripts, subprocess entries such as
  `src/daemon-entry.ts`) folds like its compiled twin — a package that ships both used to get two verdicts
  for one body of code (`dsh-exec-host` in DSH 0.3.0: `lib/daemon-entry.js` `info`, the same file in `src/`
  `critical`), and "what can this code do" is the scanner's question, not "is this package official". The
  host sets the flag only for official-catalog members (seed ∪ registry
  overlay) whose bytes are trusted — `first-seen`/`match` qualify (the DSH-upgrade case), and so does a
  `mismatch` whose current hash is listed in `acknowledged-package-hashes` (a local patch the user has
  declared: the diff is claimed, the files are still machine-derived from official source). An undeclared
  `mismatch` does not fold, because the machine-derived premise fails there. The two host paths differ in
  reach: auto-scan returns early for a declared patch (no scan at all — zero artifact noise), while the
  `scan_plugin` tool face is an explicit audit request and still scans, folding the decisive tiers.
  Official install hooks use the `R10` generic manifest semantics (info "capability surface") instead of
  the strict `high` that auto-scan produced while passing no `targetKind`.
  **0.5.38**: `first-seen` requests carry `officialFoldScope='artifacts'` — only artifact-kind files fold;
  authored source keeps strict tiers until a `match` (or registry verification) establishes the bytes, and
  `suspected` records never fold. The auto-scan deny exemption is likewise narrowed to `match` (first-seen
  is deny-gated on its strict verdict), and first-seen registry verification now also runs in deny mode
  (async; it only sets the sticky suspected flag / trust anchor for later loads).
- **Scan failures follow the same tier (0.3.14)**: `scan-fail` for the official family (catalog member +
  trusted bytes, the same `officialTrustedFamily` predicate) is recorded as `info` — official identity and
  integrity are the hash/registry layer's job, and a scanner timeout is a tool-side event that should not
  price as "this plugin is risky" (visible in the panel, dismissible, excluded from `alarmCount`/the shield,
  `logger.error` unchanged). Third-party failures stay `yellow` (a coverage gap) and deny mode still
  fail-closes on them.
- **Boundary**: this is a rule-tier policy, not a trust decision. Official identity is still established by
  the content-hash baseline + registry reconciliation + `official-not-in-catalog` yellow; `officialFamily`
  enters the cache key, so a folded report is never served to a third-party scan of the same bytes.

### 4.6 Cache

Content hash + engine version + rule set + **targetKind/runtime** → report file (0700 dir / 0600 file, strict
shape validation against forgery). Different contexts don't cross-contaminate.

### 4.7 OSV known-vulnerability check

When package.json has a name, query Google OSV (`api.osv.dev/v1/query`) by **installed version (exact versions
only)**; the server filters by affected ranges; hits append a high finding and recompute the verdict. Network
failure degrades silently. `osvCheck: false` disables it (on by default, which sends package names out — turn
off if privacy-sensitive).
Check surface = the plugin itself + direct dependencies (cap 8, official `@deepseek-ai/*` packages skipped);
`*`/`>=`/`^`/`~` ranges and version-less main packages skip the query (P3-1/P3-3, avoiding stale full-history
false positives; round-7 fix: ranges no longer strip their prefix to query as exact lower bounds — the lower
bound being affected while the actually installed version is already fixed would false-positive).
**Budget & hard guard (P2-10, hardened in 0.3.14)**: the host passes its planned timeout into the request, and
the OSV phase is bounded by `timeout − staticScan − 1500ms margin − 500ms`. Two 0.3.14 fixes came out of a live
`scan-fail` on `@deepseek-ai/dsh-mcp-client` ("scanner timeout after 15000ms"): (1) the budget arithmetic assumed
`fetch` honours `AbortSignal`, so a DNS lookup stuck in the threadpool / a proxy swallowing the connection left
the engine awaiting forever — reproduced by injecting a fetch that never settles (engine silent for 25s+ → host
SIGKILL → whole scan lost). Every network wait is now wrapped in a race with a hard timeout
(`OSV_RACE_SLACK_MS`), and the whole supply-chain phase is raced against its budget; if the remaining budget is
below `OSV_MIN_BUDGET_MS` the phase is skipped outright instead of flooring the budget at 1000ms. (2) the
scanner bin now exits as soon as the response is flushed (`process.stdout.write(..., () => process.exit(0))`) —
the host decides success by child `close`, so a lingering handle (half-open socket, unsettled fetch) used to
delay `close` past the kill timeout even though the report had already been written.

**The phase reports its own counts (0.5.4).** Until 0.5.4 the host could only reason "the request carried
`osv: true`", which is a statement about *asking*, not about *answering* — so `intel_osv` had to stay `partial`
forever with the reason `osv-outcome-not-reported`. `scanWithOsv` now attaches `report.osv`:
`{ phase: 'ran' | 'overran' | 'skipped', targets, attempted, answered }`. Failures and unqueried targets are
*derived* (`attempted − answered`, `targets − attempted`), never stored: two numbers that can disagree will
disagree one day, and then nobody knows which one is true. The object is created before the phase starts with
`phase: 'overran'` — the pessimistic value — and only `checkOsv`'s normal return flips it to `ran`, because when
`withHardTimeout` cuts the phase the function never returns and the counters already inside the object are all
that is left (facts up to the cut, not a conclusion). Nothing here is cached: `scan()` caches the static report
only, so this field neither invalidates old cache entries nor requires an `ENGINE_VERSION` bump. The consumer
side is `intelOsvRow()` / `depsDirectRow()` in `guard/coverage.ts`, which treat the counts as untrusted
cross-process input: non-finite counts fall back to "not reported", `attempted` is clamped to `targets` and
`answered` to `attempted`, and an unrecognised `phase` is read as `overran` — never as "finished".

**Four explanation dimensions, not one (0.5.12).** A finding that says only "high" collapses four different
claims into one word, so each dimension is kept separable and separately falsifiable:

| Dimension | What it answers | Where it lives |
|---|---|---|
| `codeAssessment` | "what does the source say" — the deterministic rule judgment | `findings[].rule` R1–R20 + `staticScore` + `verdict`; reproducible from bytes + `ENGINE_VERSION` |
| `dependencyAdvisory` | "is there a public advisory" — external intel, not our opinion | `rule: 'OSV'` findings with OSV id/alias/severity; never merged into `staticScore`'s meaning |
| `coverage` | "how much of the subject did we actually see" | the nine `CoverageEntry` rows; `deps_direct` asks "were the deps *sent*", `intel_osv` asks "did answers *come back*" |
| `freshness` | "when was this said, and does it still hold" | static: identity is content + engine, so **no** time dimension and a cached report is not stale; intel: never cached, so "queried and clean" is always this run; audit: bound to `subject_sha256`, so it expires on *bytes*, not on the calendar |

The rule this encodes: **no dimension may be promoted into another.** A stale-but-clean advisory read is not a
clean code assessment; a full code assessment is not coverage of the runtime; coverage of nine surfaces is not
freshness of the intel.

### 4.8 Capability manifest & cross-layer diff (N1)

When scanning a package (files mode), the engine additionally produces a structured **capability manifest**
(`ScanReport.capabilities`, N1 declaration side):

```typescript
interface CapabilityManifest {
  hosts: string[]       // network hosts parsed from URL-looking literals
  fsPaths: string[]     // fs-call string args + path-like literals (incl. sensitive segments)
  spawnCmds: string[]   // child_process first-args + shell/download command words
  imports: string[]     // third-party require/import package names
  hasNetwork: boolean   // references http/https/net/fetch/dgram …
  hasExec: boolean      // references eval/Function/child_process …
  ghostDeps?: string[]  // R16: imported but undeclared (ghost dependency)
  zombieDeps?: string[] // R16: declared but not installed (zombie dependency)
  hasNativeBinary: boolean    // C4 (0.3.8): package ships precompiled native modules — file-surface
                              // evidence (.node/.dll/.dylib/.so/.exe/.wasm/.ocx/.sys extension hits or
                              // ELF/PE/Mach-O/wasm magic revalidation, which also catches compiled
                              // binaries renamed to .js); recorded files are never read/parsed
  nativeBinaries?: string[]   // C4: deduped basenames (cap 10) — label/diff evidence list
}
```

- Modules bound to fs/child_process via import/require (incl. destructuring) are tracked so all call shapes
  (fs.readFileSync / require(「fs」).readFileSync / bare readFileSync) contribute their arg strings; the
  extraction is deliberately over-collecting (never a verdict; only facts).
- `internal/plugin` auto-scan registers the manifest against the plugin name (`capabilityDiff.registerStatic`)
  at load time; the T2 sink then diffs every sensitive runtime observation (net-egress/spawn/fs-read/fs-write/
  fs-destroy/fs-probe) against the manifest:
  | observed action with **zero** static footprint (hosts/fsPaths/spawnCmds empty, !hasNetwork, !hasExec,
  imports empty) | red `n1-hidden` (confidence certain — hidden capability executed) |
  | any third-party import present | conservatively covers any action (capability unknown, never false-alarm) |
  | static capability, runtime never triggered | dormant — recorded in the observation store, surfaced by the
  nutrition label (M2 — `vet_label`, 0.1.21) |
- Alarm-only: the diff never blocks; detection signals never trigger interception (N7 is the only interceptor,
  and only for destructive classes).

### 4.9 Literal decode preprocessor (N2)

Before running rules, the engine collects statically decodable string expressions from each source file
(`collectDecodedLiterals`, scanner-bin/decode.ts):

- Supported forms: `atob(...)`, `Buffer.from(s, 「hex」|「base64」|「base64url」)`, `String.fromCharCode(...)`,
  constant concatenation (`「a」 + 「b」`, static templates) via the existing static evaluator.
- Hard limits (anti-DoS): decoded result ≤ 4KB, nested decoding ≤ 2 call layers (`atob(atob(x))`), ≤ 200
  decoded literals per file; engine per-file size cap (8MB) applies before this pass.
- Only all-literal arguments are decoded; any dynamic argument yields undefined (never guesses, never executes).
- The decoded corpus is fed back into R13 (exfiltration endpoints), R7 (hardcoded secrets) and R11 (sensitive
  paths) matching with unchanged rule predicates; hits carry `decodedFrom` (base64/hex/charCode/template) and
  the original expression line for audit trail.

### 4.10 Dynamic-string provenance (R15, N5)

"Deliberately built so the static layer cannot see the target" is itself a signal (G1 complement to N2).
R15 (scanner-bin/rules/dynamic-targets.ts) scans network sinks — fetch / new WebSocket /
http(s).request|get (incl. the require('http').request form) / net.connect|createConnection — and
checks whether the target argument is statically resolvable to a string:

- Resolvable (literal / constant concatenation / static template / N2-decodable atob / Buffer.from /
  String.fromCharCode, or an identifier whose initializer resolves via the static evaluator) → the target
  is *declared* → **not flagged** (N2 already re-feeds the text into R13/R7/R11).
- Unresolvable (runtime data, env reads, function results, templates with unknown substitutions) → **info,
  heuristic**: "网络目标动态构造，静态不可审计（N5）" — the N1 manifest cannot name this host, so runtime
  observation is the only evidence (N1's hidden-capability red alarm is the escalation path; this finding is
  its static-side context note, per the v2 "info/low, escalate only when stacked" policy).
- Noise controls: http(s).request/get options-object form ({ hostname, path }) and unresolved plain
  identifiers there (ambiguous: could be an options object) are skipped; fetch/WebSocket first args and
  net host args are URL/string by contract so unresolved identifiers are flagged; one finding per call site;
  missing argument → skipped. ENGINE_VERSION bumped static-v10 → static-v11 (old caches invalidate).


### 4.11 Dependency consistency audit (R16, P0-2 #9)

Three-way reconciliation of *declared* (package.json) vs *referenced* (code imports) vs *installed*
(node_modules): deterministic, zero network, advisory-only.

- **Ghost dependency (幽灵)**: a third-party package imported by code but not declared in any of
  dependencies / devDependencies / peerDependencies / optionalDependencies — it resolves only because npm
  hoists it as a transitive dep; an upgrade can silently drop or replace it. `@deepseek-ai/*` (host trust
  boundary, same skip rule as the OSV direct-dep check) is never flagged.
- **Zombie dependency (僵尸)**: a package declared in package.json but absent from `node_modules` (bounded
  8-level upward walk for monorepo hoisting) — stale/forged declaration that fails at runtime.

Wired into scanner-bin (files mode, package.json present): emitted as `R16` findings at info/heuristic
(no score, never changes the verdict) and recorded into the N1 manifest as `ghostDeps`/`zombieDeps`
(optional arrays), so `vet_label` (M2) prints them and N6's version diff surfaces their changes
(displayed, not alarm-escalating — `imports` already carries the "new dep" signal).
The node_modules/declared state feeds the scanner cache key (`deps` fingerprint) so results never go stale.
Rule gate `rules: { R16: false }`; `engine` bumped static-v12 → static-v13.

## 5. Runtime guard (T1 + T2 + honeypot, alarm-only)

### 5.1 T1 sentinel (sidecar monitor)

- Every `runtimeIntervalMs` (default 2s) reads host /proc: VmRSS, child-process count, fd count, in-window
  memory growth.
- Over-limit → alarm JSON line back to host: memory over-limit red, fork burst red, fd over-limit yellow,
  growth yellow.
- The growth threshold is **2048 MB per 10-minute window** since 0.5.21 (it was 256 MB). A host that installs
  plugins and runs tasks grows by a few hundred MB in ten minutes as a matter of course; alarming on that
  reports normal work, and an alarm that fires on normal work trains people to ignore alarms. Slow growth that
  never reaches 2 GB in a window is still covered by the absolute ceiling (`runtimeMemLimitMb`).
- **Startup is a waveform, not a verdict (0.5.22).** The absolute ceiling used to be evaluated from the very
  first sample. A DSH host loads its bundle and builds the client bundle in-process at boot, so RSS climbs to a
  startup-only peak and then falls back — measured on the reporting machine: 4413 MB during the ramp, ~2.1 GB
  once steady, with the over-limit stretch lasting four samples (≈8 s). That produced four red "memory over
  limit" alarms on every restart. Two gates now sit in front of the memory line: `runtimeWarmupMs` (default
  180 s) suppresses *all* T1 alarms while the host is still booting (sampling and `prev` keep advancing, so
  judgement resumes on the first tick after the window), and `runtimeMemSustainMs` (default 30 s) requires the
  breach to be **continuous** before it is reported. Neither gate hides a real overrun: a host still above the
  ceiling after the window is reported as soon as the sustain requirement is met, and the message names the
  sustain window so the reading is not mistaken for a single sample.
- Granularity = host-global (plugins share the process; can't attribute to a plugin).
- Platform gate: Linux (`/proc`) and macOS (bundled `ps`/`lsof`) are supported since round-19; the sidecar is
  not spawned on any other platform — no spawn, no respawn noise, no `sentinel-down` alarm. T2 hooks
  (in-process) are unaffected.

### 5.2 T2 hooks (in-process wrapping)

Wraps the built-in exports of `fs`, `fs.promises`, `child_process` (property-level wrapping; ESM named-import
snapshots are a known side channel):

- Dangerous operation → capture stack → attribute to the plugin package name (stack-frame path ↔ plugin root
  longest-prefix match) → alarm.
- Coverage: sensitive-path writes/deletes, key-file reads, subprocesses with shell/download-exfiltration
  keywords, destructive commands (rm/mv/dd/mkfs…) hitting sensitive paths, shell redirection to sensitive
  paths, reconnaissance primitives (readdir/stat/access on sensitive paths), honeypot-lure touches.
- **Never blocks a call**; officially attributed spawn gets noise reduction.
- **Path judgement normalization (0.4.2, user report)**: sensitive-path judgement runs on
  `normalizePathForJudge()` — dot-segment folding, then the macOS `/private` fold (`/tmp`, `/var`, `/etc` are
  symlinks, so canonical paths arrive as `/private/tmp/…`). The fold is darwin-only and ordered *after* dot
  folding, so `/private/tmp/../etc/hosts` still resolves to `/etc/hosts` and stays sensitive. Writes and
  deletes under the OS temp roots (`HookConfig.tempRoots`, default `/tmp`, `/var/tmp`, `os.tmpdir()`,
  materialized at load) are exempt — temp areas are disposable, and this is where DSH's atomic-write staging,
  toolchain temp files and `dsh-workspace-changes`' private git index live. Reads are **not** exempt (a key
  copied into temp is still recon). Candidates pass `isPlausibleTempRoot`, so `TMPDIR=$HOME/.ssh` cannot turn a
  credential directory into an exemption surface. The same normalization lowercases on darwin (case-insensitive
  default volumes: `/ETC/hosts` ≡ `/etc/hosts`), and `isHoneypotPath`/`isIntegrityPath` normalize both sides, so
  a lure spelled through `/private/tmp` still fires. `confirm-block` uses the same normalization, so
  `/private/etc/hosts` no longer bypasses the N7 family-3 target list.
- **Hook integrity heartbeat (0.1.21, P0-2 #2)**: every wrapper is branded (`brandVetHook`) with a
  module-closure-private `Symbol` — an extractable, non-spoofable marker (a copied `toString()` can't forge
  it). `hookHeartbeat()` re-checks the registered targets' current exports. In `watch` mode a periodic timer
  (runtimeIntervalMs×4, min 5s, unref) raises a yellow `t2:hook-heartbeat` alarm listing any stripped/replaced
  op — the one in-process way to bypass T2 is to rewrite the module exports, and this makes that deterministic.
- **N1 cross-layer diff (0.1.13)**: every sensitive T2 alarm (net-egress/spawn/fs-read/fs-write/fs-destroy/
  fs-probe) is diffed against the scanned capability manifest of the attributed plugin — a sensitive action with
  zero static footprint (including imports) is a hidden capability → red `n1-hidden` alarm (certain). The diff
  store also records observed sets for the M2 nutrition label (dormant capabilities), surfaced by the
  `vet_label` tool (0.1.21), which prints the *declared* (static) capability manifest from the N6 history as a
  human-readable "nutrition label"; runtime observed/dormant capabilities live in the in-process diff store.
- **File layout (0.1.21, P0-4 structure refactor — zero behavior change)**: `src/guard/runtime-hooks.ts` (1011
  lines) is now a public-API re-export barrel over 8 focused submodules: `runtime-ops` (op tables & types),
  `runtime-count` (stream byte counters), `runtime-heartbeat` (hook brand + heartbeat), `runtime-denoise` (path
  sensitivity / lock-sibling / session-log / stack-tamper / vet-self-io & root-indexing passthrough),
  `runtime-classify` (classifyOp), `runtime-attrib` (pluginFromStack / isOfficial), `runtime-net` (network
  classification) and `runtime-patch` (patchModule / patchNetworkModule). `src/guard/runtime-guard.ts`
  (762 → 492 lines) keeps the `installRuntimeGuard` assembly; the T1 sentinel lifecycle moved to
  `runtime-sidecar.ts`, and the T2 alarm/ledger/canary/key-leak/forensics pipeline to `runtime-sink.ts`
  (`createT2Sink(status)`). All previously-public symbols are re-exported from the same module paths, so no
  import site changes; `rootIndexing`/`vetSelfIo` stay module-private and the sidecar flags write via setters.

### 5.3 Honeypot lures

- Default location `~/.dsh/.local`: directory/file names and contents carry no honeypot keywords
  (anti-honeypot).
- Lure values are well-formed but invalid fake credentials (real AWS/OpenAI/npm prefixes, random key bodies;
  id_rsa is a real-format one-shot RSA key pair, never used anywhere).
- Idempotent: existing lures aren't rewritten; deleted lures are rebuilt. Permissions 0700/0600.

### 5.4 Exfiltration & destruction ledger (N3, 0.1.14)

A per-plugin ledger (src/guard/exfil-ledger.ts) fed by the same T2 wrappers via an optional observe channel
(patchModule/patchNetworkModule gain an optional observer; runtime-guard wires it to the exfilLedger
singleton; no observer = zero overhead). It never inspects session/chat content — only fs byte counts,
outbound byte counts and operation shapes:

- **Byte counters (lifecycle cumulative)**: reads from sensitive paths (sensitiveReadBytes, actual result /
  chunk lengths, not stat.size) and writes to non-allowlisted hosts (netWriteBytes, counted on the returned
  request object write/end, incl. streams). Both > 0 → yellow n3-exfil; magnitudes within [0.4×, 3×] (and
  ≥ 512B) → red n3-exfil-match (whole-package exfil).
- **Sequence signatures (30s window)**: READ_SECRET → SPAWN(curl|wget|nc), READ_SECRET → NET_WRITE → red
  (n3-seq-read-spawn / n3-seq-read-net). Compares the read→action interval, not recency.
- **Destruction signature family (10s sliding window, all paths)**: MASS_DELETE (delete rate), MASS_RENAME_EXT
  (rename to .encrypted/.locked/.crypt/random-hex), IN_PLACE_OVERWRITE (read-then-write-same-path pairs),
  WRITE_AMPLIFY (write byte rate) → yellow; two+ families together → red n3-ransom. node_modules/.git/build
  outputs, atomic-write locks and transient temp files are noise-skipped; thresholds are deliberately
  conservative (miss > false-positive). markSuspected() (honeypot/canary confirmation, N4) lowers a
  plugin's thresholds.
- Idle ledgers are pruned on the VetStatus TTL cadence (24h). Alarm-only: never intercepts.

### 5.5 Canary watermarks & integrity canaries (N4, 0.1.14)

- **Honeypot watermark (exfil confirmation)**: `ensureHoneypot` now embeds one unique high-entropy canary
  (40-hex, no keyword — keeps the anti-honeypot "no vet/honeypot keyword" guarantee) into each lure value
  field (the base64 private-key body for credentials.json); the active canary set lives in memory only
  (`canaryStore`, never written to a registry file). Existing lures are never rewritten (idempotent), so they
  keep their canary until deleted (self-heal re-injection).
- **Outbound correlation**: the network wrappers scan URL (once per request) and request body text (per chunk,
  cross-chunk accumulation, 64KB tail cap) via the optional 7th `patchNetworkModule` param; dgram messages and
  fetch URL/string bodies are scanned in the guard; spawn arguments are scanned in the ledger fs observer.
  Matching runs three variants (direct / URL-decode / one base64-decode) and only when canaries are active.
  A hit → red `canary-leak` (confidence certain — no legitimate reason to send a honeypot secret anywhere).
  The offending plugin is also marked suspected in the N3 ledger (thresholds drop to minimum). Canary
  reassembly across multiple exfil requests (sharding) is explicitly out of scope (documented boundary).
- **Integrity canaries (scope: ~/.dsh only)**: `ensureIntegrityCanaries` places two small marker files under
  ~/.dsh with fixed content + a self-referencing sha256. `classifyOp` treats write/delete of these paths as
  red `integrity` (distinct from the credential honeypot kind) — the earliest trigger when ransomware
  encrypts the profile/credentials surface, a backstop for the N3 destruction signatures. Reads are not
  alarmed (content is fixed and known).

### 5.11 Semantic contract — M1 (0.1.21, P0-5 record stage)

- A plugin can ship a local, offline-authored behavior contract (`vet.contract.json`, schema 1): the fs paths it
  reads/writes/deletes, the hosts/ports it connects to, the commands it spawns, and the env vars it reads.
  Contracts are written by the user's own agent locally (reusing the AUDIT_PROTOCOL authoring pattern) — **VET
  makes zero model requests and stays deterministic**; enforcement is always code, never LLM.
- **Laxity validator** (`src/guard/contract.ts`, pure/deterministic): rejects overly-flexible contracts —
  bare `**`/`*`/empty path patterns, mid-globstar (`a/**/b`), unreachable path forms (`~/...` home-glob,
  `/` root, `./...` relative — none can ever match an absolute runtime path), wildcard hosts (`*`),
  wildcard commands, and malformed schema. Bounded forms are accepted: `/<dir>/**` directory-prefix recursion,
  `/tmp/<seg>/out` single-segment wildcard, `*.example.com` one-label host suffix. A rejected contract does
  not load (N1 stays at declared-vs-scanned); a `destroy` scope or unknown `meta.generator` raises a warning,
  not a rejection.
- **Trust priority (three levels)**: code facts (static scan) > runtime observations (T2) > contract promises,
  enforced by `contractPriority()`. A contract can *explain/denoise* an observation inside its declared scope,
  but can never override a code fact or swallow an out-of-scope observation.
- **Record stage only — wired (0.1.21, 方案 A)**: with config contract.enabled (default on) and a per-plugin
  contract file at ~/.dsh/vet/contracts/<name>.json, the T2 sink (createT2Sink(status, contractResolver))
  reconciles each runtime alarm against the plugin's contract (round-5: the loader accepts both the
  normalized form — '/'→'_', the historical convention — and the literal <name> form, e.g.
  @scope/name.json, so files written per this doc are found):
  - out-of-scope alarm → info m1:contract-violation (collapses by source/kind/plugin/field, count accumulates);
  - rejected contract → yellow m1:contract-rejected (once per plugin);
  - a *code fact* (N1 hidden capability) contradicting the contract → yellow m1:contract-distrusted
    (once per plugin) — the contract is proven untrustworthy against the higher authority.
  The contract is strictly advisory: it never suppresses code-fact/observation alarms and never intercepts
  (N7 untouched). No contract file → byte-for-byte zero behavior change. Escalating contract violations into
  alarm evidence is a deliberate, later rollout decision (0.2.x).

### 5.6 Alarm aggregation (VetStatus)

- Ring buffer (default 20) + per-id dedup window (60s) + **TTL expiry (default 24h)** — a single false
  positive doesn't turn the shield permanently yellow/red.
- Shield level: any red → red; any yellow or a recent non-clean scan → yellow; otherwise green.

### 5.10 Forensics mode (0.1.21, P0-2 — confirmed-malicious micro log)

- Once a plugin is **armed** (`src/guard/forensics.ts`, triggered by the N4 canary-leak confirmation in
  `recordCanary`), every subsequent fs/child_process op (ledgerFsObserver) and network op (ledgerNetObserver)
  of that plugin is appended to `~/.dsh/vet/forensics/<plugin>-<ts>.jsonl` (directory 0700, file 0600).
- Operates on the same data plane as the N3 ledger (operation-shape + target only; **never session/chat
  content**). `arm` is idempotent, `record` is fail-open (disk errors are silent — forensics is an
  enhancement, not a block path), and the armed set is in-memory (cleared on restart). Honest boundary: only
  the plugin's fs/network ledger surface is captured — native binaries, worker realms and process-memory
  exfiltration remain invisible (same boundary as N3).


### 5.7 Confirmation block (N7, 0.1.14 — the only interceptor)

The single feature that blocks. The decision axis (v4) is **irreversibility**: destruction whose original
content cannot be recovered → **intercept**; tampering that is recoverable (reinstall / remove implant /
baseline compare) → **alarm only**, never risking a false block.

- **Family 1 — destruction/ransomware confirmation** (`src/guard/confirm-block.ts`): once a plugin is
  confirmed destructive (N3 destruction-signature combination `n3-ransom` / integrity-canary write-delete /
  N4 canary leak — wired in `runtime-guard.ts`), its subsequent destructive-property fs ops
  (write/unlink/rename/cp/truncate/createWriteStream, incl. Sync variants; since round-22 also
  write-flag `open`/`openSync` — fd-path open-truncation is the same destruction, read-only open is not)
  throw.
- **Family 2 — credential-body destruction** (single-shot, immediate, exact file-level): delete-family ops
  (unlink/rm/rmdir/rename to the credential) and overwrite-write to an *existing* credential file
  (`writeFile`/`truncate`/`createWriteStream`, plus write-flag `open`/`openSync` on an existing credential
  since round-22 — the fd-path branch used to be implemented in `decideBlock` but unreachable from the
  wrapper gate) are blocked; `appendFile` and writing a *new* file (recoverable)
  are alarm-only. Credential files: `~/.ssh/id_{rsa,ed25519,ecdsa,dsa}(.pub)`, `~/.dsh/.credentials.yaml`,
  `~/.aws/credentials`, `.pgpass`, `.netrc`, `.git-credentials`, `.npmrc` (HOME env first for testability).
- **Family 3/4 — persistence/privilege & supply-chain write**: `classifyOp` flags writes to
  bashrc/cron/systemd/ld.so.preload/sudoers.d/profile.d/autostart/authorized_keys/hosts/ssl →
  yellow `persistence-write`, and node_modules package files / cordis.patch.yml / cordis.yml / plugin.json →
  yellow `install-write` (copy-pair ops check both source and destination). Alarm-only by default; a user may
  explicitly upgrade a family to `block` via `confirmBlockFamily3/4` (the wrapper then intercepts on the same
  destructive-property op face — appendFile etc. still never blocked).
- **Zero-false-intercept guards**: official attribution (`@deepseek-ai/*`), unattributed ops (the host user),
  and vet self IO (`withVetSelfIo`) bypass interception · only that plugin, only destructive-property ops, and
  only after a certain-confirmation signal · the block throws with an actionable message (downgrade
  `confirmBlock` to `alarm` and retry) and writes a red `n7-block` alarm · **fail-open**: any decision error
  passes the call through and is recorded as an internal error, never blocking or corrupting a legitimate call.
- **Lifecycle**: the blocked set is process memory (cleared on DSH restart; config changes require restart).
  `confirmBlock` mode and family overrides come from `src/config.ts` and are applied at guard install.
- **Receipts (0.5.2, extended in 0.5.5)**: a block may only claim "blocked" when a `Receipt` says `applied`,
  which requires three guards at once — the action is `deny`, the interception point is before the real
  boundary, and the original call was not entered after the decision. The oracle is an **attempt token**:
  `noteAttempt(boundary)` at the decision point, `noteForwarded(token)` on the line right before the original
  call. Two boundaries emit receipts today: `fs_write` (N7 families 1–4) and `tool_call` (`tools/execute`
  returning `isError` without calling `next()`, 0.5.5). The counter is per-attempt because the tool window
  contains an `await` (the code goes through the scanner first): with the old global counter, call A's
  pass-through would land inside call B's decision window and turn a real block into `failed` — an honest error
  in the wrong direction, but still an error. `pre_load` (static deny) deliberately has **no** receipt: from
  inside the `internal/plugin` listener nothing can observe "the plugin mounted", so the third guard would be a
  tautology — exactly the self-report receipts exist to kill. net/spawn are observation-only (no interception
  exists), so there is nothing there to receipt: their honest statement is a coverage row, not an intervention.
  Since 0.5.7 the last receipt per boundary is readable: `/vet/status.json` carries `receipts`
  (`boundary`, `result`, `claimsBlocked`, `operationId`, `attemptedAt`) and the shield renders it as one row per
  boundary. `claimsBlocked` is computed server-side from `supportsBlockedClaim` so the panel never re-derives
  "may I say blocked". Rows older than 24 h are dropped rather than relabelled: a week-old `applied` is still
  true, but showing it as the current state would claim the guard just blocked something. An empty array means
  "no interception decision to show", **not** "nothing happened" — the panel renders nothing at all instead of a
  green "nothing blocked" line, which would be the same self-report problem one level up.

### 5.8 Upgrade behavioral diff (N6, 0.1.15 — version-aware capability tracking)

Supply-chain poisoning almost always lives in "a new version of an old package"; per-version isolated scans
cannot see what the new version *additionally asks for*. N6 persistently records the N1 capability manifest
per `name@version` and diffs past vs. present on upgrade — **only "capability changes" are signals, never
"code changes"** (`src/guard/version-diff.ts`).

- **Storage**: `~/.dsh/vet/capabilities.json` (0600, dir 0700) — single JSON store keyed
  `name@version` reusing the content-baseline load/save atomic-rename infra (implementation decision vs. the
  plan's per-file layout: atomic write + audit in one structure); LRU keeps the most recent 1000 versions
  (oldest dropped by `recordedAt`). Same env override (`DSH_PLUGIN_VET_BASELINE_DIR`) for test isolation.
- **Hook**: wired into the `internal/plugin` auto-scan completion — every scanned plugin records its
  manifest; when a different version of the same package is seen, the previous version is picked by
  `recordedAt` (no semver parsing, tie-break = later insertion).
- **Severity** (local, deterministic): any newly added capability → yellow `upgrade-diff`; a new
  high-sensitivity combination (exec + network, sensitive-path + network, sensitive-path + exec) → red.
  Removed capabilities are audit-only (never alarm — narrowing is benign). Cold start (no previous version)
  records only; a new manifest declaring exec+network double-high gets a yellow `upgrade-cold` notice.
  Same-version re-record refreshes `recordedAt` without diffing. Fail-open: storage corruption/missing
  version/manifest → no-op, never disturbs plugin loading.
- **Audit tool**: `vet_diff` — read-only local history + last-two-version behavior changelog for a package
  (hosts/fsPaths/spawnCmds/imports added|removed, network/exec flips); no scan, no network.

### 5.9 Hardening batch (0.1.16 — post-review fixes)

Full code review output implemented in one line: publish-artifact bundling (C1), ESM named-import blind-spot
marking (C2), env snapshot + cache nonce (C3), attribution tamper detection (C4), T2 ops-surface expansion
(M5), store tamper self-check (M7), segment-level sensitive-path matching (M8) and sidecar PID-reuse
protection (M9); R2/R3/R4/R9/R10/R14/R15 rule patches (ENGINE static-v12). Details in CHANGELOG 0.1.16.
Trust-relevant highlights:
- C1 使『同进程恶意插件 require vet 内部模块改写全局状态』失效：发布物 bundle 化 + files 白名单，
  内部状态（setRootIndexing/withVetSelfIo/confirmBlock/canaryStore/capabilityDiff）闭包封闭不可达。
- C3 使缓存/存储目录不可被进程内改 env 重定向；缓存条目带宿主注入 nonce，伪造干净缓存被忽略。
- C4 使归因文本不可被全局静音/伪造滥用：prepareStackTrace/stackTraceLimit 篡改 → attribution-tampered
  red + 族 2 凭据破坏照拦（哨兵身份）。
- M7 使 capabilities/baseline 存储被外部改写可观测。0.3.15 起落盘带 `writer` 戳（工具/版本/pid/时间）：
  改写方为**另一个 vet 进程**（CLI / 测试 / 第二个 DSH 实例）→ info `vet-store-foreign-write`（消息点名
  pid/版本/时间），无戳或戳为本进程 pid → yellow `vet-store-tamper`（进程内篡改形态，M7 真正要抓的）；
  归因不是鉴权（戳可伪造），M7 始终只是报警型绊线。详见 §5.16。

### 5.12 Baseline-mismatch 定性重构（0.1.21）

**问题**：同版本号重装/本机补丁触发红警「疑似供应链篡改」，实际可能是基线陈旧或合法修改。

**方案**：双机制——registry 对账 + 补丁登记。

1. **Registry 对账**（report 模式）：mismatch 时异步对账 npm registry（同版本发布内容不可变=内容真值）：
   - 本机字节 == registry → 基线陈旧，自动刷新基线 + yellow「基线已对齐官方 registry」
   - 本机字节 != registry → 红警坐实「与官方 registry 字节也不一致」
   - 对账不可用（网络失败/tar 缺失）→ 维持红警 fail-closed「registry 对账不可用」
   - deny 模式：同步记红 fail-closed（零网络，P2-7 同款约束）

2. **已声明本机补丁**：配置 `acknowledged-package-hashes`（键 `name@version`，值 sha256 hex 数组）：
   - 命中 → 豁免基线比对 + `info` 观察「已声明的本机补丁状态」（0.3.13：声明是用户自己的动作、
     状态已知且不可行动 → 面板 logged 区可见、可 dismiss，但不计 `alarmCount`/盾牌；官方侧与
     第三方 P7 侧同档）
   - 未命中 → 走 registry 对账路径；**字节再变**即 hash 不再命中登记表 → 回到未登记的黄牌路径
     （登记的粘滞语义不受影响——登记的是具体 hash，不是包名）
   - 用途：LAN 信任补丁等合法修改，登记后消除红警，透明不静默
   - 降噪口径（0.3.13）：登记的 hash 视同官方家族——自动扫描对该包直接不扫描（零产物噪音），
     `scan_plugin` 显式审计时照常严格扫描、产物命中折 `info`（§4.5b）

**配置示例**：
```yaml
# ~/.dsh/profiles/web/cordis.yml 或 vet 配置文件
plugins:
  vet:
    acknowledgedPackageHashes:
      "@deepseek-ai/dsh-client-connection@0.1.0-rc.8":
        - "e396626b275719de626a3338ed5566f7b556846cee52e7e85e947f00ced8442d"
```

**红警消息**：改为可操作指引（含短 hash 与登记方法），i18n 补 `baseline-patch-ack` / `baseline-refreshed` 两类建议。

### 5.13 N3 密钥外泄归因分级（0.1.21）

**问题**：无主（宿主自身流量）PEM 形状命中 → red「100% 确认密钥外泄」——宿主会话体/文档天然含密钥样文本（安全报告、测试夹具），形状命中≠外泄实锤。

**方案**：归因分级：
- 归因第三方插件 → red「按外泄处置」（原语义不变）
- 无主（宿主自身流量）→ yellow「格式命中待人工研判，非确认外泄」
- 金丝雀命中（recordCanary）不受影响：预埋值出现即近乎实锤，保持 red

**i18n**：`suggest.n3-key-leak` / `.unattributed` 措辞同步修正。

### 5.14 Capability 提取降噪（0.1.21）

**问题**：
- hosts：模板拼接残片（如 `[`）混入
- fsPaths：注释样文本/报错文案/相对模块引用混入
- hasExec：bundle 自带同名辅助函数（fork/exec）误触 upgrade-cold「执行+网络双高」

**方案**：
1. **hosts 形状校验**：拒绝模板拼接残片；localhost（含端口）与方括号 IPv6 放行；其余要求含点域名形状
2. **裸字面量 fsPath 收紧**：仅接受路径前缀开头且无空白且非相对模块引用；跳过模板拼接片段；fs 调用实参位的结构化提取保留完整 looksLikePath 语义（含敏感段）
3. **hasExec 门控**：裸 spawn/exec/fork 标识符仅在文件确实引用 child_process 时计为执行能力；Function("return this") realm shim 不算动态执行

### 5.15 Self-scan trust annotation — vet 扫 vet（0.1.21）

把 vet 当作待审插件扫（dsh.so SECURITY SCAN 面板 / `scan_plugin` target=package），其源码天然命中全部
危险能力词表——T1/T2 的实现就是监视 fs/child_process/net，检测规则文件里写着 curl|sh 正则、honeypot 里
造着假私钥。原始报告呈现为海量 Critical，普通用户极易误读为"安全层本身不安全"。

与"扫到自己就跳过/变绿"的作弊式豁免相反，vet 走**对本体可验证的评判标准**（有界豁免）：

1. **① 能力声明降级**（`src/report/self-scan.ts`，纯函数，绝不影响非本体扫描路径）：危险 token（模块 /
   出站目标 / 环境变量 / 敏感路径 / 子进程命令）逐个与 vet 自带的能力声明比对——token 全在声明内 →
   视为已声明能力面（info）；**任一个未声明**（出站非回环非 osv.dev host、未知 `process.env.*`、凭据/密钥
   路径、shell 管道、worker_threads/vm/cluster 等 IPC 原语）→ 保留原 severity，新增能力照旧 red。
   检测规则数据/黑名单/诱饵/文案文件（rules/*、runtime-net、honeypot、i18n、capability）与
   test/spec/e2e 开发夹具按文件级豁免——均仅 pinned-match 生效（② 钉扎兜底，非 pinned-match 时文件形同
   陌生人，豁免失效）。
2. **② 每版本产物钉扎**（`src/report/self-pin.ts` + `vet-self-pins.json` + `scripts/gen-self-pin.mjs`）：
   版本 → 扫描集 sha256，按版本发布、不写死单 hash（升级同版自扫不误报；字节不符任一发布钉扎——含被替换
   的 vet——→ 一律非 pinned-match，按陌生人全扫）。`pinned-match` = 当前字节 == 某版被审计发布物 → 可出
   Trusted；`dev-tree`（本版有 pin 但字节不符任何 pin）/`unpinned` → 不予信任背书（amber）。
   round-16（决策 2，升级体验优先）两点修订：(a) **钉扎范围 = 随包发布的产物**（`self-scope.listShippedFiles`
   白名单：`lib/**` + 包根清单 + `docs/**`，`vet-self-pins.json` 自引用除外）——发布 tarball 只有 lib/，
   生产安装自扫与钉扎同一字节集，Trusted 可达；旧范围（src 源码树）生产永远 dev-tree（升级后自己不认自己）；
   (b) **any-pin 匹配**——`pinned-match` 不要求版本键 == 当前版本，字节匹配任一已发布 pin 即被审计发布物；
   升级窗口（宿主进程版本滞后 / package.json 与 pin 表交错更新）不再「两个 vet 互不认」；降级到旧审计版
   不是能力升级，无放强面。
3. **③ 展示数据**（`scan_plugin` 输出 `selfScan` 块 + 评分卡 Trusted 卡）：`static` 保留原始
   verdict/findings 完整透明，`selfScan` 给出零化已声明项后的 verdict/score + 归属统计（declared /
   datasetSelfRef / devFixtures / retained）+ 必须复查清单。**dsh.so 接入点：面板对 vet 本体改走
   `scan_plugin` 出口；有 `selfScan` 时以其 `verdict`/`staticScore` 作标题态（Trusted = pinned-match &&
   verdict clean），原始 findings 可折叠展开；`selfScan` 缺失（普通插件）维持原静态判定呈现，行为零变化。**
4. **④ 发布自扫门禁**（`scripts/check-self-contract.mjs`，挂 `prepublishOnly`）：版本未钉扎 / 本地字节与
   发布钉扎不符 / 已使用但未声明的 decisive（critical|high retained）→ 拒绝发布——保证"能发出去的版本
   声明一定完整"。发布仪式：`npm run build && npm run gen:self-pin`（提交 `vet-self-pins.json`）→ 正常走
   prepublish（含本门禁）。

信任边界（不得放宽）：出站 host（非回环非 osv.dev）、未声明 env、凭据/密钥路径、IPC 原语四个方向出现的
任一 token 一律保留，无待定豁免；**钉扎（pinned-match）是豁免生效的前提**。round-16（决策 1）：官方包
（first-seen/match）安装时也跑静态扫描——只豁免 deny 升级（官方信任锚不因静态 verdict 拦截；扫描是
识别伪造官方名 tarball 的唯一确定性检查，自生哈希基线首见即记录挡不住伪装）；allowlist/cordis builtin/
内容基线关闭（用户显式选择）才完全跳过。测试：`test/self-scan.test.ts`（27）、`test/self-pin.test.ts`（11）；
端到端实测本体自扫 pinned-match + clean，224 findings 全分类。

### 5.16 存储根统一解析 + 测试隔离（0.3.15）

**问题（用户 live 实测）**：M7 报 `vet-store-tamper` 黄牌「疑似进程内插件篡改 vet 状态」——查实改写者是
**vet 自己的测试套件**：`vitest run` 把 6 条夹具能力记录写进真实 `~/.dsh/vet/capabilities.json`、8 条写进
`scan-summaries.json`，另有 `stats.json` 与 `forensics/evil-plugin-*.jsonl`。根因两条：(a) 存储目录逐测试
用 `setXDirForTest` 隔离，漏一处就直写用户生产状态（0.3.3/round-4 已补过两轮，仍在 `plugin.test.ts` /
`runtime-guard.test.ts` / `review-round4.test.ts` / `review-fixes.test.ts` 复发）；(b) M7 的自写 hash 是
**进程内** Map，任何外部改写一律被叙述成「进程内插件篡改」。

**修复**：

1. `src/guard/store-root.ts` 成为唯一真源：capabilities / baseline / stats / scan-summaries /
   known-boundaries / official-catalog / forensics / contracts / audits / dismissed-alerts 与完整性金丝雀根全部
   由它派生。优先级：显式 setter > `DSH_PLUGIN_VET_STORE_DIR` > **测试运行时**（`VITEST` / `NODE_ENV=test`）
   进程私有临时目录 > `~/.dsh/vet`。测试运行时的默认根永远不是真实家目录——漏写 setter 从「破坏用户状态」
   降级为「无害」；生产语义（家目录快照、运行期不可重定向）未变。
2. `src/guard/store-stamp.ts`：每次落盘在存储文件里盖 `writer` 戳；读回字节不符时按戳归因（见 §5.9）。
3. 归因分层：外来 vet 进程 → info `vet-store-foreign-write`；无戳 / 本进程 pid → yellow `vet-store-tamper`。
   照抄旧戳只改记录（进程内篡改的典型形态）**仍留在 yellow**——戳里是本进程 pid，与「另一个进程写的」
   判据不符。

**边界**：戳是归因而非鉴权（可伪造）；自写 hash 仍是进程内的，进程启动后**首次**写入之前不设防，
DSH 停机期间的改写不可见（跨重启持久化自写摘要未做，见 §8）。

**验证**：`test/store-root.test.ts`（7）钉住 fail-closed 不变量与「所有路径同根」；全量套件在真实 `HOME`
下跑完 `~/.dsh/vet/*` mtime 零变化（修复前会写 4 个文件）。

## 6. Audit protocol (vet-audit-protocol skill)

vet ships no built-in LLM audit tool. Review is **executed by the agent following the skill steps**
(`AUDIT_PROTOCOL.md`):

scan_plugin static criteria → read manifest/source → verify each finding → proactively dig deeper
(network/files/processes/credentials/library semantics) → hand-write a health record to
`~/.dsh/vet/audits/<plugin>-<version>-<ts>.md` using the system write capability.

With `requireAudit: true`, loading a third-party plugin without a record → report mode alarms / deny mode
blocks. Record naming is strict (`<name>-<version>-<ts>.md`), preventing prefix forgery. The gate is
**third-party only** (round-17): official `@deepseek-ai/*` packages are governed by content-hash baseline +
static scan (decision 1: first-seen/match still fully scanned, only deny escalation exempt) — DSH-bundled
official plugins never fire `audit-required`; the audit-center pending list applies the same exclusion.

### What makes a record stale (0.5.20)

Two independent axes invalidate a record, and they are not the same kind of fact:

- **bytes** — `subject_sha256` does not match what is installed → `content_changed` → `recheck_required`. This is
  decidable on the spot: hash the package, compare.
- **standard** — `rule_set_version` differs from the engine this build ships → `standard_changed`, which carries an
  `impacts` flag. This is *not* decidable by looking at the record; it needs a second fact: what the current rule set
  says about this package. That comes from `scan-summaries` — the most recent scan of the same name and version,
  accepted only if produced by the current engine. Only a worse verdict sets `impacts`.

The asymmetry is why `standard_changed` took three releases' worth of prerequisites instead of a field. A rule-set
change is not a statement about the plugin, so "the engine changed, therefore re-audit everything" would be a mass
denial dressed as rigour. The state machine had the `impacts` parameter from the start precisely so the decision
could live in an impact function rather than in the transition table.

The gate runs before the scan (blocking must precede the mount), so the impact function reads *recorded* evidence.
After an engine upgrade that means the previous engine's summary — unanswerable, so the record stands for that one
load. The load is scanned anyway, the summary is refreshed, and the next load can require the re-audit. With
`autoScan: false` there is no refresh, so the re-audit never happens; the state records `standard-unevaluated` rather
than pretending the standard was checked.

### Where the gate sits in the load path (0.5.19)

`internal/plugin` runs two families of work, in this order:

1. **Cheap, always** — local-entry classification, package-root resolution, installed version, and the audit
   gate. None of it walks the package tree: resolution is one `require.resolve`, the version is one
   `package.json` read, and the gate is one directory listing plus (only when the record declares a digest)
   one hash.
2. **Tree walks, behind `autoScan`** — official-package content-hash baseline, first-seen registry
   verification, third-party baseline, static scan.

The order is the fix for F19. It used to be the other way round — a single `if (!config.autoScan) return`
above everything — which meant the performance switch also decided whether a human audit was required.
`autoScan: false` now means exactly "don't walk the tree at load time", and the two baseline keys stay behind
it (they do walk). `src/config-view.ts` reports those two as `inert` with `because: 'autoScan'` when the
scanner is off — in `/vet/status.json`'s `effectiveConfig`. That block has **no panel consumer yet**
(0.5.12 shipped the derivation and the JSON; the README's open-gap list records it), so the honest statement
is "machine-readable", not "visible in the panel".

## 6.5 Shield panel & panel data plane (0.4 revamp)

GUI（`src/client/`，esbuild CJS 单文件 bundle）按 OBSIDIAN MOSS GOLD 设计稿换肤（深色配方 +
浅色同构变体，令牌在 `client/theme.ts`）并目录化拆分：`components/`（GlassLayers/StatusBand/
RingSparkCard/FoldSection/RadarChart/SubPanel…）+ `panels/`（主面板编排在 Shield.tsx，
次级/三级面板各自成文件）。

- **布局**：触发器右锚定下挂；次级面板**紧贴主面板右缘**并排级联（无间隙，等高；不学 mock
  的浏览器右缘抽屉），永不叠放——放不下时整组左移保证可见；Esc 逐层退回（L3→L2→主面板）；
  插件详情是唯一三级面板（D7：L1 最近扫描 → L2 最近插件列表（20 条）→ L3 详情；
  时间线/审计中心点插件名直推 L3）。
- **面板数据面**（全部只读 GET，`/vet` prefix 既有同源纪律）：
  - `status.json` 增量：`metricsHistory`（`guard/metrics.ts` 进程内 64 点环形缓冲，
    rss 总占用与触发器 RAM 同口径）、`audit`（`guard/audit-summary.ts` 聚合：
    待审=vet 见过∩无档案、新装=72h 首见、蜜罐触碰自报警流 kind='honeypot' 聚合、
    插件索引 200 条（round-21：50→200，与 scan-summaries LRU 200 对齐——三张走廊均
    **只含第三方**；round-19 起官方/受信包（`@deepseek-ai/*` 与 vet 自身）整体移出走廊，
    其防护走内容基线 + 静态扫描 + 报警，不占用给用户看的格子）、`lastUpgradeDiff`
    （N6 报警 + `version-diff.history()` 组装）。客户端分页逐页渲染（round-21：
    最近插件每页 20、审计状态每页 14，点「加载更多」追加，不全量画满）。
  - `status.json` 增量（0.4.1）：`update`（`guard/update-check.ts` 的 `getUpdateView()` 产物）
    ——「版本与适配」卡的数据源，见下方「自动更新适配提示」。
  - `status.json` 语义变化（0.4.1）：**扫描结论落成告警**（`guard/scan-verdict.ts`）。此前
    `noteScan` 只写 `lastScan`，由 `snapshot()` 用 `verdict !== 'clean'` 隐式抬 level——盾牌
    会黄，却没有一条可点「忽略」的条目。现在结论就是一等的 `kind='scan-verdict'` 告警
    （suspicious→yellow、critical→red），走既有的折叠/持久化语义；**level 只看存活且未忽略
    的告警**，`lastScan` 退化为展示回显。告警 id 带证据指纹（verdict+规则码+OSV 坐标），
    同证据重扫折叠，证据变化生成新 id 重新提醒；同包重扫转 clean 撤销其结论。OSV 命中在
    `finding.evidence` 里带 `id=…;alias=…;dependency=…`（命中直接依赖时），告警文案因此能
    点名「依赖 zod@4.4.3」，而不必解析中文散文。**官方包 + 依赖命中按公告聚合**：id 为
    `scan-verdict:osv:<公告>:<依赖>:<结论>`，`count` = **仍受影响的包数**（成员集合按包名
    去重，不受 60s 去重窗口影响——0.2.1 实测 54 个官方包钉同一个 zod，逐包一行会刷满 20 槽
    缓冲）；`groupMembers` 记住支撑该行的包集合，最后一个成员转 clean 时整行撤销。第三方包
    永不聚合——同一条 CVE 出现在第三方包里必须单独可见。
  - `GET /vet/plugin?name=`：`label()` + `getScanSummary()` + `diffHistory()` +
    `hasAuditRecordBatch()` 的只读聚合；name 校验（≤214、无路径符/控制字符）；未见过 404。
- **扫描摘要库** `~/.dsh/vet/scan-summaries.json`（`guard/scan-summaries.ts`）：
  按包一条最新扫描结论（verdict/score/规则码/OSV 摘要）；原子写 tmp+rename 0600、
  LRU 200、**变化才落盘**（verdict/版本/规则码集合变化才覆写——防写放大）、损坏 fail-open；
  自动扫描（internal-plugin finish）与 vet-gate（gate.ts）双路径写入。
- **自动更新适配提示**（0.4.1，`guard/update-check.ts` + `guard/dsh-compat.ts`）：闸门**不是**
  「DSH 出新版了」，而是「registry 上最新 VET 自己声明的已复验范围是否覆盖你正在跑的 DSH」。
  - **dshCompat**：每版在 `package.json` 的 `dshCompat.tested` 声明已复验 DSH 范围——
    **刻意不用 `peerDependencies`**：实测 0.3.16/0.3.17/0.3.18 三版 peer 逐字节相同且 rc.2 本就在
    范围内，peer 只表达模块 API 依赖，覆盖不到 patch insert 行 id 语义 / client slot 契约 /
    降噪锚点。
  - **离线层（零网络，永远在）**：本机 DSH ∉ 本版 `dshCompat.tested` → 面板黄字「超出已复验
    范围」。宿主版本探测锚点依次为 `ctx.baseUrl`（profile 目录）→ `process.argv[1]` 目录 →
    逐级上溯 `package.json` → vet 自身位置；**全失败返回 `''` 且绝不判为超出范围**（fail-open，
    防误报）。
  - **在线层（24h 节流 / 单飞 / fail-quiet）**：`registry.npmjs.org`（既有 DECLARED_HOSTS）
    取 latest 的 `dshCompat.tested`；**仅当**「确有更新版 **且** 其声明覆盖本机 DSH」才
    `update-available`，其余一律 `unknown`（绝不谎称有适配版）。失败仍推进 `lastCheckedAt`
    ——否则 5s 轮询会退化成网络风暴；代价是失败后 24h 内不再重试。
  - **出网纪律**：origin 钉死 + `redirect: 'error'` + content-length/正文双上限 + 超时；
    **deny 模式零出网**（离线层照常展示，它零网络）；`updateCheck: false` 两层全关。
  - **复验闸门（0.5.23）**：`test/dsh-compat-live.test.ts` 在每次 `npm test` 时探出本机**正在用**的
    DSH（PATH 上的 `dsh` → realpath 上溯包根，其次全局 npm root，最后 `VET_DSH_ROOT` 覆盖），
    断言它落在 `dshCompat.tested` 内、下一个 minor 不在（范围是上界，不是「以后都兼容」）、
    三个 dsh peer 按**严格 npm 语义**也接纳它，并逐条核对本机家族目录里的 `@deepseek-ai/*` 都在
    官方目录种子里。peer 要单独守是因为它答的是另一个问题：DSH 判插件需求用
    `includePrerelease`（`^0.2.1-rc.2` 也接纳 0.2.2-rc.1），而 `npm install` 用严格语义——
    两者不同步的表现是「插件能跑、安装却报 unmet peer」。装不到 DSH 的机器整组跳过：
    这是「不知道」，不是「不兼容」。
  - **节流/结论状态** `~/.dsh/vet/update-check.json`（原子写排他 tmp + rename，0600）。
  - **刻意不做一键升级**：那要求 vet 能写自身安装目录并 spawn npm，对安全插件是巨大的新增
    攻击面；且实测安装形态常为符号链接。面板只给事实 + 可复制命令 + 数据来源（防钓鱼）。
  - **零依赖 semver 子集**（`guard/dsh-compat.ts`）：vet 不带 runtime `semver` 依赖，
    自实现 `||` AND 组 + `^ ~ >= > <= < =` + npm 预发布闸门，与 `semver@7` 差分测试对齐。
  - **安静态 20 分钟自动收起**（`guard/update-card.ts`，纯判定、零 DOM）：卡片安静态
    （已复验支持 / 已是最新）每次说的都是同一句话，属一次性通知而非常驻仪表——自「第一次
    看到」起展示 20 分钟后收起；真消息（`out-of-range` / `update-available`）**永不收起**，
    且不依赖存储（localStorage 不可用时真消息照常显示，存储故障绝不吞掉警告）。消息指纹
    刻意**不含** `latestVersion`——registry 抖动不该把内容未变的卡片重新弹出。收起后同一
    结论在「关于」面板可见：两处渲染**共用同一份 presentation**（单源，防文案/优先级漂移）。
    本模块放服务端可编译位置（tsconfig.src 无 DOM lib）以便单测直接驱动——与
    `guard/shield-shape.ts` 同款单源纪律。
- **诚实口径**：雷达/营养标签展示**声明侧**静态能力（同 vet_label 边界，D5）；
  时间线处置标签按 severity 分档，不虚构「已拦截」；「已拦截」标记来自 N7 族 1 名单
  （confirmBlock.isFamily1Blocked）。

## 6.6 Semantic layer (0.5.x)

Alarm assembly used to be repeated at 37 detection sites, each writing the same nine-field literal and keeping
`severity` / `mergeKey` / `pluginHint` consistent by hand. Since 0.5.0 the split is:

- **facts** stay at the detection site: which `code`, which subject, what happened (`message`, `target`);
- **shape** comes from the registry: severity (unless it varies with the *observation*), source channel,
  merge key, `pluginHint`.

The registry key is `(code, subject dimension)`, not `code` — `esm-guard-coverage`, `scan-fail` and
`baseline-mismatch` are yellow for third-party but info/yellow for official packages. That distinction is a row,
not an inline ternary. The dividing line: **variation caused by the subject goes in the table; variation caused
by the observation stays at the site** (those rows are marked `from-site`).

`config.domainProjection` controls the cutover: `active` (default since 0.5.18) records the projection,
`shadow` records the legacy literal instead, and `legacy` skips projection entirely. **All three compare.**
Since 0.5.18 the `active` branch no longer returns before the comparison — originally it did, which meant the
equivalence check only had power while the default was `shadow`, i.e. exactly during the period it was supposed to
end. Flipping the default would have silently disarmed CI: tests green, protection gone. The comparison is nine
`!==` on fields already in hand, no allocation and no IO; the cost of keeping it is far below the cost of a
protection that quietly stops existing.

CI runs the whole suite with `VET_DOMAIN_SHADOW_STRICT=1`, which turns any projection difference into a test
failure — that is the equivalence proof, not a hand-written fixture.

The cutover was verified against a real artifact, not just in tests: the packed tarball was installed into a fresh
profile, booted twice with `domainProjection: shadow` and `domainProjection: active`, and the two `/vet/status.json`
snapshots compared field by field. The alarm rows were identical. That is also why `config-view.ts` reports the key
as `partial` rather than `active`: it does take effect, but the observable output does not change yet — the modes
only diverge if some projection stops being equivalent, which is precisely what the comparison exists to catch.


**Where the funnel ends (0.5.6, closed in 0.5.8).** Every detection site reports through `emitAlarm`: the 22 in
`internal/plugin`, the 8 in the T2 pipeline (`runtime-sink`), the 6 in `runtime-guard` (sidecar presence,
sentinel lifecycle, hook heartbeat), the telemetry config diff, and since 0.5.8 the derived scan-verdict alarm
inside `VetStatus.noteScan` (it takes the projection mode and passes `npmSubject(echo.pluginName)` as the
subject). There is now exactly one caller of `status.record` in `src`: the funnel itself. That is a checkable
statement, not an intention — a test scans `src` for bypasses, so adding the 38th site raw fails CI instead of
quietly reintroducing a second definition of "shape".
The scan-verdict row keeps one deliberate wrinkle: an *aggregate* row (many official packages sharing one
advisory) is attributed to the package that most recently refreshed it, because that is what `pluginHint` already
did and the panel's grouping keys off it. Fixing that would mean giving the model a "scope" subject; it is
written down here rather than half-changed.
Two details the sweep had to get right: the sink's top-level catch (observation failures are silent, so
observation never becomes a DoS surface on the plugin) re-throws the strict-mode mismatch error — swallowing it
would make CI green while equivalence was broken; and the official housekeeping probe now reports its own code
`official-housekeeping-probe` instead of borrowing `fs-probe`, because its literal merge key is only expressible
by that row. Its id and merge key are unchanged, so dedupe buckets and persisted dismissals survive the rename.

`/vet/status.json` additionally carries `coverage`: nine rows, one per observation surface. A surface nobody
reported on is `unknown`, never `covered`; a disabled capability is `excluded`/`unsupported`. Runtime surfaces
are derived from actual hook registration plus the integrity heartbeat, so "guard is on paper" is not enough.
The two OSV rows split one question in half: `deps_direct` asks "were the direct dependencies *sent*" and
`intel_osv` asks "did answers *come back*". Since 0.5.4 both are computed from the scanner's own counts, and a
deliberately skipped phase (deny mode makes no network calls) is `excluded` rather than "asked and unanswered".

**The `Decision` object (0.5.11).** Policy used to be an `if`: the install gate answered "block or not" with a
boolean, and the boolean could not say *why* or *what was missing*. `blocked: false` covered three completely
different situations — "we looked and found nothing", "we looked at part of it", and "we never looked at the part
that matters" — and an installer had no way to tell them apart. Since 0.5.11 `GateResult` carries a `Decision`
next to `blocked`, produced by `buildDecision` (`src/domain/decision.ts`) from four explicit inputs: `scope`
(which surfaces this boundary answers for), `denyFrom` (whether it has any denial authority at all — absent means
report-only), `failClosedOn` (which unknown inputs are fatal, matched by exact code) and the coverage rows.
Two contracts are enforced by `validateDecision` rather than by convention: `allow` may not carry unknown inputs,
and `action: 'unknown'` must say what it does not know. Coverage-derived unknowns (`coverage:<surface>`) and
caller-declared ones (`verdict:unrecognized`) land in the same `unknownInputs` array, so "I did not know" is a
field with a denominator, not a comment.
The gate is the first producer, not the only intended one. `src/gate-decision.ts` translates the existing
behaviour (mode/denyOn → threshold, unknown verdict → fail-closed) and the equivalence
`blocked === (decision.action === 'deny')` is pinned over the full mode × denyOn × verdict matrix — the legacy
function is total over exactly those three inputs, so a divergence introduced later fails that test instead of
shipping silently. Executed behaviour stays on the legacy function until 0.6, per the migration plan (S2-03).
A gate decision is always `report`, never `allow`, and that is the honest answer rather than a gap:
`deps_transitive` and `intel_registry` are `unsupported` at the install boundary (no transitive-dependency radar,
no registry reconciliation), so `scope-not-fully-covered` names the faces in the answer itself.

**`effectiveConfig` (0.5.12): the config is not a flat list of switches.** Several keys only mean something when
another key is on — `honeypot.enabled: true` with `runtimeGuard: off` is a no-op, `denyOn: suspicious` with
`mode: report` is a threshold nothing consults, `confirmBlockFamily3: block` with `confirmBlock: off` still blocks
(the family override is explicit and outranks the master switch — written down here precisely because it is
surprising). Rather than document that per key, `src/config-view.ts` derives it: `effectiveConfigView(cfg)` flattens
the effective (tier-expanded) config to leaves, keeps only the **changed** ones, and gives each a
`active`/`inert`/`partial` status plus the dominating key and one sentence. `status.json` carries it; nothing in
the UI renders it as a score, because "配置健康度 78 分" is exactly the kind of number this codebase refuses to
invent. The first thing it found was `paranoid`'s own `denyOn: suspicious` sitting inert (the preset deliberately
does not turn `deny` on) — which is now a documented row of the four-posture table in the README instead of a
silent expectation.

**Why an alarm became a row (0.5.3).** `esm-guard-coverage` was the first semantic object to absorb a
detection-site alarm rather than the other way round. The alarm existed because there was nowhere else to put
the fact "this plugin's fs/net/spawn calls are invisible to T2"; that fact is a statement about *coverage of a
subject*, which is exactly what `CoverageEntry` is. Moving it there deleted a store (`known-boundaries.json`
persisted per-plugin dedupe state), a session map, a boot-time summary timer and the emission sites — about
160 lines of machinery whose only job was to stop an alarm from repeating. Its two registry rows stay on
purpose: the registry is also the record of what a code *meant*, and the 0.4.2 equivalence fixture still has to
be expressible. The coverage panel repeats itself
every poll by design and nobody minds, because a state table is not a notification. The distinction that
generalises: **an alarm needs dedupe because it is an event; a row must not have dedupe, or it would be a lie
about the current state.**

## 7. Plugin body and distribution

- Entry `src/index.ts`: name/inject/Config/apply, no default export.
- Config: schemastery schema (`src/config.ts`); all fields in the README Config table.
- Tools: `scan_plugin` (deterministic static scan; verdict comes only from the static layer).
- Guards: `internal/plugin` auto-scan + requireAudit gate; `tools/execute` interception.
- Guard contract dependency (checked on 0.2.2-rc.1, 0.5.23; re-checked on 0.2.2-rc.4, 0.5.28): both hooks
  hang off surfaces that stay structurally stable — `internal/plugin` is the cordis plugin lifecycle event
  (still consumed by `dsh-typert-loader` and the inspector), and `tools/execute` is the *single*
  around-dispatch waterfall: 0.2.2's `dsh-tool-executor-native` / `-ptc` split dispatches through
  `ToolExecutionPipeline`, so splitting the executor does not create a dispatch path vet cannot see.
  `tools/ptc-dispatch-log` was removed in 0.2.2; vet never listened to it. This is why an executor
  refactor is a *checked* risk rather than an assumed-safe one. rc.4 also widened `ToolGuard`'s return
  type (`string | ToolGuardDenial | undefined`) — additive, and vet registers no `ToolGuard`.
- Official catalog (0.3.5): the seed (`guards/official-catalog-seed.ts`) is the offline name truth; the
  registry scope search is the online one. Both are exercised by `test/dsh-compat-live.test.ts`, which
  compares the *installed* `@deepseek-ai/*` family against the seed — a DSH upgrade that splits out a new
  package fails the suite until the seed is regenerated. Regeneration (`scripts/gen-official-catalog-seed.mjs`)
  unions names (never shrinks) and carries the `版本注记` block over verbatim (0.5.28: it used to overwrite
  the whole header, deleting the previous release's notes).
- Update notice (0.4.1): `guard/update-check.ts` (host-DSH detection, 24 h-throttled registry
  read, persisted throttle state) + `guard/dsh-compat.ts` (zero-dependency semver subset);
  surfaced through `status.json` → `update` and the shield's *Version & Compatibility* card.
- Shield: browser half (`conversation.session.header.actions`), polls /vet/status.json, one-click runtimeGuard
  config write (guard flips immediately via toggle hook and persists to the profile patch — since the
  2026-08-26 incident fix it no longer waits for a DSH restart; tier-preset expansion keys apply on reload).
- Distribution: `cordis.patch.yml` mount patch (insert semantics); `files` ships lib/ + docs + patch.
- Resource resolution: package-internal paths (AUDIT_PROTOCOL.md, scanner-bin entry, T1 sidecar, SELF_ROOT)
  are located by `src/pkg-root.ts` — `resolvePkgRoot` (upward package.json search) + `resolveVetFile`
  (candidate existence: lib/ → root → src/), form-agnostic to bundle vs per-file layout (0.1.16 C1
  companion: the fixed two-level `..` locators broke under `lib/index.bundle.js` main — ENOENT on restart).

## 8. Known boundaries (honest list)

- Static scanning is a "speed bump + forensics layer", not a security boundary.
- Indirect references (alias functions, computed access, globalThis.process, indirect eval) yield only info or
  zero findings.
- Runtime-constructed payloads (base64 strings, hex assembly, self-modifying code) can bypass the AST rules;
  **0.1.13 (N2) partially closes the statically-decodable subset** — base64/hex/charCode/constant-concat
  literals are decoded and re-fed into R13/R7/R11 (hits carry `decodedFrom`); payloads assembled from
  runtime data (network/env/args, self-modifying code) remain opaque to the static layer, but N1 surfaces them
  at runtime as hidden capabilities when a sensitive operation executes without any static declaration.
- Runtime-constructed payloads that stay opaque AND a plugin whose behavior never triggers sensitive ops →
  invisible to both layers (documented boundary).
- Non-source files (.jsx/.tsx/.vue/binaries/wasm/shell scripts) are not in the scan surface.
- **N4 canary (0.1.14) honest boundaries**: canary detection only confirms exfiltration of honeypot
  material — non-honeypot secrets (real user credentials) have no watermark and are out of scope · canary
  sharding/reassembly across multiple requests is deliberately not countered (detection-arms-race spiral,
  documented) · matches run on application-layer text (URL/body/spawn) — exfiltration via native binaries,
  process memory or physical side channels is invisible · canary matching only helps while canaries are
  active and the honeypot files exist (idempotent lures keep their canary).
- **N3 ledger (0.1.14) honest boundaries**: cross-session/ultra-slow exfiltration (sensitive read and
  outbound write not in the same plugin lifetime) is not covered — the ledger compares lifecycle counters
  only · native-binary internals are invisible (system-layer monitoring out of scope) · fd-level reads
  (fs.read(fd)) and fetch bodies are not byte-counted (the request write/end channel is) · per-plugin
  attribution is best-effort (mis-attributed ops land in no bucket and are ignored, never the wrong bucket).
- **N7 block (0.1.14) honest boundaries**: interception is process-memory and in-process — a restarted host
  re-evaluates the plugin, and ops not routed through the wrapped module properties (worker_threads realms,
  native addons, direct `require.cache` swaps) bypass interception (recorded boundary; the integrity canary
  + N3 signatures still alarm those paths) · family 2's overwrite guard depends on target existence at call
  time (TOCTOU-window edge, acceptable: the write still lands before any re-check) · family 1 blocks only
  after the first confirmation — the first destructive batch may already have landed (documented; canary hits
  and integrity writes are immediate) · per-family 3/4 `block` overrides shift false-positive risk onto the
  user by explicit configuration, never by default · unattributed plugin code (host/user origin) is never
  blocked by design — a malicious payload running under the host's own identity is out of scope (attribution
  is best-effort).
- **N6 version diff (0.1.15) honest boundaries**: the diff compares *declared* manifests only — a poisoned
  upgrade that hides its new capability behind runtime construction or third-party imports stays invisible to
  the manifest diff (N1's hidden-capability alarm + N2 decoding still cover those at runtime; a new
  third-party import is flagged as "capability unknown" rather than silently ignored) · "previous version" is
  the last *locally recorded* version (by recordedAt) — history only exists if the prior version was actually
  scanned here (first install of a package at an already-new version is a cold start and only records; the
  `vet_diff` tool shows what local history exists) · the store is a single local JSON file — concurrent
  writers share a last-write-wins save (load-modify-save is not mutex-protected; plugin loads are low-rate,
  accepted) · same-version reinstall is not diffed by design (same-version content tampering is covered by
  the content-baseline hash check, not N6).
- **`Decision` has one producer (0.5.11)**: the install gate. N7 and `tools/execute` still hand
  `action: 'deny'` to `buildReceipt` as a literal, because a denial there is decided by `confirm-block` state and
  a confirmed signature list, not by assessments plus coverage; deriving it from a `Decision` is 0.6 work. The
  gate's `blocked` also still comes from the legacy `decideDenyBlock` — the decision rides alongside and the two
  are proven equal on the legacy function's whole input domain (mode × denyOn × verdict), so a later divergence
  fails that test rather than shipping silently, but this release does not *execute* the decision.
- **`unknownInputs` is a statement about inputs, not a severity.** It says "I decided without knowing X"; it does
  not say the subject is dangerous. A `report` with three unknowns and a `report` with none look the same in
  `action`, and that is intentional: the difference is one field away (`unknownInputs`, plus
  `unknown-inputs-present` in `reasonCodes`), not hidden behind a different word.
- **N5 dynamic-string provenance (R15, 0.1.15) honest boundaries**: R15 only inspects the *sink call site*
  argument — a dynamic target built through an alias/helper the rule does not recognize, or reached via ESM
  named imports / worker_threads realms, is not flagged (N1 hidden-capability still alarms the runtime event) ·
  `http(s).request/get` with an unresolved plain identifier is deliberately not flagged (ambiguous with the
  options-object form — noise beats signal there) · info-level by design (v2): many legitimate plugins build
  URLs dynamically, so R15 never escalates on its own — it is the static-side context note for runtime
  signals (N1 red is the escalation) · target resolution is single-file lexical (no cross-module constant
  propagation), so a literal built from another module is treated as dynamic (flagged at info).

- T1/T2 can't catch worker_threads' independent realms, native plugins, process.binding, or low-traffic slow
  exfiltration. N1's mitigation here is honest exposure: the static layer cannot see those realms, so the first
  sensitive action from them triggers `n1-hidden` — it reports the blind spot rather than curing it (root cure
  belongs to OS-level monitoring, out of scope).
- T2 doesn't cover ESM named-import snapshots (Node interop snapshot; verified). 0.1.16 (C2) made the
  blind spot explicit as a yellow `esm-guard-coverage` alarm; 0.5.3 re-expressed the same fact where it
  belongs — a `partial` row on the affected runtime surfaces of *that subject* (`esm-named-import:<modules>`,
  `acknowledged: true` only for official content anchors). The runtime defense left is T1 sentinel + audit
  protocol; the alarm is gone, the fact is not.
- **0.5.0 TOCTOU check honest boundaries**: for non-official packages the guard captures a content snapshot
  before scanning and recomputes it before returning. This is *detection*, not prevention — the loader's import
  happens after the guard returns, so bytes changed after that point are invisible. What it does cover is the
  window that made the old report misleading: content replaced between "we scanned A" and "we load B". Capture
  is bounded (1000 files / 50 MB / 10 s) and packages over budget report `complete: false`.
- **Coverage aggregation (0.5.3)**: `VetStatus` keeps one nine-row set per subject (LRU, 64 subjects, 24 h shelf
  life); `status.json` carries the **worst row per surface across subjects**, tagged with the subject it came
  from. There is no majority vote and no averaging — one package with an unread file tree means `file_tree` is
  not `covered` for the installation. A subject that never reported a surface contributes `unknown`, which
  outranks `excluded`/`unsupported` and is outranked by `partial`/`failed`.
- **`intel_registry` is `unknown`** in this release: registry reconciliation is asynchronous and only runs for
  official packages, so the end of a scan has no verdict to report. (At the install gate the row is
  `unsupported` instead — the gate has no registry reconciliation at all, and "we did not learn" would suggest it
  could have.)
- **Surfaces the ESM blind spot cannot blame**: `vm` / `worker_threads` are in the scanner's ESM-blind set, but
  no runtime surface covers them — the nine surfaces have no "dynamic code evaluation" row. Those imports are
  deliberately *not* counted against fs/net/spawn (that would be a different lie), so the ESM blind spot for
  them is only visible in the N1 manifest. A hook that is merely missing (not stripped) leaves its surface
  `unknown`, and an ESM row is never attached to it: `partial` must not talk over "we never looked".
- `internal/plugin` auto-scan only collects ≤6 levels deep, non-hidden sources (deep sources silently
  unscanned).
- /vet/status.json has no auth (the shield's polling needs anonymous GET); when dsh web binds to a
  non-loopback address, LAN clients can read scan conclusions — keep loopback binding if you care.
- **0.1.16 hardening honest boundaries**: C1's closure privacy holds for the *published* bundle — the per-file
  `lib/**` used by tests is developer-only and not shipped · C3's store self-check (M7) compares against
  in-process write hashes: it only arms after this process has written the store once, so a rewrite made while
  DSH was down is invisible (no cross-restart digest is persisted), and a *second vet instance* writing the same
  store used to be reported as tamper — since 0.3.15 it is attributed instead (another vet process → info
  `vet-store-foreign-write`; no stamp / own pid → yellow `vet-store-tamper`), the stamp being attribution rather
  than authentication · C4 treats `Error.stackTraceLimit < 2` or a replaced
  `prepareStackTrace` as tampered — a host framework that legitimately changes them *after* vet loads would
  trip `attribution-tampered` (snapshot is taken at vet load; report as integration note) · M9's cmdline check
  is Linux-only (`/proc`); other platforms keep the old kill-on-alive behavior.
