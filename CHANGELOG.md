# Changelog

All notable changes are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [0.5.40] - 2026-12-13

### Fixed — issue #6: load-time vs `scan_plugin` verdict divergence; IPC worker exits

Three fixes for the report against `@deepseek-ai/dsh-host-directory-picker-native`:

- R3 no longer flags `process.exit` inside `process.on/once('disconnect', ...)` as critical.
  `disconnect` only fires in an IPC child process, so the handler cannot kill the host. A file that
  registers a disconnect handler is recognised as a child-worker entry: its `process.send` /
  `process.disconnect` are capability-touch surfaces (`info`), not host-escape channels.
- Official packages keep `targetKind: 'plugin'` after a baseline `match` (previously flipped to
  `generic`). Trust is expressed by `officialFamily`/fold scope, not by changing identity — the load
  path (always plugin) and the tool path now judge the same bytes under the same rules. First-seen
  artifact-only folding is unchanged.
- A failed dismiss/restore in the panel is no longer silent: non-2xx or `ok:false` shows the server
  `note` / HTTP status in the alarm timeline.
- Registry tarball verification (and its test fixtures) resolves Windows' built-in bsdtar on win32
  instead of PATH `tar`. Git Bash's GNU tar treats `C:\...` arguments as a remote host, which made
  every tar-based registry reconciliation fail when `tar` resolved to msys GNU tar.

Engine `static-v38`.

## [0.5.39] - 2026-12-13

### Fixed — Windows shield panel CPU was a hard-coded 0

`readHostMetrics` only sampled CPU on Linux (`/proc/<pid>/stat`) and macOS (`ps` TIME). On `win32`
`cpuPct` stayed at its initial `0`, so the shield's CPU ring read a permanent "0%" — while
`childCount`/`fdCount`/disk-I/O correctly fall back to `—`. The win32 branch now diffs Node's
built-in `process.cpuUsage()` (user+system µs) between polls: synchronous, zero spawn, same
host-process semantics as the other platforms. The first sample still reads `0` by design (a diff
needs two points). `childCount`/`fdCount`/disk-I/O remain `—` on Windows (no low-cost data source),
exactly as the platform matrix says.

### Fixed — panel writes work in the DSH desktop app (`dsh-app://`)

The desktop app serves the shield page from a custom protocol whose `fetch` carries no `Origin`, so
every write (dismiss/restore, guard toggle, tier switch) returned 403 while GET polling kept
working. All three panel writes now send an `x-vet-panel: 1` marker; the server accepts an
Origin-less write only with that marker, and SECURITY.md records why the marker is not a credential.

## [0.5.38] - 2026-12-13

### Fixed — full-audit hardening batch (engine static-v37)

A comprehensive audit (security, logic, dead code, doc drift) produced nine verified findings; this release
closes them. Headline: the 0.5.37 full-file official fold also reached **first-seen** packages, whose
baseline is their own hash — a forged `@deepseek-ai/*` name could scan `clean` on first sight and pass deny
mode. First-seen now folds artifacts only (`officialFoldScope='artifacts'`); authored source stays strict
until a `match` or registry verification establishes the bytes, `suspected` records never fold (the
`scan_plugin` face also gains the suspected check its auto-scan twin already had), deny exemption is
`match`-only, and first-seen registry verification now runs in deny mode too.

Also fixed: oversized/unreadable files no longer produce a clean verdict in deny/gate decisions (R8
coverage gaps fail closed); `cliFiles` matches by package-root absolute path, so a decoy `bin` with a
shared basename cannot downgrade a real payload (and entry-reachable files leave the CLI set); `.tsx`/`.jsx`/
`.mts`/`.cts` enter the scan surface instead of vanishing silently; an unreadable manifest takes the strict
`plugin` lane instead of `generic`, and unparseable `package.json` earns an R12 `high`; scan-cache writes
are `wx`+rename with directory ownership checks and reports must now be verdict/score-consistent to be
served; `new net.Socket().connect()`/`.end(chunk)` are observed (connect-only exfiltration was silent) and
an unready first write no longer burns the one-shot alarm; same-version capability mutations are detected
by digest and no longer overwrite the diff baseline (store saves merge across processes and failures are
audible); R7 evidence masks matched secrets; R17 `!!js` caps no longer truncate the judged text (overflow
past 512 expressions is an explicit finding); OSV responses are size-capped. Dead exports removed, stale
engine-version references in docs/site/comments corrected, and the two protocol copies gain a field-parity
test. Engine `static-v37`.

## [0.5.37] - 2026-12-13

### Changed — an official package's decisive findings fold whatever file they sit in

The official-family fold (`request.officialFamily`) only reached build output, so one body of code got two
verdicts depending on which copy a package shipped. DSH 0.3.0's `dsh-exec-host` is the clean example: its
daemon entry ends with `process.exit`, so `lib/daemon-entry.js` folded to `info` while the same source under
`src/daemon-entry.ts` stayed `critical` — an official package red-flagged for its own published layout. The
same shape hit `dsh-exec-host-ssh` (`process.getBuiltinModule`) and `libreoffice-kit-linux-x64-glibc`.

The fold is now independent of file kind: for an official catalog member whose bytes are trusted, every
`critical`/`high` finding becomes `info` (marked `（官方包降噪）`), and the artifact prefixes turn into a
location note — `lib/` files keep `构建产物`, everything else says `官方包`. The scanner answers "what can
this code do"; whether a package is official belongs to the hash/registry layer, and the two must not
contradict each other inside one package. Third-party packages keep full severity, and an undeclared byte
mismatch still scans strictly. Engine `static-v36`.

Verified: the three packages above now scan `clean` as official family, and the full suite (1772 tests, one
Windows-only skip) still passes.

## [0.5.36] - 2026-12-13

### Changed — adapted to DSH 0.3.0-rc.1

DSH 0.3.0-rc.1 refuses a bundle whose declared DSH requirements reject the running version, and vet declared
nothing above `0.2.2-rc.1`. The whole bundle came back as `incompatible-version` and none of it loaded — no
guard, no tools, no shield. `dshCompat.tested` and the three DSH peer ranges now include `^0.3.0-rc.1`,
`devDependencies` moved to the same family (cordis 4.1.0 → 4.2.0), and `@deepseek-ai/dsh-invariants` left
`peerDependencies`: 0.3.0 no longer ships it (registry latest is 0.2.0-rc.2), vet only mirrors the type locally
and imports nothing from it, and keeping the range made every 0.3.x install report an unmet peer.

No source change was needed. `tools/execute` still fires — its `exec` parameter is now typed
`ToolDispatchExecution`, the same execution with a replaceable signal, and vet reads only `exec.name`. The
`conversation.session.header.actions` slot is still a session-scoped list whose owner props carry `t`, which
is all the shield reads; `webServer.register({ kind: 'prefix', path, handler })` is unchanged.

The official catalog seed was regenerated from the 0.3.0-rc.1 family: 395 → 452 names (+57, none removed).
The splits that would otherwise be yellow-flagged as impostors are the exec-host family, `session-store` /
`session-data`, `tool-registry-native` / `tool-registry-ptc`, `tool-document`, `timeline`,
`read-aloud` / `text-to-speech`, `device-hub` and `upstream-skills`.

Verified on 0.3.0-rc.1 (Node 24.24.0): typecheck, 1771 tests with 1 skip (the Windows-only r18 case), and the
self-scan gate on the 0.5.36 pin.

## [0.5.35] - 2026-11-20

### Changed — the "whole-package exfiltration" red now needs a real amount

The N3 ledger upgraded "read secrets, then wrote something of a similar order" to red. The ratio band was
`[0.4, 3.0]` and the write floor was the same 512 B as the read floor, so a 2 KB credential read followed by
17 × 50 B of telemetry over 24 hours (850 B, ratio 0.415) lit the shield red and kept it there. Real
exfiltration sends the file, so the ratio is close to 1 and the volume is at least the file's size.

Red now requires **≥ 1 KB written** (`exfilMinWriteBytes`, new option) **and ratio ≥ 0.8**; the upper bound
stays at 3.0 so ordinary large uploads are still not flagged. The yellow read→write observation is unchanged.

### Documented — the trust model's deliberate edges

`SECURITY.md` now states the three decisions taken on 2026-11-20: first-seen official packages keep their
noise reduction (the next load's hash comparison is what exposes an impostor), the official catalog file stays
a plain writable file (same-user processes already trust each other), and `requireAudit` keeps skipping
`@deepseek-ai/` names (the hash baseline is the backstop).

## [0.5.34] - 2026-11-20

### Fixed — three observation holes and one dishonest status

- **`exec('cat ~/.ssh/id_rsa')` produced nothing.** The spawn rule only looked at sensitive
  paths when the command contained a *destructive* verb (`rm`, `dd`, `shred`…) or a shell
  redirect. The same read through `fs.readFileSync` is a yellow, so the subprocess path was a
  free way to touch credentials. Reader tools and interpreters (`cat`, `head`, `base64`, `tar`,
  `scp`, `curl`, `node`, `python`, `sh`…) now combine with a sensitive path into a yellow
  `spawn` alarm ("子进程读取敏感路径"); a command without a sensitive path stays silent.
- **HTTP/2 bodies were invisible.** `session.request()` returns the stream that carries the
  bytes, but the hooks only sat on `http2.connect`, so `session.request().write(secret)` gave
  no ledger bytes and no canary match. `http2.connect` now wraps the session's `request` to
  attach the write counter and canary scanner to the returned stream.
- **Worker threads' children were not counted.** `/proc/<pid>/task/<pid>/children` is
  per-thread; a fork bomb spawned inside a `worker_threads` worker was invisible to the T1
  sentinel. The sample now unions the `children` files of every thread.

### Fixed — `preload_scan` reported "enforced" no matter what

The posture input was `lastScan === undefined ? undefined : true` — in production it can only
be `true` or `undefined`, so a scanner that kept crashing still showed the surface as working.
An active `scan-fail` alarm now makes it `false`.

## [0.5.33] - 2026-11-20

### Fixed — two holes in network observation, and the noise between them

- **`new net.Socket()` was completely unobserved.** Every hook lived on the module factories
  (`net.connect/createConnection/request/get`), so a plugin could do
  `new Socket(); s.connect(port, host); s.write(secret)` and get no `net-egress` alarm, no
  ledger bytes and no canary match. `net.Socket.prototype.write` is now hooked once: the first
  write on a socket that no wrapper owns emits the connection observation (host:port from
  `remoteAddress/remotePort`), feeds the ledger and runs the canary scan. Sockets belonging to
  an HTTP request carry `_httpMessage` and are skipped (the HTTP wrapper already counts them);
  sockets created through `net.connect()` have their own `write` and shadow the prototype, so
  nothing is counted twice.
- **One HTTP request was observed twice.** `http.request` internally calls the module's
  `net.createConnection`, so both wrappers reported: a 4096-byte POST recorded 8286 bytes
  (body plus the whole wire) and produced two `net-egress` alarms with different targets
  (`host/path?x=1` and `host/`). The `net` wrapper now defers to the HTTP wrapper when the
  nearest frames are Node's own `_http_agent`/`_http_client`/`tls` internals — plugin frames in
  a callback are still observed normally.

### Fixed — two cost paths the caller controls

- `isSensitivePath` charged `segments × config` per call on paths up to 64 KB: a 40 KB path
  cost 14.3 ms and the kernel answers it with `ENAMETOOLONG` for free, so a plugin could occupy
  the host event loop in a loop. Only the first and last 64 segments are examined now (sensitive
  names live at one end or the other), which bounds the cost without narrowing the judgement.
- `attachCanaryScanner` decoded the whole chunk before applying its 64 KB window: one 256 MB
  `write` cost 151 ms and an extra 256 MB (`String(buffer)`), and a GB-sized chunk OOMs the
  host. Buffers are now sliced to the window before decoding.

## [0.5.32] - 2026-11-19

### Fixed — complexity the input controls

- **R3 walked the whole file once per destructured member.** `const { exit } = process` style
  bindings are checked by name, and the implementation did a full AST traversal for *each*
  name: k names cost k passes. 8000 members in a 199 KB file took 42 s, past the 15 s scan
  budget, so the package produced `scan-fail` instead of a verdict. One pass now buckets
  identifier hits by name; the per-hit judgement is unchanged.
- **R9's disjointness check compared every branch pair** while the work budget counted only
  body characters. 40 000 two-character branches (80 KB) fit the budget and took 14.4 s.
  Comparisons are now charged to the budget (`b·(b−1)/2`), branch count is capped at 512, and
  over-budget means "cannot prove disjoint" — the conservative side, which reports.
- **The cache key materialised every file's contents first.** `request.files.map(...)`
  produced the array before `cacheKey` was even called, so 560 × 8 MB files sat in memory at
  once (4.8 GB RSS) and that read happened outside the scan budget. `cacheKey` now takes an
  `Iterable`; the engine feeds it a generator, so contents are hashed and dropped one at a
  time.

Engine `static-v35` (cache invalidates).

### Fixed — a record that disproves official status no longer gets official treatment

`suspected` means the registry comparison already established that local bytes differ from
the published tarball. Such a record still received `officialDenyExempt` and the
`officialFamily` artifact folding — i.e. "we checked and it does not match, but treat it as
official anyway". Both now require `!suspected`; a suspected official-named package gets the
same deny path and artifact grading as any third-party package, on top of the existing
`official-match-suspected` yellow.

### Fixed — a hash it could not compute is no longer reported as "ok"

`checkThirdPartyBaseline` returned `ok` when `computePackageHash` returned `null` (over 50 MB,
over 1000 files, or over 10 s) — silently turning P7 off for exactly the packages where it
could not run. It now returns `unverifiable` and the loader records one `info` row
(`p7-unverifiable:<name>`): loading is not blocked, but the panel shows that no
"same bytes as last time" evidence was obtained.

## [0.5.31] - 2026-11-19

### Fixed — a package can no longer lower its own verdict by declaring things

Two downgrades in the scanner keyed off what the *package itself* claims:

- `bin`/`scripts` entries lowered R2/R3/R9 severity to the "CLI script" band. A plugin whose
  entry is `index.js` could add `"bin": {"x": "index.js"}` and turn an R3 `critical`
  (`process.exit`, constructor-chain escape) into `info`, taking the verdict from `critical`
  to `clean` with one line of manifest. Module entries (`main`/`module`/`exports`) are now
  tracked separately from `bin`, and for `targetKind: 'plugin'` a declared module entry is
  never treated as a CLI script. (`generic` packages and DSH's own CLI packages keep the old
  semantics.)
- Files under a `test/`-looking path were folded to `info`. That check only exempted the
  *declared entry itself*, so a payload at `test/payload.js` imported by the entry was still
  "a test file" — `process.exit`, `curl|sh`, `exec` all downgraded, package `clean`. The
  engine now walks relative `import`/`require`/`import()` specifiers from the declared
  entries (bounded: 500 files, 8 MB each) and adds everything reachable to the "product code"
  set. Paths are not evidence of reachability; the import graph is. Deliberately
  one-directional: the reachable set can only *remove* downgrades.

Engine `static-v34` (cache invalidates).

### Fixed — capacity pruning no longer throws away upgrade baselines

`pruneCapabilities` kept the newest 1000 records globally. Records are keyed
`<name>@<version>`, so one busy scan of unrelated packages could evict a package's only
record — after which its next upgrade diff had no `prev` and degraded to a cold start
(`from: null`, no alarm), including the `hasNetwork` + credential-path case that is a red
when the baseline is there. Pruning now keeps the newest record of every package as
non-evictable, evicts *older versions* first (oldest first), and only drops whole packages
when the cap is exceeded by package count alone.

### Compatibility — DSH `0.2.2-rc.5`

Re-verified against 0.2.2-rc.5: devDependencies re-pinned to the rc.5 family (exact peer
ranges force the whole family to move together), typecheck and the full suite green, the
official-catalog seed still covers every installed `@deepseek-ai/*` package (337 on this
machine, all already in the 395-name seed), and the `tools/execute` / client slot contracts
unchanged. Re-scanning `dsh-plugin-manager`, `dsh-host-webserver` and `dsh-tools` with the new
engine is `clean` — rc.5 introduces no new capability shapes vet needs to know.

## [0.5.30] - 2026-11-18

### Fixed — a full review round, and the eight things it found

Every item below was reproduced before it was fixed; the reproductions are the new tests in
`test/round23-review-fixes.test.ts` and in the scanner's own rule tests.

**The scanner could be turned off by its input.** A 36-byte string literal
(`"169.254.169.254` + `a`×20 + `!"`) drove R13's endpoint-shape regex into exponential
backtracking — 26 s of CPU, past the 15 s scan budget, so the package got `scan-fail` instead
of a verdict. R14/R20 had the same shape (`curl[^\n|]*\|` is quadratic on a line full of
`curl` tokens: 27 s for a 256 KB script). Two more inputs were worse: a ~2000-deep expression
chain made the recursive AST walk throw `RangeError`, and because that throw happens *before*
the rules run, every rule for that file was skipped and the package still read `clean`; a
250 000-argument `String.fromCharCode(...)` did the same. All four are now bounded — the
endpoint check is linear, the two regexes use bounded quantifiers behind a cheap `includes('|')`
gate, the walk uses an explicit stack, and the decoder caps its argument count.

**Verdict-level rule gaps.** R11 did not recognise `require('fs').promises.rm('/etc/passwd')`
(the callee's base is a property chain, not an identifier), so the destructive op never reached
the verdict. R12 reported "no package entry" for the legal `"exports": ["./index.mjs"]` and
`"exports": {"import": "./index.mjs"}` forms — a false positive at medium. Skipping files for
budget left one R8 marker for the *current* file and dropped the rest silently, so the host's
`skippedFiles` count always read 1.

**Two runtime defects with the same root cause — one coordinate system.** ESM stack frames are
percent-encoded (`file:///tmp/dir%20with%20space/mod.mjs`), and attribution sliced the `file://`
prefix without decoding; a plugin installed under a path with a space or a non-ASCII name got
`hint = undefined`, which switches off N7 family 1/2 blocking entirely — deleting a credential
file then produced only an unattributed alarm. Separately, the credential block compared the raw
argument against an absolute credential list, so `chdir(home)` plus `.ssh/id_rsa` was the same
destruction spelled differently and was not blocked at all. Attribution now resolves frames with
`fileURLToPath`, and every path predicate in the block/classification layer resolves relative
paths against the call-time cwd — exactly what the kernel does.

**Data loss and a crash on the status path.** `reconstructVetOnly` parsed the patch file with the
default YAML schema, which rejects `!!js`; on failure it *rebuilt* the file from the entries it
had, i.e. none — the user's webserver entry, `insert` list and other plugin entries were deleted
and the note said "repaired". It now refuses to write a file it cannot parse (multi-document
files already did). A `null` value in the dismissed-alerts store reached `prune`'s `sort` and
threw `TypeError` out of the HTTP `end` listener, taking the whole DSH process down; shapes are
now guarded. And a FIFO planted at `cordis.patch.yml` (or any store file) blocked the event
loop forever — a single synchronous `readFileSync` on the 5-second status route. Reads now go
through one bounded helper (`fs-read.ts`: regular files only, size cap, no link following).

**The control plane trusted a header it should not have.** `sameOrigin` only compared `Origin`
to `Host`, both of which the caller supplies: after DNS rebinding, a page served from
`evil.example:3456` sends both as `evil.example:3456`, its TCP peer is genuinely 127.0.0.1, and
`POST /vet/runtime-guard` wrote `[]` over the guard config. Writes now additionally require the
`Host` header to name this machine (loopback, or an IP literal on a local interface). Accessing
the panel by hostname is consequently rejected for writes — use the IP; noted in SECURITY.md.

**Smaller.** Dismissing an id that matches no live alarm no longer writes it to the persistent
store (a stream of junk ids could evict real dismissals from the 200-entry LRU, and the junk was
invisible to both the panel and the API). The dismissal cache now reloads when the store's
mtime/size changes, so two DSH instances sharing `~/.dsh/vet` see each other's dismissals.
`pathArgValue` no longer copies a whole `Uint8Array` payload to read a 64 KB prefix, and a
string `fetch` body is scanned up to the same 4 MB limit as the streaming path.

## [0.5.29] - 2026-11-18

One yellow card survived the 0.2.2-rc.4 restart, and it was vet's own false positive. **Engine `static-v32`**
(judgments change, so cached reports are not comparable).

### Fixed — a liveness probe read as a kill

`R3` grades direct `process` members by kind: escape members are critical, side-effect members high, read-only
members info. `process.kill` sat in the side-effect set, and the rule never looked at the signal argument — so
`process.kill(pid, 0)`, the POSIX way to ask "is this process still alive?", was reported as a side-effect
capability at `high`, which is enough to make a package `suspicious`.

The hit that surfaced came from DSH's own `@deepseek-ai/dsh-plugin-manager` (`run-tree.ts`, the `treeAlive`
helper). Two details made it visible where its siblings stayed quiet: `dsh-atomic-write` and
`dsh-subprocess-local` use the same probe but ship only `lib/`, where the official-family artifact grading folds
`high` to `info`; `dsh-plugin-manager` also ships `src/`, and source is deliberately not folded. So the alarm was
really asking "does this package ship its source?" while claiming to be about behaviour.

- Signal `0` now reports as info ("liveness probe, no signal delivered"). Everything else keeps `high`: `kill(pid)`
  (defaults to SIGTERM), `kill(pid, signal)` (a variable could be anything), `kill(pid, 'SIGKILL')`, and the
  computed `process[...]` form. Judging the argument is the point — a rule that cannot tell a probe from a kill
  should stay on the side of reporting.
- The official-package advice no longer claims "usually comes from an upstream dependency, fixed by a DSH
  upgrade". This one came from the package's own source, and that sentence sent the reader looking in the wrong
  place.

## [0.5.28] - 2026-11-18

Verified against **DSH 0.2.2-rc.4** (the third rc since the last one vet was tested on). The host itself was never
broken — `dshCompat` already accepted `0.2.2-rc.*`, the live posture stayed 6/6 enforced — but three things that
had quietly stopped telling the truth are fixed here.

### Adapted — DSH 0.2.2-rc.4

- **The suite now runs on the version users run.** `devDependencies` moved from `0.2.2-rc.1` to `0.2.2-rc.4`, and
  `typecheck` plus the full suite (1,748 passing, one platform-skipped) is green on it. The rc.4 packages pin exact
  peers, so a partial bump is rejected by npm; the whole family moves together. One API change landed in between —
  `ToolGuard` may now return a `ToolGuardDenial` object instead of only a string — which is additive, and vet
  registers no tool guards.
- **Official catalog regenerated: 381 → 395 names (+14, none removed).** New in rc.4: the agent-team trio
  (`agent-team`, `client-ui-agent-team`, `tool-agent-team`), the CUA trio (`cua`, `cua-bundle`, `computer-use`),
  office (`office-kit`, `tool-office`), `dsh-error`, `mcp-manager`, `terminal-panel`, `util-ripgrep`,
  `deepseek-chat-import`, `client-ui-account-notifications`. Without the seed these read as name spoofing on first
  contact; `test/dsh-compat-live.test.ts` goes red until the seed catches up, which is how this was caught.
- **`@deepseek-ai/dsh-invariants` is gone from the 0.2.2 family**, so `ctx.invariants` is never injected and vet's
  package invariant is a no-op there. The peer was already marked optional; the code says so now instead of
  pretending it runs.

### Fixed — a yellow card that outlived its own refutation

`official-not-in-catalog` fires when an `@deepseek-ai/*` name is not in the catalog yet, then vet asks the registry
and adds the name when it checks out. It never removed the yellow card — it added an info line advising you to
dismiss it by hand. Every DSH upgrade produces a handful of these (four on the rc.1 → rc.4 upgrade); the user pays
for vet's own learning curve.

- `VetStatus.retract()` removes an alarm whose premise has been refuted, and clears the dismissal recorded against
  it — a retracted observation is not something to keep parked in "dismissed". It is distinct from `dismiss`, which
  stays the user's answer and keeps the record.
- Confirmation now retracts the yellow card and leaves the info line behind, saying which of the two happened.
  With nothing left to action, the shield returns to green on its own.

### Fixed — vet reported its own bookkeeping as suspicious

Writing the catalog overlay trips vet's own T2 file hook: `sensitive path write (open flags=wx):
~/.dsh/vet/official-catalog.json.tmp.<pid>`. That path only runs after a catalog refresh, which only runs when an
unknown official name appears — i.e. right after an upgrade. Every other vet store write (scan summaries,
dismissals, snapshots, archives) already ran inside `withVetSelfIo`; this one was missed.

### Fixed — the catalog generator deleted its own history

Regenerating the seed rebuilt the file header from a constant template, so the previous version's notes about
"which release added which packages" disappeared — the name list was unioned (never shrinks), the prose was not.
The generator now carries the notes block over verbatim and re-running it is a no-op on a current tree.

### Fixed — the projection cutover had no visible answer

`domainProjection` has defaulted to `active` since 0.5.18, but nothing on screen ever said so: the self-check
section rendered its projection block only when the mismatch count was non-zero, and `effectiveConfig` lists only
the keys you changed — a default-valued key is never among them. The source comment still claimed `shadow` was the
default, so the only way to answer "did the cutover actually happen?" was to read code whose comment was stale.

- The audit page now always shows the mode next to the difference count (`projection mode: active · 0 differences`),
  coloured by mode. The mode is a configuration fact, not a problem: it does not enter `selfCheckProblemCount`, and
  the red explanation still appears only when there are real differences.
- The `config.ts` comment now matches the schema default and records why all three modes compare (F18).

## [0.5.27] - 2026-11-05

Second pressure pass on the requirement gate, this time against DSH's own evaluator. **Engine `static-v31`**
(judgments change, so cached reports are not comparable).

- **x-ranges and `~>`.** `0.2.x` is the other common way to say "built for the previous release", and it was
  silently skipped. semver compiles x-ranges to exactly the partial-version bounds (`1.x` ≡ `1`, `1.2.x` ≡
  `1.2`), so they now reuse that code path; `~>` is accepted by semver as an alias of `~` and is treated the
  same way. A differential run over 1,745 ranges × 28 versions compared 19,936 evaluated cells against the
  semver copy DSH bundles, with zero disagreements.
- **A range is refused as a whole.** semver parses the entire range, so `>=0.2 || workspace:^` is `false`
  even though the first group matches. The evaluator now returns "unmet" as soon as any OR group is provably
  invalid, instead of short-circuiting on the first satisfied group. Groups it merely cannot evaluate (hyphen
  ranges) still produce no finding.
- **No false alarms.** A port of `dsh-app-boot::unmetRequirements` served as the reference over 4,000 generated
  manifests. Before this change its 184 disagreements were missed refusals; after it there are 49, all hyphen
  ranges (documented fail-open), and still zero cases where vet alarmed while DSH accepted.

## [0.5.26] - 2026-11-05

Pre-release self-check of 0.5.23–0.5.25: three defects in the new gate, all found before publishing. **Engine
`static-v30`** (judgments change, so cached reports are not comparable).

- **A false alarm.** Partial-version caret ranges were expanded with x-range bounds: `^1.2` became
  `>=1.2.0-0 <1.3.0-0`, although npm's caret locks the major (`<2.0.0-0`). A plugin declaring `^1.2` would have
  been told "the host will refuse this" on every 1.x host above 1.2. The committed differential table against
  `semver@7.8.6` — the copy DSH itself bundles — now pins `^1.2`, `^1`, `^0.0` and partial caret with a
  prerelease; a pre-release probe over the wider corpus compared 6,650 evaluated cells and found no remaining
  disagreements.
- **A false alarm with a cause.** When `engines.dsh` is present, `dsh-app-boot` returns before it ever reads
  `peerDependencies`; a non-string peer is then harmless. vet checked the peer anyway and reported "DSH throws".
  The peer checks (shape and version) now sit behind the same early return.
- **Fail-open where it could be exact.** `engines`/`peerDependencies` that are not objects make DSH throw
  (`objectOf$1`), and an empty range or a plainly invalid one makes `satisfies` return `false`, i.e. unmet:
  a dist-tag word (`latest`), a comma-separated list, or a `workspace:` peer other than the three exactly
  substituted forms (`workspace:^`, `workspace:~`, `workspace:*`). All of these were silent; they are now `high`.
  The check stays conservative on purpose: valid-but-unsupported forms (`1.x`, hyphen ranges) still produce no
  finding, and empty `||` groups are valid in semver (they mean `*`), so they are not flagged.
- **A structurally blind check.** The entry-over-test-path rule compares absolute paths; `vet-gate --package ./x`
  passes a relative root, so the sets never matched and the same bytes got the older, lower severity. The request
  builder now resolves the root before enumerating, and a regression test scans a relative package path.

## [0.5.25] - 2026-11-05

Follow-up to 0.5.24's requirement gate: **partial version ranges** (`>=0.2`, `<0.3`, `0.3`) are now evaluated
instead of skipped. **Engine `static-v29`** (the set of packages that can be judged grew, so cached reports are
not comparable).

The gate shipped able to compare three-part versions only; anything else fell into "cannot judge → no finding".
That is the right default, but it is the wrong coverage for this form: the only third-party DSH plugin installed
on the reporting machine declares `>=0.2.0-rc.2 <0.3`. The check meant to catch "built for the previous release"
was silently silent on the shape actual plugins write.

Partial versions compile the way semver does under `includePrerelease` — both bounds carry `-0` (`>=0.3` is
`>=0.3.0-0`, so `0.3.0-rc.1` is inside it; `<=0.3` is `<0.4.0-0`; `>0.3` is `>=0.4.0-0`). The differential
table now covers 75 version × range cells generated from `semver@7`, alongside the existing three-part table.
Everything this evaluator does not understand (`1.x`, `latest`) still produces no finding.

## [0.5.24] - 2026-11-05

DSH 0.2.2 adaptation, part two: the two checks the upgrade made worth having. **Engine `static-v28`** — R12
gained a requirement gate, and the "test/CI file" downgrade now yields to declared entry points. Both change
verdicts for some packages, so caches are invalidated (one full rescan per host upgrade, which is when you want
one anyway).

### Added — R12 now answers "will DSH even install this?"

`dsh-app-boot` evaluates plugin requirements before install/activation: `engines.dsh` decides alone, otherwise
every `@deepseek-ai/dsh-*` peer must match, and the comparison is `semver.satisfies(..., { includePrerelease })`.
That last detail matters. The official release tooling writes peers as **exact versions** — the 330 packages of
0.2.2-rc.1 declare 821 dsh peers, all `0.2.2-rc.1` — so "built for the previous release" is the most common
third-party shape, and on a new host those plugins are refused outright. vet used to report them `clean` and wait
for the crash.

R12 now reports, at `high`:

- `engines.dsh` that is not a string (DSH throws), is empty, or uses `workspace:` (workspace substitution applies
  to peers only — for `engines.dsh` it is treated as unmet);
- an `engines.dsh` range, or a dsh peer range, that does not admit the **running** host version.

The host version travels as `request.dshVersion` (detected once per process in `src/scanner/scan-request.ts`), and
it is part of the scanner cache key — otherwise a rescan after an upgrade would serve the previous host's verdict.
Range evaluation lives in `scanner-bin/rules/dsh-requirement.ts` with DSH's own `includePrerelease` semantics,
which is deliberately *not* the same as vet's `dsh-compat.ts`: `0.2.2-rc.1` satisfies `^0.2.1-rc.2` there and not
here, because one question is "will it load" and the other is "have I verified it". A differential table against
`semver@7` pins the evaluator, including the `<X.Y.Z-0` upper bound that keeps `0.3.0-rc.1` out of `^0.2.x`.
Unsupported forms (`1.x`, `latest`, `workspace:^` on a peer) produce **no finding** — "cannot judge" must never
become "will be refused".

### Changed — a declared entry is product code, even inside `test/`

The "test/CI file" downgrade was a path test (directories `test`/`tests`/`spec`/`specs`/`__tests__`/`.github`,
plus `*.test.*`/`*.spec.*`/`cov` patterns). A package whose `main` points into `test/` therefore had its real
entry point graded as test code: `process.exit` + `curl | sh` scored `suspicious` where the same bytes in `lib/`
score `critical`. Same family as the `scripts/` rule: a directory name is a naming convention, a manifest
declaration is semantics.

The engine now resolves `main`, `module`, `exports` (recursively, all conditions) and `bin` to absolute paths and
passes them as `entryFiles`; `isTestOnlyFile()` short-circuits for those files. R3, R13, R17 and R20 share the
helper, so non-entry test files keep their existing downgrade. (CLI entries still get R3's app-shaped downgrade —
that one is about process access being the product, not about the directory.)

### Verified

- 115 test files / 1729 passed (both modes); 20 new cases: requirement shapes, host-version match/mismatch,
  `workspace:` peers, unparsable ranges, the semver differential table, the cache-key regression (same package,
  same cache dir, two host versions), and entry detection via `main`/`exports`/`bin`.
- All 330 installed official packages were surveyed before shipping the gate: 0 would be flagged (their peers pin
  the host exactly), so the check adds no noise to the startup self-scan.

## [0.5.23] - 2026-11-05

DSH 0.2.2-rc.1 adaptation. **No engine change** — rule set and thresholds are untouched (`static-v27`, same as
0.5.20–0.5.22).

### Fixed — vet reported its own runtime as unknown

The host upgraded to 0.2.2-rc.1; `/vet/status.json` then read

```json
{"dshVersion": "0.2.2-rc.1", "testedRange": "… || ^0.2.1-rc.2", "compat": "out-of-range"}
```

and the panel turned that into its yellow 「超出已复验范围」 line. Neither side was wrong: the range is a claim
about what *this* build was verified against, edited by hand once per release, so the day DSH upgrades is the day
the claim goes stale. Two statements of the same fact existed, and nothing compared them.

**Re-verified on 0.2.2-rc.1** (devDependencies moved to `0.2.2-rc.1`, cordis `4.1.0`): typecheck (scanner / src /
client), 114 files / 1709 passed under both modes, and the two contracts vet actually depends on were inspected
rather than assumed:

- `tools/execute` is still the around-dispatch waterfall (`ToolDispatchExecution`), and the new
  `dsh-tool-executor-native` / `-ptc` split dispatches *through* `ToolExecutionPipeline` — the T2 hook still sees
  every call. (`tools/ptc-dispatch-log` was removed; vet never listened to it.)
- The client slot `conversation.session.header.actions` is still served by `dsh-cordis-client-runner` /
  `dsh-client-ui-conversation`, so the shield panel keeps mounting.

**Declared**: `dshCompat.tested` and the three dsh peers gained `^0.2.2-rc.1`. Peers needed their own update because
they answer to a different judge: DSH evaluates plugin requirements with `includePrerelease` (so `^0.2.1-rc.2`
already admitted 0.2.2-rc.1), while `npm install` judges peers with strict npm semantics, which does **not** admit
it — the same range string, two answers.

**Official catalog regenerated** — 356 → 381 names (+25, no removals). 0.2.2 split out packages vet had never
seen (`dsh-tool-executor-native/-ptc`, `dsh-official-bundles`, `dsh-fs-patch`, the forge and liveshare experimental
families, three recommendations packages, …). Until this regeneration the live panel carried a yellow
`official-not-in-catalog: @deepseek-ai/dsh-tool-executor-ptc` — an official package accused of impersonating
itself.

Note: `@deepseek-ai/dsh-invariants` has not shipped since 0.2.0-rc.2. The optional peer stays for older hosts and
`installInvariant` is already duck-typed, so on 0.2.x there is simply no invariant registry to register with —
recorded here so the silence is not mistaken for a passing assertion.

### Added — both claims now fail tests instead of waiting to be noticed

`test/dsh-compat-live.test.ts` resolves the DSH that is actually installed (PATH `dsh` → realpath, then global npm
root, then an explicit `VET_DSH_ROOT` override; skipped when none is found) and asserts:

1. that version is inside `dshCompat.tested`, and the next minor is **not** — the range is an upper bound, not
   "everything that comes later";
2. the three dsh peers accept it under strict npm semantics, the mode `npm install` uses;
3. every `@deepseek-ai/*` package installed in the host family appears in the official catalog seed, with the
   regeneration command in the failure message.

The value is the timing, not the assertions: they run in `npm test`, so a host upgrade turns the suite red on the
next run instead of producing a yellow panel line the user has to interpret.

## [0.5.22] - 2026-11-05

### Changed — three alarms that were not reporting a problem

User report, immediately after restarting the host: four red `宿主进程内存超限：4413 MB（阈值 4096 MB）` alarms,
three `R17 !!js 配置注入观测` warnings (`!!js ×13`), and three `R19 包名仿冒观测` warnings
(`@deepseek-ai/dsh-spill vs official:dsh-skill`). Sorting them took one line each — none of the three was about
anything the reader could act on.

**T1 evaluated the memory ceiling during the boot ramp.** A DSH host loads its bundle and builds the client
bundle in-process at startup, so RSS climbs to a startup-only peak and then falls back: 4413 MB during the ramp,
~2.1 GB once steady on the reporting machine, with the over-limit stretch lasting four samples (≈8 s). The
absolute ceiling was applied to the very first sample, so every restart produced a red alarm for the boot
waveform. Two gates now sit in front of it:

- `runtimeWarmupMs` (default `180000`): no T1 alarm (RSS / child-process / fd) while the sentinel is still inside
  its warm-up. Sampling and the `prev` sample keep advancing, so judgement resumes on the first tick after the
  window — a host that is *still* over the ceiling then still reports.
- `runtimeMemSustainMs` (default `30000`): the memory ceiling now requires a **continuous** breach, not a single
  sample. The message names the sustain window, so the reading is not mistaken for a momentary spike.
- Both accept `0` (disable) and are appended to the sidecar argv as slots 7/8 — appended, not inserted, so an
  already-running sidecar keeps working with its own defaults until the next restart.

**R17 was elevating the presence observation.** Tier elevation (hardened/paranoid) turns R17/R18/R19 info
observations into yellow alarms. For R17 that included `配置含 !!js 表达式（…）` — the finding that says "this
config contains `!!js`" and nothing else: no verb, no target, no judgement. The official DSH bundle uses `!!js`
legitimately (13 occurrences on the reporting machine), so the alarm fired on the host using its own documented
capability; the only action it suggests is turning that feature off. The presence line is now excluded from
elevation; verb-bearing observations (`child_process`, `require(危险模块)`, `exec(`, …) still elevate.

**R19 was comparing names an attacker cannot publish.** `runTyposquat` stripped the scope before comparing, so
`@deepseek-ai/dsh-spill` (a real official package — this machine has `dsh-spill`, `dsh-spill-local` and
`dsh-spill-policy` installed) matched `dsh-skill` at edit distance 1 and was reported as a suspected typosquat.
The scope is npm's publication-permission boundary: nothing but the vendor can publish under `@deepseek-ai/`, so
a candidate in that scope is never a typosquat. Candidates in the official scope are skipped; unscoped
`dsh-spill` and lookalike scopes (`@deepseek-ai-look/dsh-spill`) still report.

- Tests: `test/t1-warmup.test.ts` — 13 cases. The three default sources must agree (config default, schema
  default, sidecar fallback); boundaries of `sustainReached`; `skipMem` silences the memory line only, not
  fork/fd; and four end-to-end cases drive a real `sidecarMain` tick with a fake clock, because "pure functions
  green, wiring missing from the tick" is exactly the 0.5.20 failure mode. The R17 cases build their input from
  the real `runConfigScan` instead of hand-written findings; the R19 cases pin the official-scope exemption *and*
  its blast radius.
- Docs: config table in both READMEs, `docs/ARCHITECTURE.md` §5.1, and a corrected platform-gate bullet there
  (the sidecar has supported macOS since round-19; the old text still said Linux-only).

## [0.5.21] - 2026-11-05

### Changed — the memory-growth alarm was reporting normal work

User report: *"memory keeps growing 260 MB (10-minute window) — alarming on this is too annoying; report when it
exceeds 2 GB in 10 minutes."* That is the whole bug. A DSH host installing plugins and running tasks grows by a few
hundred MB over ten minutes as a matter of course; at a 256 MB threshold the alarm fires on ordinary operation. An
alarm that fires on ordinary operation does not get investigated — it teaches the reader to skip that row, and then
the real leak arrives wearing the same colour as its twenty predecessors.

`runtimeGrowthMb` now defaults to **2048** (2 GB per 10-minute window, unchanged window). Everything else about the
detection is untouched: net RSS growth across the full window, ≥90% window coverage required, integer multiples
de-duplicated so one window reports once.

- The absolute ceiling (`runtimeMemLimitMb`, 4096 MB) is unchanged and still catches the slow-and-steady case that
  never gains 2 GB inside a single window — the two thresholds answer different questions.
- The alarm message now names its own threshold ("… 阈值 2048 MB …"). Anyone reading "grew X MB" immediately asks
  "how much counts", and answering that in the source only helps whoever is reading the source.
- The alarm id carries the threshold (`t1:growth:<n>`), so a dismissal filed under the old 256 MB threshold does not
  silently suppress the new one. Raising a threshold is a different alarm, not the same alarm with a new number.
- Six new cases pin the numbers *and* the behaviour: config default, schema default and the sidecar's own fallback
  must agree; the reported case (260 MB / 10 min) does not fire; 2047 MB does not fire and 2048 does; the message
  states the threshold; crossing two multiples in one window still reports once.

## [0.5.20] - 2026-11-05

Two gaps that had been sitting in `FAILURES.md` as "known, not fixed" are closed. Both had the same shape: the
machinery was complete, and nothing fed it — the qualification state machine had a `standard_changed` event with no
producer, and two finished derivations had no reader.

### Added — audit records can now say which rule set the conclusion came from

`standard_changed` was the one event in the qualification state machine that production could never fire. The table
was complete (45 cells, an impact parameter, exhaustive tests) and every cell was green, because a table test
constructs its own events. What was missing was a fact: the record only ever pinned the *bytes* it reviewed, never
the *engine* that produced the judgement.

A record may now declare, next to `subject_sha256`:

```
rule_set_version: static-v27
scan_verdict: clean
```

Used as a pair. When the recorded engine differs from the engine this build ships, vet asks one question before
honouring the record: **would the current rule set decide differently for this package?** It answers from the most
recent scan summary for the same name and version, provided that summary was produced by the current engine — and
only a *worse* verdict counts as a change of mind. Same, better, or unanswerable (no summary, summary from an older
engine, version mismatch, no `scan_verdict`) and the record stands, with `standard-irrelevant` /
`standard-unevaluated` recorded on the qualification state so the answer is auditable rather than silent.

Why the impact function and not "engine changed → everything is stale": the latter is a mass denial on upgrade day,
and a rule-set change is not evidence about a package. `FAILURES.md` F20.

- `scan_plugin` now returns `static.engine`. Without it the protocol would be asking the agent to invent a version
  number for that line — the field is the only honest source at audit time.
- The `recheck_required` message no longer assumes the digest. It had exactly one cause until now (bytes changed), so
  the hint said "the content digest does not match"; with a second cause that sentence becomes a lie that sends the
  user to compare digests that are in fact fine. The hint is now chosen by reason.
- Ten new cases: same engine (no event), worse verdict (recheck), equal and better verdict (no recheck), no summary,
  summary from an older engine, version mismatch, missing `scan_verdict`, content mismatch (no stacking), plus an
  end-to-end deny-mode refusal whose message names the rule set. Replacing the impact function with "always escalate"
  turns six of them red — checked, not assumed.
- **The one-load window is documented, not glossed.** The gate runs before the scan because blocking must happen
  before the mount, so the first load after an engine upgrade only has evidence from the previous engine and the
  record stands. That load is scanned anyway (`autoScan` defaults on) and the fresh verdict lands in the summary, so
  the *next* load is the one that can require a re-audit. With `autoScan: false` the summary never refreshes and the
  re-audit never triggers — a knowing trade, and the state still carries `standard-unevaluated`.

### Fixed — two finished derivations had no reader

`effectiveConfig` has been in `/vet/status.json` since 0.5.12: for every key you changed, whether it is actually in
effect and why not. The client type never had the field, so the panel never drew it. `domainProjectionStats()` has
been counting projection mismatches since 0.5.18 made all three modes compare — and again only tests read it.

Both now render in the self-check section of the Audit & Honeypot page, alongside coverage and posture, under the
same rule the section already had: only report what was configured and is not doing anything.

- Config readings are a new group listing `inert` / `partial` keys with their `because` and the backend's plain-word
  note. They also count toward the section's problem badge — a key you set that does nothing is the same question as
  a surface that was requested and did not mount. The most common instance is real and worth seeing: the `paranoid`
  preset lowers `denyOn` to `suspicious` but never turns `mode: deny` on for you, so that key stays inert until you
  choose to block.
- Projection divergence renders one line only when the count is non-zero. It counts as *one* problem, not N: it is a
  single invariant (projection ≡ literal) that a single bug would break in many places at once.
- The section no longer disappears when coverage and posture are empty but config readings are not.
- `FAILURES.md` F21. The lesson is narrower than "wire it up": a field in a JSON payload, asserted by tests, with a
  green panel test on top, produces every signal of being consumed except the one that matters.

### Not in this release

The panel still says nothing about *which* engine a scan came from — `scan-summaries` records it and the plugin
detail does not show it. That is a display question with no new facts behind it.

## [0.5.19] - 2026-11-05

`autoScan` and `requireAudit` are two keys, two rows in the config table, and two surfaces in the posture panel. In
the load path they were one switch, and the one on the top was the performance switch (`FAILURES.md` F19).

### Fixed — turning off the scanner also turned off the audit gate

The audit gate's code sat below `if (!config.autoScan) return`. So a deployment that required a human audit record
for every third-party plugin, and then turned off auto-scan (most likely *because* scanning was slow), silently
stopped requiring anything at all: un-audited plugins loaded straight through. The panel went on reporting
`audit_gate` as desired, with no alarm explaining the gap — the exact shape this project calls out as forbidden
("`desired ≠ effective` must be visible").

The gate is now `auditGate()`, called before the early return. `autoScan` means one thing: *do the load-time tree
walks* — static scan, official-package content-hash baseline, third-party baseline. The gate walks nothing; it reads
one archive directory and verifies one digest, so it no longer rides on a performance switch.

- The gate's "is this third-party?" predicate had to change with it. The authoritative form,
  `classifyOfficial().kind === 'not-official'`, computes the package hash — precisely what `autoScan: false` exists
  to avoid. It now uses three cheap facts: namespace, allowlist membership, and whether the package root resolves.
  Both deviations from the full predicate are recorded in the function's doc comment: it now gates official-looking
  names whose root cannot be resolved (stricter — that is the round-16 SA2-6 impersonation shape), and it no longer
  gates official packages whose hash came back empty because the tree exceeded the budget (looser — those are
  governed by the content baseline, not by a human record).
- Five new cases. Three go red if the gate is moved back below the early return: `report` still alarms, `deny` still
  refuses to mount, and an official namespace with an unresolvable root is still gated. One case pins the opposite
  direction — a package that *has* a record still loads, so the fix is not "block everything".
- One cost, kept rather than optimised away: with `autoScan: false`, a package that has a record declaring
  `subject_sha256` is still hashed once. Without it the gate degenerates into an existence check, and "record says A,
  disk says B" — the `content_changed` state — becomes undetectable. Packages without a record are never hashed.

### Changed — what `autoScan: false` means for the remaining checks

Unchanged, and now stated in the config type so it cannot be rediscovered as a surprise: the content-hash baseline
and the third-party baseline stay coupled to `autoScan`, because both walk the package tree. Users who want the
baseline but not the scanner do not have that combination today; users who want neither have `autoScan: false`,
and users who want the gate without the scanner now have it.

That coupling is now derivable instead of latent. `src/config-view.ts` reports `contentBaseline` /
`thirdPartyBaseline` as **`inert`** with `because: 'autoScan'` in `/vet/status.json`'s `effectiveConfig` when the
scanner is off — the presets turn
`thirdPartyBaseline` on for `hardened`/`paranoid`, and a preset-expanded key counts as "changed", so a
`paranoid` user who disables scanning would otherwise see a baseline reported as in use while it never runs.
The branch only fires when the key is *on*; a user who turned it off themselves gets no invented explanation.
Caveat recorded rather than glossed: this block has no panel consumer yet, so "reported" here means the JSON,
not a row on screen.

### Note

In `deny` mode the block now happens earlier, so a package rejected for lacking an audit record no longer records a
third-party baseline alarm first. Both outcomes end with the plugin not mounted; the message that survives is the
actionable one.

## [0.5.18] - 2026-11-05

The projection cutover: `domainProjection` now defaults to `active`, so alarm shape comes from the registry and
projector rather than the literal each detection site writes. Doing it surfaced a defect that would have made the
switch silently costly (`FAILURES.md` F18).

### Fixed — the equivalence check only had power in the mode that was about to end

`emitAlarm` returned early on `mode === 'active'`, recording the projection without ever running `diffAlarm`. So
"is the projection equivalent to the literal?" was only ever asked of `shadow` — the one mode a cutover exists to
retire. Flipping the default would have left `VET_DOMAIN_SHADOW_STRICT=1` unable to throw, with every test still
passing because the tests pass `shadow` explicitly. A protection that stops existing without saying so.

The comparison now runs on both branches; only the output differs (`record(mode === 'active' ? projected : legacy)`).
Cost is nine `!==` on fields already in hand — no allocation, no IO. Suppressing it to save that would have swapped
a fuse for an indicator light.

- Two new cases pin it: strict mode must throw on the `active` path, and non-strict `active` must count the
  mismatch while still recording the projection. Both go red against the old implementation.
- Three more pin the *default* path itself: `VetConfigSchema({})`, `VET_CONFIG_DEFAULTS` and `emitAlarm`'s default
  parameter must agree. Discovered by experiment — before these existed, changing the default to `active` in both
  places and running the whole suite produced **zero** failures, because no test exercised the chain "config
  default → effective mode". Each of the three drifts was then verified to go red.

### Changed — `domainProjection` defaults to `active`

Verified against a packed artifact rather than only in tests: the 0.5.17 tarball installed into a fresh profile,
booted twice with `domainProjection: shadow` and `domainProjection: active`, and the two `/vet/status.json`
snapshots compared field by field. The alarm rows were identical.

Because they are identical, `config-view.ts` reports this key as **`partial`**, not `active`. It does take effect —
but the observable output does not change yet, and calling it "in use" would invite the reader to believe the switch
did something. The note says so in plain words: the modes diverge only if a projection stops being equivalent,
which is exactly what the comparison watches for.

This key also had never been in either README's config table. A default change is a behaviour change, so both
tables now carry it, with the old value named.

### Not in this release (named, not implied)

- `npm publish` has not happened. `latest` on the registry remains 0.4.2.
- Audit records still carry no `rule_set_version`, so `standard_changed` cannot fire in production.
- `autoScan: false` still disables the audit gate as a side effect (recorded as an open gap in `FAILURES.md`).

## [0.5.17] - 2026-11-05

The first release that was installed from its own tarball into an empty profile and clicked through before being
called done. That took ten minutes and found a bug every previous release shipped.

### Fixed — the first click on a fresh install always failed (`FAILURES.md` F17)

On a brand-new profile, pressing "turn on runtime guard" in the panel returned HTTP 500:
`写入失败：YAMLException: end of the stream or a document separator is expected (5:1)`.

The cause is one string comparison. The writer detects an empty patch document with
`content.trim() === '[]'`, which only matches a *bare* `[]`. What DSH actually writes into a new profile is three
lines of explanatory comments followed by `[]` — so the check was permanently false, the writer took its
"append an entry at the end" branch, and produced `[]` followed by `- id: plugin-vet`. That is two document roots;
the atomic-write YAML validator rejected it and the route surfaced the rejection as 500.

The trigger is **the first thing every new user does**. An existing profile never reaches that branch, which is
why it survived 17 releases, two packaging scripts, a `prepublishOnly` gate and 110 test files: every one of them
started from a bare `[]`, an empty file, or an already-configured entry. The development machine mounts vet through
a `link:`, so the commit path never once installed the artifact.

- `status-route.ts`: new `isEmptyPatchDocument` (comments and blank lines are free, at most one `[]`, anything else
  means non-empty) replaces both bare-string checks; `finalizeEmptyDocument` guarantees that emptying the file
  leaves `[]` behind instead of a comments-only document, which YAML parses as `null` rather than an array. The
  comment header is preserved — it is DSH's explanation to the user, not ours to delete.
- `test/runtime-guard.test.ts`: five cases built from the verbatim DSH template bytes, covering first enable, first
  tier selection, a full on→off→on round trip, comment preservation, and the non-empty case (must append, never
  overwrite). Reverting the fix turns four of them red.
- `scripts/check-pack-acceptance.mjs` (new, wired as `check:pack-acceptance` and into `prepublishOnly`): packs,
  installs into a fresh profile built from the shipped `web` template, boots the host on a loopback port, presses
  the panel switch over HTTP, restarts, and confirms the guard survived — then turns it off and confirms the file
  returned to template shape. Reverting the fix reproduces the exact 500 above.

Isolation that the script must keep: `DSH_HOME` for the profile, **and** `DSH_PLUGIN_VET_STORE_DIR` for vet's own
state. vet resolves its store from `homedir()`, not from `DSH_HOME`; the manual first run of this check wrote
`baseline.json`, `capabilities.json` and `stats.json` into the real `~/.dsh/vet` before that was noticed.

### Documented — `autoScan: false` also disables the audit gate

`autoScan` and `requireAudit` are separate config keys and separate posture surfaces, but the load path returns
early on `!config.autoScan` *above* the audit gate — so "I don't want every install statically scanned" is silently
read as "I don't require human audits". The panel then shows `audit_gate` as desired-but-not-effective with nothing
explaining the difference.

Not fixed in this release, on purpose: moving that early return also changes `autoScan: false` for the official
content-hash baseline, first-seen anchoring and a whole row of alarms. That is a scope expansion which needs its
own design pass and its own acceptance run. Recorded as an open gap in `docs/FAILURES.md`, stated in both READMEs
next to the key, and pinned by a test that documents today's behaviour — the day someone connects the two, that
test goes red and points at exactly the right place.

### Not in this release (named, not implied)

- `domainProjection` is still `shadow`. The switch to `active` needs its own end-to-end pass; F16 is a concrete
  example of drift that shadow mode structurally cannot detect.
- Audit records still carry no `rule_set_version`, so the `standard_changed` cell of the qualification state
  machine cannot fire in production.
- `npm publish` has not happened. `latest` on the registry remains 0.4.2.

## [0.5.16] - 2026-11-05

A second audit pass, this time aimed at the release narrative rather than the code — and it found one more
place where the code and its own registry disagreed. The release-facing docs are rewritten around what a bad
plugin does to a person, not around what the architecture is called.

### Fixed — six N3 signature severities were registry fiction (`FAILURES.md` F16)

`n3-mass-delete`, `n3-mass-rename`, `n3-in-place`, `n3-write-amplify`, `n3-high-freq-read` and `n3-exfil` were
declared `red` in `src/domain/kinds.ts`; the ledger has always emitted them `yellow`, and only the *combination*
`n3-ransom` is red (where single-signature rows are filtered out, so they can never appear as red at all).

This was not a wording problem. In `active` projection mode the registry's constant wins, so those six classes
silently turn red on the switch to `active` — and **shadow mode cannot see it**, because constant rows do not
feed the collection point's severity into the comparison. Verified directly: same input, `legacy`/`shadow` yield
`yellow`, `active` yields `red`.

The registry was right to be wrong-looking: "single signature → yellow, two or more → red" is the design. Six rows
were copied from the combination tier when the table was built in 0.5.0.

- `kinds.ts`: six rows corrected to `yellow`.
- `test/domain-projection.test.ts`: the test that should have caught this skipped every collection point whose
  fixture entry had a null `source` — 35 of 76, including all 12 N3 sites. It now compares constant rows directly
  and needs no `source`; a second new assertion fails if any constant row has no collection point that emits it.
- `test/n3-exfil-ledger.test.ts`: six end-to-end regressions drive each signature through the real ledger and
  through `projectAlarm`, asserting collection-point severity, registry constant and projected output all agree.
  Reverting any row to `red` makes them fail (mutation-checked).

### Changed — the release narrative was rewritten around consequences, not architecture

The previous README led with four abstract worries. It was accurate and it did not answer the question a person
actually has, which is *what happens to me*. It now opens with the three concrete disasters — files encrypted
and renamed, SSH keys and API credentials lifted and POSTed out, persistence planted so the plugin survives an
uninstall — then a table saying, disaster by disaster, **which tier actually stops it and which only watches**.
Two rows in that table are uncomfortable and are stated plainly:

- **Ransomware's first burst can land.** The signature needs a 10-second window and two corroborating classes;
  files touched before that are gone. What is guaranteed is that the loop dies.
- **Credential theft is not intercepted at all.** Read-then-send is observation, not destruction.

Also added: an ASCII architecture diagram (scanner subprocess, host-side guards, T1/T2, the five detectors,
the single interceptor, the status route, the browser shield), and an explicit statement that the scanner is
*process isolation, not a sandbox*. Restored from the previous narrative: the dsh.so risk badge and the landing
-page links, which the 0.5.15 rewrite had dropped.

`README.zh.md` was rewritten in parallel and a duplicated tier table was replaced with a cross-reference in both
languages — the two copies are exactly how these documents drift.

### Not in this release (named, not implied)

- The packed artifact has still never been installed into a clean profile.
- `domainProjection` is still `shadow`. F16 is a reminder of why that matters: shadow mode does not protect the
  constant rows, and this class of drift is invisible until the switch flips.
- Audit records still carry no `rule_set_version`.

## [0.5.15] - 2026-11-05

A pre-release audit of every layer turned up seven places where "looks like it works" and "works" had drifted
apart. Three of them fell directly on capabilities the project claims out loud. This release closes them, and
rewrites the release-facing narrative to say only what is true.

### Fixed — `config.rules` was inert (the worst kind of switch)

README promised `rules: {"R17": false}` would disable a rule. The panel marked the key `active`. **Nothing in
the repository ever read `config.rules`** — `FileScanPolicy` had no `rules` field, and none of the three request
construction paths (tool / pre-load / tool-execute) wrote it into a `ScanRequest`. Every `false` a user set did
nothing at all. This is `docs/FAILURES.md` F12 all over again: a switch that is set but does not work is worse
than no switch, because it buys the user's attention.

Now wired through `buildFileScanRequest` and all three call sites, with `test/rules-config.test.ts` pinning both
the plumbing and the end-to-end effect (turning R13 off really removes R13 and leaves R2 alone).

### Fixed — `isDeclared` treated "no tokens at all" as "fully declared"

Self-scan annotation splits findings into `declared` (maps onto a declaration) and `retained` (cannot be
explained). The predicate returned `true` when all five token classes were empty — so a finding that parsed
**nothing** was counted as fully declared. Two constructor-chain escapes (`agent.constructor("return
process")()`, `new Function("return process")()`) were therefore judged, `verdict=clean`, on the one link of the
self-audit chain that most needs to be strict.

Empty tokens now mean "no verifiable capability surface", which is evidence for neither side; the only safe
default for a release gate is to retain. Measured effect: 288 self-scan findings go from 264 declared to **60**
declared, with **0 decisive retained** — the gate still passes, and it no longer silently launders findings.

### Fixed — the mutant gate was grading a path no real package can reach

Engine rule dispatch classifies test/CI files **by path segment** (`isTestOrCiFile`), downgrading R3/R13/R20 to
`info`. Every corpus file lived under `test/fixtures/`, so the gate had been measuring a downgraded path that a
real malicious package never gets:

```
test/fixtures/exfil-discord-webhook.fixture.js → R13:info, verdict=clean
same bytes copied to a neutral path           → R13:high, verdict=suspicious
```

The corpus is now mirrored to a neutral temp tree before evaluation, and `assertNeutral` fails loudly if any
test/CI segment survives. M18 (Discord webhook) and M19 (cloud metadata) now escalate correctly.

The remaining 8 of 34 mutants that hit a rule without escalating are **legitimate** (`R5`/`R15`/`R16`/`R17`
single-verb/`R18`/`R19`/`R9`-ReDoS are observation-only by design). Instead of letting them hide inside a
"100%" figure, each now declares `expect.advisory` in the manifest, the scorecard prints **decisive 26 /
advisory 8** as separate numbers, and the gate **fails** on any hit-without-escalation that lacks a declared
reason.

### Fixed — the shield painted "all clear" when it had no data

`snap?.level ?? 'green'`: if the backend never answered (route not registered, host down, CSP, network), the
shield showed a green "Guarding" forever, with zero alarms, while the footer's "updated at" was hidden because
`loadedAt === 0`. For a product whose entire pitch is "I am watching", that is the worst possible silence — it
renders "I don't know" as "everything is fine".

There is now a fourth state. No snapshot, or a snapshot older than 3 poll cycles, renders a dashed "no data"
shield, not green. A stale **red** is also dropped to "no data": "it was red fifteen seconds ago" is not "it is
red now". The decision lives in `src/client/shield-level.ts` as a pure function so it can be asserted
(`test/shield-level.test.ts`, 7 cases including the "never downgrade live data" direction).

### Fixed — the hook-integrity brand was forgeable

`hookHeartbeat` decided "is this still our wrapper" via a `Symbol()` property on the function, with a comment
claiming it "cannot be copied or forged". That was wrong: `Symbol()` only keeps a name out of the global
registry — the symbol property on a function is **enumerable**, so `Object.getOwnPropertySymbols(fn)` copies it
onto a fake function and `isVetHook(fake)` returns `true`. An attacker could swap the whole wrapper and leave
the heartbeat reporting all-clear.

Replaced with a `WeakSet` keyed on **function identity**, which has no copyable property surface.
`test/hook-brand.test.ts` turns the old bypass into a failing assertion.

### Changed — release-facing narrative rewritten

`README.md` / `README.zh.md` were 705/430 lines and ~84 KB, organised as a second copy of the changelog
(`## 0.1.16 hardening batch (security review)` occupied 36 lines before a reader reached the platform matrix).
Rewritten around four questions a user actually asks — *will this steal from me / how would I know what it does
/ how do I tell "nothing found" from "wasn't looking" / do I need the CLI* — with the honesty section moved
**above** the reference tables instead of 600 lines down. Reference material (config keys, rule table, capability
boundary, known limitations) is kept and corrected rather than dropped.

Stale figures corrected everywhere: test count `1350`/`1095` → **1636 across 110 files**, assertion census
`2864` → **4346**, counter-examples `13` → **14**. The landing site's npm badge no longer claims a version that
is not published (npm `latest` is still 0.4.2).

### Fixed — "physically isolated" survived in two places

0.5.12 corrected this wording in `README`/`SECURITY.md` but missed `docs/ARCHITECTURE.md` §2 and the landing
site's architecture headline. Both now say process isolation and state what it does not buy — same machine, same
user, no namespaces.

### Not in this release (named, not implied)

- **`domainProjection` is still `shadow`.** Flipping it to `active` would change one visible behaviour
  (`baseline-mismatch` for third parties turns from yellow to red) and there is no end-to-end verification for
  that yet. `domainProjectionStats()` has zero production consumers, so shadow-mode divergence is currently
  silent — that is the next batch, not a claim in this one.
- **`validate.ts` has no production write path.** Its five cross-field contracts are re-implemented at runtime in
  `decision.ts`/`receipt.ts`; two truths with no consistency mechanism. Either wire it or delete the claim.
- **Audit records still carry no `rule_set_version`**, so "an old conclusion from an old rule set" is
  indistinguishable from a current one (Known Limitations 19).
- **`internal-plugin.ts` still returns early on `!config.autoScan`** before `requireAudit` and the baseline
  checks — the one deny-mode path that switches off entirely with no notice.
- **Read endpoints remain anonymous** by design (`GET /vet/status.json`, `/vet/plugin`).
- **No published-artifact install has been verified end to end** (pack → install into a clean profile → panel
  appears → guard toggles → restart persists). The dev machine uses a symlink, so this path has never run.

## [0.5.14] - 2026-11-05

Three things the first real user hit within an hour of 0.5.13. Same lesson in three costumes: a default that
is defensible on paper can still be wrong for the person using it.

### Fixed — the memory alarm was flagging ordinary operation

`runtimeMemLimitMb` defaulted to 2048 MB and the T1 sentinel turns the shield red above it. A DSH host with
plugins loaded sits above 2 GB as a matter of course — the V8 heap alone climbs to roughly 3.4 GB while
plugins load on the machine this was written on. So switching on the middle tier (which wakes the sentinel)
produced an immediate red that described nothing wrong. The default is now 4096.

Detection is unchanged: still one RSS sample against one threshold, still alarm-only, still dismissable.
What changed is the number we are willing to call abnormal.

### Changed — `controlLocalOnly` is off by default

0.5.13 shipped the peer gate **on**: writes required a loopback/host-interface peer. The reviewer asked for
it and the reasoning holds — `Origin`/`Host` are request headers any client can type. What the reasoning did
not weigh is that opening the panel from another machine is how this thing is actually used: the first user
opened it from `192.168.3.8`, pressed a button, and got a 403 against their own machine.

The gate is not gone, it is now `controlLocalOnly: true` — opt-in, and the default is the 0.5.12 behaviour
(same-origin only). `SECURITY.md` keeps both halves honest: same-origin stops a cross-site page and says
nothing about who is calling; the peer check is the only half that cannot be forged, and it costs you remote
operation. That is a trade the deployer makes, not one we make for them.

### Changed — the audit page has sections now

After the self-check block moved in (0.5.13), the page was three headings in the same small grey type, 8px
apart — a wall of cards with no visible ownership. Each section now has its own divider, a 3px accent bar in
the heading, and one status phrase on the right (待审 3 / 已布防 / 1 项异常). No nested cards: the list rows
are already cards and wrapping them again would only make the page heavier.

The section's "N 项异常" and the main panel's 🔍 icon read the same `selfCheckProblemCount`, so the two cannot
disagree — which is the failure mode the last two releases were about.

## [0.5.13] - 2026-11-05

The reviewer's closing-batch list (his R0), plus one panel change the user asked for directly. R0 has five
items; three of them are here, and the two that are not are named at the bottom rather than implied.

### Changed — the self-check block moved off the main panel, into the audit centre

0.5.9 folded coverage and posture into one collapsed "self-check" row on the main panel. It was the right
call at the time (two capsule walls reading as "you only have a third of the protection you think") but the
row was in a prime slot and, on a quiet machine, it said the same four characters every day. Requested
directly by the user: the detail block moves into the **Audit & Honeypot** page, and the audit bar
(`🍯 | ⏳ | 🆕`) — which was already the entrance to that page — gains a small 🔍 icon, carrying a count
only when something is actually wrong.

The accounting did not change: `selfCheckProblemCount` counts `failed` coverage plus `desired ≠ effective`
posture, and both the icon colour and the section header read that same function. `off` remains "you turned
it off", not "we broke it" — that was the 0.5.9 ruling and it survives the move. The section renders
nothing at all when a backend sends neither field, so an old status.json still degrades to silence.

Test: `test/selfcheck-section.test.ts` (first client-side test in the repo — `react-dom/server`, no DOM;
`vitest.config.ts` needed `esbuild: { jsx: 'automatic' }` because the components are written for
`react-jsx` and never `import React`).

### Security — the control plane now refuses non-local writers

`POST /vet/profile`, `/vet/runtime-guard`, `/vet/dismiss` and `/vet/restore` were protected by a same-origin
check: `Origin` present and matching `Host`. Both are request headers. A browser sets them for you; any
other client types them itself. So the check proved "this is not a cross-site form post" and nothing about
who was calling — with `dsh web` on a LAN address, any machine on that LAN could flip the tier or the guard
by sending two headers.

There is no stable upstream seam for a plugin-registered route to ask "did the host authenticate this?", and
building a second account system is out of scope for vet. So the gate uses the one thing the caller cannot
type: the TCP peer. Writes are accepted only from loopback (`127.0.0.0/8`, `::1`) or one of this host's own
interface addresses — the second half is what keeps `http://192.168.x.x:3456` working from this machine.
Unknown peer → refused.

`allowRemoteControl: true` removes the refusal and adds **no** authentication; it exists for the
reverse-proxy/container case, where every peer looks local anyway. `X-Forwarded-For` is deliberately not
read — that is a request header, the exact thing this is trying to stop trusting. Reads (`status.json`,
`plugin`) are unchanged: the shield polls them without a credential, so they stay anonymous, and LAN clients
can still read scan conclusions. That is written down in `SECURITY.md` instead of being left implied.

### Changed — the release gate runs the tests now

`prepublishOnly` used to be: build → pack integrity → self contract → mutant gate. The full suite was not in
that chain; neither was `typecheck`. A developer could run everything locally and still publish from a state
where the tests were red — the gate was checking the artifact, not the claims about it.

- `npm run verify` = `typecheck` + `build` + the full suite in `VET_DOMAIN_SHADOW_STRICT=1`, and that is now
  the first thing `prepublishOnly` runs.
- `scripts/check-pack-smoke.mjs` packs the real tarball, unpacks it, and `import`s the entry from inside the
  package: asserts `apply`/`name`/`Config` have the right shape, that the browser half is the module-loader
  wrapper and not source, that the version matches the workspace, and that no install-time hook slipped into
  the published `package.json`. Nothing is signed or installed into a profile; this is the shortest chain
  that can still fail.

### Fixed — two ledgers that described the plan instead of the code

- `docs/CASES.md` opened with "`0.4.3` does C01/C02/C11/C32". 0.4.3 never shipped as its own version — that
  content was folded into 0.5.0/0.5.1 — so the line was a schedule masquerading as a record. It now says so.
- The same file ended with "semantics first, counterexamples later", which the reviewer correctly called
  circular: design an interface, then only use samples that interface can express to prove it is good. The
  order is now: write C25–C31 as seven falsifiable behavioural contracts marked `NOT_IMPLEMENTED /
  NOT_TESTED` first, then build `SurfaceEnumerator` / `Observer`, then flip each one to "blocked by this
  test". A contract with no implementation is not evidence — it is a failure condition that exists before
  the test does.

### Not in this release (named, not implied)

The reviewer's R0 had five items. Done: control-plane defaults, release-gate integration, ledger corrections
(+ the panel move). **Not** done: the end-to-end verification that would justify flipping `domainProjection`
to `active`, and the property test that unknown coverage must not downgrade a confirmed deny. Both are the
next batch; 0.5.13 does not claim them.

## [0.5.12] - 2026-11-05

Closing the 0.5.x line: the remaining items were all about the same question — **does what we say match what we
do?** Three of them turned out not to.

### Added — `effectiveConfig`: which of your switches are actually in effect

Several config keys only mean something when another key is on, and nothing derived that. `honeypot.enabled: true`
with `runtimeGuard: off`, `denyOn: suspicious` with `mode: report`, a `honeypot.dir` with the honeypot off — all
set, all inert, none visible. `src/config-view.ts` now flattens the effective (tier-expanded) config, keeps the
changed keys, and gives each one `active` / `inert` / `partial` plus the dominating key and one sentence;
`/vet/status.json` carries it as `effectiveConfig`. It is deliberately not a score: no "config health 78%".

The first thing it caught was our own preset: `paranoid` lowers `denyOn` to `suspicious`, but the tier never turns
`mode: deny` on (by design — deny is a deployer decision), so half of that tier sits inert until the deployer
flips the switch. That is now written down where it belongs (the README's four-posture table) instead of being an
expectation nobody could check.

### Added — a rule set is part of a verdict's identity

Scan summaries stored the verdict, the time and the rule codes — but not the **engine** that produced them, so a
conclusion from `static-v26` kept sitting under "recent scans" as if the current rules had said it, across
restarts. `ScanSummary.engine` is now recorded (and a change of engine triggers the rewrite). Records written
before 0.5.12 have no engine and are left empty: backfilling "the current version" would make an unknowable old
judgement look fresh.

### Added — invariant 4 has a test (`test/assessment-freshness.test.ts`)

Each case pins a field, not an idea: `at` is the decision time and not an mtime; `decidedAt`/`scannedAt`/
`evaluatedAt` are three expressions of one instant; the assessment's `ruleSetVersion` is the scanner's own engine
id and not vet's version; content digest mismatch is what "expired" means in this system, and the passage of time
is not; and the **known gap** is pinned the same way — audit records carry no rule-set version, so the
qualification state machine's `standard_changed` cell still has no producer in production. Wiring it needs the
impact function done properly (archive records + current verdict + only recheck when the new rules would reach a
different conclusion), otherwise it is a mass-refusal generator; the test will go red on the day that lands.

### Docs — the overclaim is gone

- **"Physically isolated" → process isolation.** The scanner is a separate child process that never `eval`s or
  `require`s the audited code; it is not a sandbox — same machine, same user, no namespaces. Both READMEs now say
  what it buys (a pathological input cannot take down the host) and what it does not (it can still peg or OOM the
  scanner; big inputs still time out, recorded as `scan-fail`, never as clean).
- **`/vet` authentication is stated where it actually lives.** `SECURITY.md` now spells out: authentication is
  the gateway's; `GET status.json`/`plugin` are anonymous by design (a non-loopback bind exposes them to the LAN);
  `POST` has same-origin validation only (a POST without `Origin` is rejected 403, which stops a cross-site page
  but not a same-origin script or a local process sending its own `Origin`); same-origin is not authorization.
- **Install-time execution**: vet ships no `preinstall`/`install`/`postinstall`/`prepare` hooks, so installing it
  runs none of its code. (Vet *reports* those hooks in other packages — that is the check.)
- **Four deployment postures** table (scan-only / standard / hardened / strict), each with what it keeps and
  **what it does not promise**, so "protected" has to land on a row before it can be said.
- **Four explanation dimensions** for a finding (`codeAssessment`, `dependencyAdvisory`, `coverage`, `freshness`)
  and the rule that none may be promoted into another.
- **`docs/FAILURES.md`**: fifteen real failures with phenomenon → root cause → what catches it now → lesson, plus
  the two open gaps (audit records carry no rule-set version; no pre-0.5.0 performance baseline, so no claim of
  improvement is made).
- **`docs/GOVERNANCE.md`**: the four-step admission process for a new capability, the six stop rules (each mapped
  to where it would show up in this repo), the seven-row authority matrix keyed by `TrustOrigin`, and the three
  failure axes with the two explicit "never do this" rules.
- **`docs/CASES.md`**: the 0.5.x counter-example ledger (C03, C12–C24) — each row points at the test that would
  actually fail, and the three rows that only cover half of their case are marked `部分` with what is missing;
  the missing pieces are listed separately instead of being silently ticked.

### Verified

- `test/config-view.test.ts` (new, 18 cases): domination rules, leaf-level flattening, `partial` for the explicit
  family override, counts consistency, purity — including the `paranoid` `denyOn` discovery.
- `test/assessment-freshness.test.ts` (new, 9 cases) as described above.
- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 105 files / 1597 passed / 1 skipped (was 103 / 1570).

## [0.5.11] - 2026-11-04

The `Decision` object existed as a shape and a validator and had no producer. This release gives it one, and the
first thing a producer forces is the question the shape was built for: **what did we not know when we decided?**

`vet-gate` used to answer with one boolean. `blocked: false` meant "we looked and found nothing", "we looked at
part of it" and "we never looked at the part that matters" — three situations an installer cannot tell apart, all
rendered as the same word.

### Added — the policy evaluator (`src/domain/decision.ts`)

`buildDecision` takes a policy snapshot (`scope`, `denyFrom`, `failClosedOn`), the assessments and the coverage
rows, and returns a `Decision` whose `unknownInputs` lists every input it did not have. Three contracts, the first
two enforced by `validateDecision` as well:

- **you cannot say `allow` while not knowing something** — `allow` requires every in-scope surface to be
  `covered` and `unknownInputs` to be empty;
- **`action: 'unknown'` must say what it does not know** (an empty list would make it indistinguishable from
  "did not bother");
- **the field and the reasons never disagree** — a non-empty `unknownInputs` always carries
  `unknown-inputs-present` in `reasonCodes`.

`excluded`/`unsupported` are *declared blind spots*, not unknowns: a surface the deployer turned off is
something we know we did not look at, so it blocks `allow` (`scope-not-fully-covered`) without pretending to be a
knowledge gap. `denyFrom` absent means the boundary has **no** denial authority — a finding can only be
`report`ed there, which is invariant I07 made executable rather than left to reviewers.

### Added — the gate as the first producer (`src/gate-decision.ts`)

`GateResult` now carries `decision` next to `blocked`. The gate's policy is written down instead of implied:
five static surfaces in scope (runtime surfaces are not "unknown" at install time — nothing is watching them),
`denyFrom` only in `--mode deny`, and `failClosedOn: ['verdict:unrecognized']` for protocol drift. `coverageForScan`
gained a `gate` scope where `deps_transitive` and `intel_registry` are `unsupported` (no such capability at this
boundary) rather than `excluded` (which would point at a configuration knob that does not exist).

A gate decision is always `report`, never `allow` — no install-time scan covers the two faces above, and that is
the honest answer, not a gap.

### Changed — `blocked` still comes from the legacy function (S2-03)

This is the shadow step: `blocked` is still `decideDenyBlock(...)`, the decision rides alongside, and
`test/gate-decision.test.ts` pins `blocked === (decision.action === 'deny')` over the legacy function's entire
input domain (mode × denyOn × verdict, including illegal `denyOn` and unknown verdicts). 0.6 flips the execution
to the decision; the equivalence proof exists before the flip, not after it.

### Fixed — `in` walks the prototype chain

`verdict in RANK` treated `'constructor'` as a known verdict (`RANK['constructor']` is a function), so a drifted
protocol value was simultaneously "known" and non-blocking. `isKnownVerdict` uses `Object.hasOwn`; a verdict named
after any `Object.prototype` member now fails closed in deny mode like any other unknown verdict.

### Verified

- `test/decision.test.ts` (new, 20 cases): every route to `allow` being closed, the action ladder, `fail-closed`
  matching exact codes only, determinism, worst-of-duplicate surfaces, and every produced action validating.
- `test/gate-decision.test.ts` (new, 16 cases): the 40-cell equivalence matrix (with an assertion that both
  answers actually occur, so it cannot pass by being all-false), unknown-input reporting per OSV phase, R8 skip
  handling, subject/policy-id shape, and two end-to-end `runGate` cases.
- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 103 files / 1570 passed / 1 skipped (was 101 / 1531).

## [0.5.10] - 2026-11-04

Invariant 9 ("the three entries give equivalent findings on frozen input") had no test at all — the plan
said so in as many words. Writing it turned up a real divergence, and closing that divergence turned into a
structural change: the scan request now has exactly one construction point.

### Fixed — the tool face ignored the deployer's scan surface

`scanSurface.instructionFiles: false` reached the pre-load scan but not `scan_plugin`: the loader stopped
reading `AGENTS.md`, the tool kept reading it and kept running R18 against it. Same bytes, one surface on in
one entry and off in the other. `scanSurface` is now plumbed into `createScanPluginTool` and reaches the
request builder, so turning a surface off turns it off everywhere (enumeration *and* engine rules — the
previous shape could also list files for a surface the engine had been told to skip).

### Changed — one builder for every file scan

`src/scanner/scan-request.ts` now owns the request shape: file enumeration, surface flags, `osv`,
`transitiveDeps`, `targetKind`, `officialFamily`, `scanBasis`. `buildRequest` (which serves both `scan_plugin`
and `vet-gate`) and the pre-load scan in `guards/internal-plugin.ts` both call it and can only supply policy,
never fields. The load path also states `targetKind: 'plugin'` explicitly instead of relying on the protocol
default — "happens to be equal" is not a contract.

`scanner-bin/cache.ts` folds `targetKind: 'plugin'` into the same key slot as an absent kind (`'generic'` is
the only value that changes a verdict). That keeps the explicitization from invalidating stored caches: the
pre-load scan of a few hundred official packages does not rescan after this upgrade, and the tool face now
shares those cache entries instead of keeping a parallel set.

### Kept — one declared, explainable entry difference

A package with no plugin markers (`@deepseek-ai/*` dependency or `dsh`/`cordis` declaration) is `generic` to
the tool and `plugin` to the loader. That is not drift: the tool sees a directory, the loader knows it is
loading that package, and the stricter side is the one that actually gates execution. `test/entry-parity.test.ts`
pins the difference to exactly that one field and says why; if it is ever removed, the fix belongs in
`classifyTarget`, not in making the load path trust directory shape.

### Verified

- `test/entry-parity.test.ts` (new, 5 cases): tool vs load-path requests are field-for-field equal for a plugin
  package (all surfaces on, one surface off, config surface off); the `generic`/`plugin` difference is pinned to
  a single field; and both requests are actually scanned against a fixture, with identical findings, verdict and
  staticScore — plus a fixture sanity check so "both empty" cannot pass.
- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 101 files / 1531 passed / 1 skipped (was 100 / 1526).

## [0.5.9] - 2026-11-01

The panel stops reporting vet's own bookkeeping as if it were news about the machine. Two blocks that were
flattened into the main panel during 0.5.0/0.5.2 move behind one collapsed "self-check" fold. The RAM badge on
the collapsed shield stays exactly where it was.

### Kept — the cross-process RAM badge, with its scope stated where it is read

The shield button keeps `RAM 1.7 GB`, computed as *host RSS + MCP children + vet children*. It was briefly pulled
in a draft of this release and put back: the number is measured, wanted, and the only thing wrong with it was that
the caveat lived in a tooltip. That caveat is now the whole point of the tooltip: the sum is the process tree, not
the plugin, and it reads high for the first minute or two because the host's V8 heap climbs to roughly 3.4 GB while
loading plugins and indexes — on the machine where this was written, a major GC at T+2:00 took the total from
3.88 GB to 1.91 GB (cpu 66.7% in that very sample). A number that moves by 2× at startup needs that sentence next
to it, not a deletion.

### Changed — coverage and posture are one collapsed self-check

`覆盖面 · 已覆盖 3/9` and `生效姿态 · 生效 2/6` were among the panel's loudest lines and its least actionable.
Six of the nine uncovered surfaces were uncovered because the user had not turned the runtime guard on, and `off`
posture entries were already excluded from the gap list, so `2/6` never explained where the other four went.
They are now a single `自检详情` fold carrying the same data:

- counts in words (`3 个面在看 · 6 个面没在看`, `2 个执行面生效 · 4 个按配置关闭`) instead of ratios;
- the same per-surface chips with the same reason tooltips, one click deeper;
- the fold opens by itself when `selfProblems > 0`, where a problem is exactly one of two things — a coverage row
  with `result === 'failed'` (we looked and it broke) or a posture row with `desired ≠ effective` (configured but
  not mounted). `off` / `excluded` / `unsupported` / `unknown` say vet is not looking; that is a fact about the
  product, not news about the machine, and it belongs in the fold rather than on the panel.

### Deliberately not deleted

Hiding it entirely would restore the false confidence this whole line of work exists to remove — a green shield
that never says what it cannot see. The defect was the information hierarchy, not the facts.

### Verified

- `tsc -p tsconfig.client.json` clean; full suite `VET_DOMAIN_SHADOW_STRICT=1`: 100 files / 1526 passed / 1 skipped.
- Client bundle rebuilt; the repo has no DOM render tests, so the panel change is covered by typecheck + bundle
  build only — stated plainly rather than implied by a green suite.

## [0.5.8] - 2026-10-31

The funnel closes for real: **the last alarm path that still built its own nine fields now goes through the
registry and projector**. No new detection, no new knob, no behaviour change.

### Changed — `VetStatus.noteScan` projects its verdict

`noteScan` (scan verdict → dismissible alarm) now calls `emitAlarm` with `npmSubject(echo.pluginName)` as the
subject and `local_scan` as the origin; the callers pass `config.domainProjection` like every other site, and the
parameter defaults to `shadow` so a caller that forgets is caught by CI rather than silently skipping the
comparison. There is now exactly one caller of `status.record` in `src` — the funnel itself — and the test that
scans `src` for bypasses no longer carries an allowance for the derived path.

### Deliberately not changed

An *aggregate* `scan-verdict` row (many official packages sharing one advisory) keeps being attributed to the
package that most recently refreshed it. That is what `pluginHint` already said and the shield groups by it;
changing it would need a "scope" subject kind, which is a contract change, not a projection detail.

### Verified

- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 100 files / 1526 passed / 1 skipped. Roughly forty `noteScan`
  cases (aggregate rows, tool subjects, official packages, dismissals, evidence-fingerprint rollover) now run the
  strict comparison for free — that is the equivalence proof for this path.
- `test/domain-record-sites.test.ts`: `legacy`/`shadow`/`active` produce identical alarms for a scan verdict, and
  the aggregate row still resolves its id to the advisory set (not to a package).

## [0.5.7] - 2026-10-31

Receipts become readable: **the block that 0.5.2/0.5.5 made falsifiable can now be checked after the fact**.
No new detection, no new blocking, no new writable state.

### Changed — the last receipt per boundary is in `status.json` and on the shield

`/vet/status.json` carries `receipts`: one row per boundary that can block (`fs_write`, `tool_call`) with
`result`, `operationId`, `attemptedAt`, and `claimsBlocked` computed server-side from `supportsBlockedClaim`, so
the panel never re-derives "may I say blocked". The shield renders it as a compact section (applied in green,
`failed` in the alarm colour) with a relative timestamp.

### Deliberately

- **Empty means "no interception decision", not "nothing happened".** The section does not render at all rather
  than showing a green "nothing blocked" line — that would be the same self-report problem one level up.
- **24 h TTL.** A week-old `applied` is still a true statement, but presenting it as the current state would
  claim the guard just blocked something. Stale rows are dropped, not relabelled.
- **No attempts table.** `noteAttempt` also counts calls that were allowed; a table of those would read like a
  log of interventions and imply more than the oracle can back.

### Verified

- New `test/receipt-view.test.ts`: `claimsBlocked` only from `applied`, `failed`/`not_covered` refused, missing
  `operationId` stays absent (result `unknown`, never an invented id), TTL boundary, stable order, one row per
  boundary.
- `test/runtime-guard.test.ts`: `GET /vet/status.json` returns `receipts: []` before any decision and the real
  row afterwards.
- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 100 files / 1524 passed / 1 skipped.

## [0.5.6] - 2026-10-31

The funnel closes: **every alarm site now reports through the registry and projector**. No new detection, no new
knob — the remaining 15 sites that still assembled nine fields by hand (`runtime-sink` 8, `runtime-guard` 6,
`config-diff` 1) now answer only "which code, which subject, what happened"; severity, channel, merge key and
`pluginHint` are derived.

### Changed — the last 15 sites go through `emitAlarm`

`createT2Sink` takes the projection mode (default `shadow`, same as the config default), and the T2 modules pass
`source: 'runtime_hook'` / `'sentinel'` / `'local_scan'` explicitly. Subjects are now a decision, not an
afterthought: a plugin that was attributed to is the subject; T2 observations with no attribution are the host
(`kind: 'other'`, and so they produce no `pluginHint` — misattribution is worse than none); vet's own machinery
(sidecar, sentinel lifecycle, stripped hooks) is `SELF_SUBJECT`; T1 resource readings (`mem`/`fork`/`fd`/
`growth`) are the host process.

### Changed — the official housekeeping row has its own code

It used to borrow `fs-probe` while carrying a literal merge key that only this row may use. It now reports
`official-housekeeping-probe` (the registry row that was waiting for it). The alarm `id` and `mergeKey` are
unchanged, so dedupe buckets and persisted "dismissed" keys survive.

### Fixed — a strict-mode mismatch could be swallowed

`sink`'s top-level catch exists so observation can never become a DoS surface on the plugin. It also swallowed
the strict-mode projection error, which would have made CI green while equivalence was already broken. The
mismatch is now a distinct error class and that catch re-throws it.

### Verified

- Full suite under `VET_DOMAIN_SHADOW_STRICT=1`: 99 files / 1515 passed / 1 skipped. Zero projection mismatches
  on any path the suite exercises — that, not the new test, is the equivalence proof.
- New `test/domain-record-sites.test.ts`: scans `src` for `status.record` bypasses (so the 38th raw site fails
  CI), pins the eight uncovered shapes (T1/sentinel/heartbeat/config diff) against their literals, and drives the
  T2 pipeline in all three modes asserting `legacy`/`shadow`/`active` produce identical alarms.

### Behaviour note

One user-visible change: the aggregated official housekeeping row displays `official-housekeeping-probe` instead
of `fs-probe`. Nothing else changes; the row was already `info` and already folded into one line.

## [0.5.5] - 2026-10-31

Receipts, part 2: **the second boundary that blocks now says so with evidence**. No new detection and no new
blocking — the `VET BLOCKED` claim at `tools/execute` gets the same falsifiable backing the N7 path got in 0.5.2.

### Changed — `tools/execute` interception writes a receipt

`tool_call` was already a `Boundary` in the type union and had no receipt: "VET BLOCKED" was a sentence vet
wrote about itself. The guard now records an attempt at the decision point and a forward mark on the line right
before `next()`, builds a `Receipt` (`applied` only when deny + interception before the tool body + this
attempt's original call did not enter), remembers it, and derives the claim from it: if the receipt is ever not
`applied`, the text becomes `VET 拦截判定未生效（回执：…）` instead of claiming a block.

### Fixed — the oracle is per attempt, not global

The old oracle was two process-wide integers. That is fine for the synchronous fs path, and wrong for the tool
path: its decision window contains an `await` (the payload goes through the scanner), so two concurrent tool
calls interleave. With global counters, call A's pass-through lands inside call B's decision window and B's
receipt reads `failed` — a real block reported as a failed one. An honest error in the wrong direction is still
an error. `noteAttempt(boundary)` now returns an attempt token; `noteForwarded(token)` marks that token only;
`operationId` is numbered per boundary (`tool_call#1`, `fs_write#2`) instead of off a global sequence.

### Fixed — tool-call blocks were missing from `stats.blockedCount`

Same class of omission as round-15 for N7: the panel's "blocks" counter did not see `tools/execute` interception
at all. It does now.

### Not covered, and why

- `pre_load` (static deny) gets no receipt: from inside the `internal/plugin` listener nothing can observe "the
  plugin was mounted", so the third guard ("the original call did not enter") would be a tautology. A receipt
  that can only ever say `applied` is the self-report 0.5.2 set out to remove.
- net/spawn have no interception at all — they are observation-only hooks. There is no intervention to receipt;
  the honest statement about them is a coverage row (`0.5.3`/`0.5.4`), not a receipt.

## [0.5.4] - 2026-10-31

Coverage, part 5: **the OSV row answers its own question**. No new detection — the scanner stopped hiding how
much of the OSV phase actually happened, so `intel_osv` is no longer a permanent `partial`.

### Changed — `intel_osv` is computed from counts, not from the request

`scanWithOsv` now attaches `report.osv = { phase, targets, attempted, answered }`. "The request carried
`osv: true`" says we *asked*; only the counts can say we were *answered*.

- `covered` only when every eligible target was queried **and** every query got an answer — a "zero
  vulnerabilities" answer is an answer;
- `partial` with `osv-unanswered:<failed>/<attempted>` when a lookup went out and nothing came back, and with
  `osv-unqueried:<n>` when the budget or the finding cap stopped the loop early. The two are different facts and
  get different reasons: "we asked and got silence" is not "we never asked";
- `unknown` with `osv-budget-exhausted` when nothing went out at all — no evidence, not "partial evidence";
- `excluded` with `osv-no-target` when there was nothing queryable (no package.json, no exact version): the
  surface was not in play, which is not the same as covered;
- `partial` with `osv-phase-overran` plus the counts at the cut when the phase-level hard timeout stopped it.

Failed lookups are **derived** (`attempted − answered`), never stored: two numbers that can disagree will
disagree one day, and then nobody knows which one is true. For the same reason `phase` is created as `overran`
and only a normal return from `checkOsv` flips it to `ran` — when `withHardTimeout` cuts the phase the function
never returns, and the counters already inside the object are all that is left (facts up to the cut).

### Changed — deny mode's OSV is `excluded`, not "asked and unanswered"

The deny path runs synchronously and deliberately makes no network calls (P2-7). It used to report
`intel_osv: partial (osv-outcome-not-reported)`, which claimed we asked. Both OSV rows now report `excluded`
with `osv-not-run-sync`: a known "we did not ask" and an unknown "we asked and heard nothing" are different
facts, and the panel said the wrong one.

### Added — validation at the consumer, not trust in the writer

The counts cross a process boundary, so `guard/coverage.ts` treats them as untrusted input: non-finite counts
fall back to "not reported", `attempted` is clamped to `targets` and `answered` to `attempted`, and an
unrecognised `phase` is read as `overran` — never as "finished". New reason keys are translated in both
languages (`osv-not-run-sync`, `osv-budget-exhausted`, `osv-phase-overran`, `osv-unanswered`, `osv-unqueried`,
`osv-no-target`); the detail (`2/5`, `3`) stays attached after the translation.

### Notes

- **No engine-version bump.** The field is attached by the async `scanWithOsv` path only and never enters the
  report cache (`scan()` caches the static report), so old cache entries stay valid and nothing needs rescanning.
- Still open: the 8-dependency cap and range-pinned versions are documented boundaries of `deps_direct`, not
  statistics — that row does not reflect them yet; net/spawn interception still has no receipt oracle.

## [0.5.3] - 2026-10-31

Coverage, part 4: **an alarm becomes a row**. User-visible change — `esm-guard-coverage` no longer appears as a
yellow card. Nothing was dropped; the same fact is now stated where it can be stated precisely.

### Changed — C2 (ESM named-import blind spot) is a coverage row, not an alarm

The blind spot was never a "risk finding"; it is a statement about how much of one subject's runtime surface we
can see. Alarms are events, so it needed a persisted per-plugin dedupe store (`known-boundaries.json`), a session
fallback map, an official/third-party severity split and a debounced boot summary — all of it machinery whose
only job was to stop the same sentence from repeating. Coverage rows are state, so none of that is needed.

- `runtime_fs` / `runtime_net` / `runtime_spawn` for that subject become `partial` with reason
  `esm-named-import:<modules>`, and the row is tagged `acknowledged: true` only for official content anchors —
  the official/third-party distinction survives as a field instead of a severity.
- The scanner now reports **which** builtins were imported (`capabilities.esmNamedBuiltinModules`, engine
  `static-v27`), so only the affected surfaces are marked: a plugin importing `child_process` by name no longer
  implies the fs and net surfaces are partial. Without module names (old cache/old scanner) all three are
  marked — with missing data, say the worse thing, not the nicer one.
- Modules in the scanner's ESM-blind set that **no** runtime surface covers (`vm`, `worker_threads`) are
  deliberately not counted against fs/net/spawn. That blind spot is not caused by ESM, and blaming an unrelated
  surface would be a different lie; it stays visible in the N1 manifest. The nine surfaces have no "dynamic code
  evaluation" row — a real gap, now written down instead of being papered over by a coarse alarm.
- If the hook for a surface is merely missing (not stripped), no `partial` row is attached: "we never looked"
  (`unknown`) must not be talked over by "we looked partially".
- Deleted: `guard/known-boundaries.ts`, `hashCapabilities`, the session dedupe map, the boot boundary summary
  timer. The two registry rows stay on purpose — the registry is also the record of what a code meant, and the
  0.4.2 equivalence fixture still has to be expressible.

### Added — per-subject coverage (this is what made the convergence possible)

`VetStatus` used to hold **one** nine-row set for "the most recent scan"; scanning fifty packages meant the table
described the last one. It now keeps one set per subject (LRU, 64 subjects, 24 h shelf life) and `status.json`
carries the **worst row per surface across subjects**, tagged with the subject it came from:

- no majority vote, no averaging — one package with an unread file tree means `file_tree` is not `covered` for
  the installation;
- `coverageSubject` (a name) is only emitted for a single subject; for several, `coverageSubjects` (a count) is
  emitted instead. Labelling a fifty-package table with one package's name is the ambiguity 0.5.0 set out to fix;
- rows now carry `subject`, and when two rows tie on severity the **unacknowledged** one wins — an accepted
  boundary must not hide an unaccepted gap;
- capped `reasons` from multiple collectors on the same surface are unioned, not replaced: if the hook was
  stripped *and* the package bypasses it, both facts are true and dropping one of them would be a lie of
  omission.

### Fixed — three over/under-claims found while wiring it

- `runtime_net` ignored `http2` and `tls` hook targets: stripping either left the surface `covered` and only
  collapsed the global `runtime_hook_health`. Both are now in the net surface.
- `networkEgress: false` produced `runtime_net: unknown` — it is a deliberate choice, so it is now
  `unsupported` (`network-egress-off`). "We don't look" and "we were told not to" are different answers.
- The panel printed raw reason keys (`scan-skipped:3`). Reasons are now translated with the detail appended, and
  the tooltip says which package a gap came from and whether it is an accepted boundary.

### Known gaps (unchanged, both still open)

- `intel_osv` stays `partial`: the scanner does not report how many OSV lookups succeeded or failed, so "we
  asked" cannot be upgraded to "we got an answer". Needs a scanner-protocol statistic.
- Receipts still exist only for the N7 fs path; net/spawn interception has no receipt oracle yet.

## [0.5.2] - 2026-10-30

Posture and receipts, part 3 of 3 of the 0.5.x contraction. **No new detection** — the difference is what vet is
willing to claim.

### Added — effective posture (`status.json.effectivePosture`, panel)

Configuration saying "guard on" is not the same as the guard being on. Six enforcement surfaces (pre-load scan,
audit gate, runtime fs/net/spawn, N7 confirm block) are now each computed from four independent inputs:

```
desired   ← config        installed ← actually attached
supported ← this build    healthy   ← integrity heartbeat
effective = worst(desired ∧ supported, installed, healthy)
```

A lattice, not a state machine: nothing persists and nothing evolves. Six surfaces × sixteen input combinations
are enumerated in tests (96 cells). `desired ≠ effective` is shown on the panel and never silently rounded up to
"looks fine"; `off` (the user turned it off) is deliberately **not** reported as a gap, while `unsupported`
(this build cannot) and `degraded` (configured but not in effect) are kept distinct. When an input cannot be
observed the result is `unknown` rather than `false` — "we don't know" must not be rendered as "broken", and
certainly not as "enforced".

### Added — receipts that can be falsified

0.4.x had one way to say "blocked": the message vet wrote itself. Nothing could contradict it. N7 interception
now produces a receipt whose `applied` requires **all three**: the decision is `deny`, the interception point is
before the real boundary, and the original-call counter did not move. Anything else is `failed`, `not_requested`,
`not_covered` or `unknown`, and the alarm wording follows the receipt — "blocked" is only claimed when it holds.

The counter is a genuine oracle rather than a tautology: `noteAttempt()` fires where a block could be decided,
`noteForwarded()` fires immediately before the real function is called. Move the alarm after the original call
(the 0.3.9 bug class) and `applied` collapses to `failed` on its own.

### Fixed — review pass on the 0.5.x work itself

- **`file_tree` was claiming coverage while files were skipped.** The scanner emits `R8` meta-findings when a file
  is over budget, too large, or fails per-file processing; `sourceCount` stays positive in all those cases, so the
  surface read `covered`. It is now `partial` with the skipped count — the files most worth skipping are the ones
  an attacker would want us to skip.
- **`intel_osv` was claiming coverage it cannot observe.** The engine degrades silently on network failure, and
  the report carries no per-query outcome, so the host has no way to know whether advisory data arrived. The
  surface is now `partial` with reason `osv-outcome-not-reported` ("we asked" is not "we got an answer");
  `deps_direct` stays `covered` because handing the dependencies to OSV did happen. Tightening this needs the
  scanner protocol to report OSV statistics — recorded, not done.
- **Receipts were fabricating a `decisionId`** equal to their own id, implying a decision object that does not
  exist. 0.5.2 has no decision store, so the field is now omitted rather than invented.
- **`audit_gate` reported a gap on every fresh install**: a missing archive directory was treated as unreadable.
  A missing directory means the gate works (it will block, which is the point); only a real read error is a gap.
- **`postureOf` reported `unknown` for surfaces the user had turned off**; `desired: false` now short-circuits
  to `off` before observability is consulted.
- `probeQualification` read whole archive files to look at their first 16 KB; it now reads the head only.
- `requireAudit` asked two different questions (`hasAuditRecord` in one branch, the qualification state in
  another); both now go through the qualification state.

### Added — coverage in the `scan_plugin` report

The tool now returns the same nine rows. Its scope is the static surfaces only: runtime surfaces and the
transitive-dependency radar are left `unknown` (this is a one-shot scan, it says nothing about the runtime
defences). Agents auditing a package finally see what the verdict was built on — including skipped files and
unconfirmed advisory lookups.

### Notes

- Receipts cover the N7 fs path only, as planned; net/spawn interception still reports without a receipt.
- `operationId` is a monotonic counter per boundary, not a proof of anything by itself — it exists so a receipt
  can be matched to the call it describes.
- The panel additions are still verified by `typecheck:client` and the bundle build; this repo has no DOM render
  tests.
- 0.5.x is complete with this release: seven objects, one registry, one projector (0.5.0), qualification (0.5.1),
  posture and receipts (0.5.2).

## [0.5.1] - 2026-10-30

Qualification state machine, part 2 of 3 of the 0.5.x contraction. **No new detection** — the audit gate asks a
different question, and for every archive that existed before this release the answer is unchanged.

### Added — the one real state machine in 0.5.x

Qualification has persistent state, several writers (a reviewer, a content change, a revocation) and it changes
what is allowed. That is the test for "is this a state machine": intervention is a single guarded step, posture is
a lattice join. Only this one earned a transition table.

- `src/domain/qualify.ts`: 5 states × 9 events = **45 cells**, total function, no thrown branches — an undefined
  transition on the load path would fail a plugin load, which is worse than any wrong verdict.
- Two reductions against the review draft, both already decided in the design: `LEGACY_RECORD_ONLY` is not a state
  but `qualified.basis`, and `REVOKED` is not a state but an event landing in `unassessed` (state answers "what is
  allowed now", not "what happened before").
- **Dominating invariant, structurally enforced**: only `audit_passed` and `legacy_record_found` can reach
  `qualified`. Time, restarts, cache clears and config changes cannot raise it.
- Three failure axes stay independent: content change → `recheck_required`; audit-standard change → decided by the
  impact function (`impacts: false` keeps the qualification); runtime profile/guard change → **unchanged**. The
  last one is the mass-denial bug this design exists to prevent.

### Changed — the audit gate asks "may this load"

`requireAudit` used to check whether a file exists. It now reads a qualification state through
`probeQualification()` and admits on `canLoad()`. To keep today's behaviour identical, archives that predate the
new convention land in `qualified(basis=legacy)`; nothing is retroactively invalidated.

### Added — archive records may bind the bytes they reviewed

`AUDIT_PROTOCOL.md` now documents an optional `subject_sha256: <hex>` line in the archive body:

- present and matching → `qualified(basis=digest)`;
- present and **not** matching → `recheck_required`, and the alarm says the record exists but was written about
  different bytes (previously a file on disk cleared anything);
- absent → `legacy`, deliberately, so an upgrade never denies already-audited plugins.

This is a statement of what was reviewed, not a signature: whoever can write the archive can write a digest. Its
job is to stop a stale review from clearing new bytes.

### Notes

- The digest is only computed when the archive actually declares one — a plugin whose record predates this
  convention does not pay for a hash it will not use.
- If an archive declares a digest but the current one cannot be computed (root unresolvable, budget exceeded),
  the record qualifies as `legacy` with reason `digest-unverifiable` rather than being denied: an IO failure is
  not evidence of tampering.
- "Exception expiry" has no separate lifecycle in 0.4.x; it maps onto the revocation event (→ `unassessed`), and
  the 45-cell table covers it.
- `hasAuditRecord` keeps its historical meaning (used by upgrade-diff suppression and the audit centre); the new
  function answers the different question "is this record applicable to what is installed now".

## [0.5.0] - 2026-10-30

Semantic contraction, part 1 of 3: seven objects, one registry, one projector. **No detection change** — the
static rule set, the thresholds and the `verdict` computation are untouched, and the new projector is required to
reproduce the old alarm literals field-by-field on every path the test suite exercises (enforced in CI).

### Why this version exists

The plugin had grown to 15,670 lines across 75 files, and 63% of it sat in `src/guard`. The bloat was not the
number of detectors: it was that **every detector re-invented its own alarm projection at the detection site** —
37 sites each writing `{id, severity, source, kind, message, target, pluginHint, mergeKey, at}` and keeping eight
fields consistent by hand. Adding one detector meant editing three to five of them.

0.5.x replaces that with a small number of semantics that every detector must map onto. This release is the
plumbing half; 0.5.1 adds qualification, 0.5.2 adds posture and receipts.

### Added

- **Seven semantic objects** (`src/domain/types.ts`): subject, scoped snapshot, coverage, evidence, assessment,
  decision, receipt, qualification. Pure data — no IO, no clock, no imports from the rest of `src/`.
- **Runtime validation** (`src/domain/validate.ts`): length/array caps, enum checks, `NaN` timestamps rejected.
  The validators report, they never repair — silently filling a default turns "the data is broken" into "the
  data looks fine".
- **Alarm code registry** (`src/domain/kinds.ts`, 61 codes / 64 rows). The key is `(code, subject dimension)`, not
  `code`: `esm-guard-coverage`, `scan-fail` and `baseline-mismatch` all have a different severity for official vs
  third-party subjects. This is now expressed as rows instead of inline ternaries.
- **Projector** (`src/domain/project.ts`): derives `severity`, `source`, `mergeKey`, `pluginHint` from the
  registry so a detection site only supplies the facts. Merge-key shapes are enumerated (`none`, `code`,
  `code:subject`, `code:subject:extra`, `id`, `literal:`) after verifying that all four existing spellings are
  expressible — changing the format would silently invalidate every user's persisted "dismissed" entries.
- **`config.domainProjection`**: `shadow` (default) records the old literal and compares the projection against
  it field by field; `active` records the projection; `legacy` skips projection entirely.
- **TOCTOU re-check**: for non-official packages the guard captures a scoped snapshot (sorted path/size/content
  digest with per-file exclusion reasons) before scanning and recomputes it before allowing the load. A mismatch
  raises `snapshot-drift` (red, naming the changed files) and, in `deny` mode, refuses the load. Previously
  nothing tied "the bytes we scanned" to "the bytes being loaded": replace the content in between and the old
  report would clear the new code.
- **Coverage surface** (`coverage` in `/vet/status.json`): always nine rows. A surface nobody reported on is
  `unknown`, never `covered`; a disabled capability is `excluded`/`unsupported`, never `covered`. Runtime
  surfaces are derived from actual hook registration plus the integrity heartbeat, not from configuration.
- **Panel block** showing how many of the nine surfaces are covered, with the gaps spelled out. Unknown is
  deliberately not styled as "fine".

### Changed

- `AlarmSeverity` / `AlarmSource` / `VetAlarm` moved into `src/domain/types.ts`; `guard/status.ts` re-exports
  them. Field shapes are unchanged — they are part of the published contract.
- Third-party plugins now pay one extra full read of their own files per load (snapshot capture plus the drift
  re-check). Official packages are exempt: there are several hundred of them at boot, and they already have a
  content-trust anchor.

### Known gaps (deliberate, not forgotten)

- Scan-report-side `coverage` (the scanner wire protocol) is not part of this release; only `status.json` carries
  it. The guard-side model is in place.
- `esm-guard-coverage` still surfaces as an alarm. Converging it into a coverage row is a later step; until then
  the registry classifies it as coverage metadata only.
- Coverage is a single "last scan" view, not per-subject.
- The panel addition is verified by `typecheck:client` and the bundle build; this repo has no DOM render tests, so
  the layout itself is checked by eye.
- 0.5.1 / 0.5.2 are not implemented yet.

## [0.4.2] - 2026-10-30

DSH 0.2.1-rc.5 re-verification, plus a user-reported macOS false-positive fix. **No engine change** — rule set
and thresholds are untouched (`static-v26`, same as 0.3.13–0.4.1).

### Fixed — every macOS purge of a temp directory looked like credential destruction

Reported with a clean reproduction: on a hardened profile (`runtimeGuard: watch`) the panel produced **20 red
`fs-destroy` alarms in one burst, all unattributed**, with targets under `/private/tmp` and
`/private/var/folders/<xx>/<yy>/T`:

```
unlink(/private/tmp/.<name>.applescript.<pid>.<uuid>.tmpdir/<name>.applescript.tmp) + rmdir(…tmpdir)
unlink(/private/var/folders/<xx>/<yy>/T/dsh-workspace-changes-<rand>/index-<rand>/index)      + rmdir(…)
```

Both are the host cleaning up after itself: `fs-local`'s `writeFileAtomic` staging directory (commit by rename,
then `rm -rf`) and `@deepseek-ai/dsh-workspace-changes`'s `snapshotTree()` private git index (`mkdtemp('index-')`
under `os.tmpdir()`, removed in `finally`). Nothing user-owned or secret was touched.

Two independent causes, both in `isSensitivePath()`:

1. **The `private` keyword vs macOS canonical paths.** `sensitiveKeywords` contains `private`, and macOS
   presents `/tmp`, `/var`, `/etc` as `/private/tmp`, `/private/var`, `/private/etc`. Every write or delete under
   `/private/**` was therefore sensitive by keyword.
2. **`sensitiveRoots` prefix matching inverted the same fact.** `/private/var/db/x` does not start with `/var/`,
   so the root check silently missed it and only the keyword "happened" to catch it — removing the keyword
   alone would have *lost* `/private/etc` and `/private/var/db` while fixing `/private/tmp`.

The fix is the normalization the platform actually defines, applied where it belongs:

- **`stripMacPrivatePrefix` / `normalizePathForJudge` (path-utils).** Judgement now runs on dot-segment folding
  **followed by** the macOS `/private` fold, so `/private/etc/hosts` → `/etc/hosts` (root hit, as before) and
  `/private/tmp/...` → `/tmp/...` (no longer a keyword hit). Order matters and is pinned by tests:
  `/private/tmp/../etc/hosts` folds to `/private/etc/hosts` and *then* to `/etc/hosts` — still sensitive, so the
  fold cannot be used to launder a traversal. `/private` itself is left alone (it is a real directory; mapping it
  to `/` would equate "delete /private" with "delete the root").
- **The fold is gated on `darwin`.** `/private` is a macOS canonical prefix; on Linux/Windows a `/private/...`
  path is an ordinary directory, and folding it there would only manufacture hits. The platform is a parameter
  (defaulting to `process.platform`) so the darwin behaviour is testable on a Linux CI.
- **OS temp roots are exempt from write/delete judgement.** `/tmp`, `/var/tmp` and `os.tmpdir()` (on macOS
  `/var/folders/<xx>/<yy>/T`) are disposable by definition — DSH atomic-write staging, toolchain temp files and
  the workspace-changes git index all live there. The exemption applies to `mode !== 'read'` **only**: reads keep
  the segment/keyword judgement, so `/tmp/id_rsa` (a key copied into the temp area) is still a recon signal.
  `/var/db`, `/var/log`, `/etc`, `/usr` are not temp roots and still alarm. The list is
  `HookConfig.tempRoots` (default `/tmp`, `/var/tmp`, `os.tmpdir()`, materialized **once at module load** — a hot
  path does not re-read `os.tmpdir()`, and a plugin cannot change `process.env.TMPDIR` mid-run to widen the
  exemption surface). Candidates are validated by `isPlausibleTempRoot`: `TMPDIR=$HOME/.ssh` (or any `~/**/tmp`)
  is rejected, so a misconfigured or hostile TMPDIR cannot turn a credential directory into an exemption.
- **N7 confirm-block uses the same normalization.** Family-3 targets compared by exact equality (`/etc/hosts`,
  `/etc/sudoers`) and by prefix (`/etc/ssl`) were bypassable with the macOS spelling; they now normalize first.
- **Case is folded too, on macOS only.** macOS's default volume (APFS/HFS+) is case-insensitive, so `/ETC/hosts`
  *is* `/etc/hosts` — but `sensitiveRoots` compares prefixes case-sensitively, so a plain
  `writeFileSync('/ETC/hosts', …)` produced **no alarm at all** on macOS (`/ETC/...` misses `/etc`, and the
  `private` keyword does not apply). `normalizePathForJudge` now also lowercases on darwin (Linux/Windows keep
  exact case — `ext4` cannot even resolve `/ETC/hosts` to `/etc`, so folding there would only manufacture
  hits). The comparison inside `isSensitivePath` folds the configured roots the same way, so a root written as
  `/ETC` still matches. This is a *tightening*: writes to `/ETC/hosts`, `/ETC/sudoers`, `/ETC/ssl/...` are now
  family-3 `persistence-write`, and `/USERS/A/.SSH/ID_RSA` now matches the credential list (both sides of that
  comparison are normalized, otherwise a mixed-case `$HOME` would never compare equal).
- **Canary and honeypot matching now use the same normalization** (`isIntegrityPath`, `isHoneypotPath`).
  Lures/canaries are placed inside `~/.dsh` by default so they were never affected by `/private`, but a
  honeypot configured under `/tmp` (or a plugin that resolves `realpath`) could be spelled `/private/tmp/...`
  and silently miss. Both sides are normalized now — and the old trailing-slash trap (`roots: ['/x/']` could
  never match) is gone as a side effect. The temp-root exemption deliberately does **not** run before these
  checks: a canary or lure under a temp root still fires (pinned by a test).
- **Temp-root candidates must be absolute.** `TMPDIR=tmp` (relative) makes `os.tmpdir()` return `tmp`, a root
  that can never match an absolute event path yet could "accidentally" match a relative one — relative
  candidates are now dropped, and the Windows drive-letter form is accepted as absolute.
- **Official package catalog re-seeded for 0.2.1** (330 → 356 names, +26, zero removals). The generator now
  **unions** with the existing seed instead of replacing it: the seed's own contract says "names only ever grow",
  but a plain regeneration from the current release would have dropped `dsh-client-store`, `dsh-webhook`,
  `dsh-webhook-github` and `experimental-schedule-bundle` — a silent downgrade by re-seeding. New official names
  in 0.2.1 include `plugin-market`/`plugin-market-index`, `api-remote-access`, `working-directory`,
  `tool-working-directory`, `tool-schedule`, `web-deepseek-api`, `harness-dev-context`, `experimental-inspector`
  (+profile), `experimental-session-inspector`/`-search`/`-translator`, `client-ui-secret-mask` and
  `client-ui-entry-customization`; without them those packages would have been flagged
  `official-not-in-catalog` (yellow observation) purely because they are new.

### Tests — 20 new tests (`test/macos-private-temp-roots.test.ts`)

The reported four paths (write/delete, darwin) return `false`; `/ETC/hosts` is folded to `/etc/hosts` on darwin
(false on linux, so the gate is pinned both ways); relative `TMPDIR` candidates are dropped; `/private/etc/hosts`, `/private/var/db/x`,
`/var/log/system.log`, `~/.dsh/.credentials.yaml`, `/tmp/../etc/hosts` and `/private/tmp/../etc/hosts` still
return `true`; the Linux gate is pinned (the same `/private/tmp` path is *not* folded there); reads stay
exempt-free (`/private/tmp/id_rsa`, `/tmp/.ssh/id_rsa`); `resolveTempRoots` normalization/dedup and
`isPlausibleTempRoot` rejection of `$HOME/**.ssh/tmp` are covered; and `classifyOp` returns `null` for the
workspace-changes index purge while `/etc/hosts` deletion is still a red `fs-destroy`. One test goes through
the **real wrapper**: it swaps `process.platform` for `darwin` (restoring it in `finally`), drives
`unlink/rename/rmdir` through `patchModule` with the reported path sequence and asserts zero alarms, then
asserts `/private/etc/hosts` still produces a red `fs-destroy` — so the default `platform` parameter is proven to
be wired to `process.platform`, not just to the explicit test argument. Two more go through the same wrapper:
`/ETC/hosts` written under a simulated darwin becomes `persistence-write` (and stays silent under linux), and a
honeypot under `/tmp/hp/` plus an integrity canary at `/tmp/canary.yaml`, both touched via their
`/private/tmp/...` spelling, still produce `honeypot` + `integrity` — proving the temp exemption cannot swallow
the two highest-confidence signals. Five existing tests that
used `mkdtemp()` under `/tmp` as a stand-in "user directory" now state their intent explicitly (`NO_TEMP_ROOTS`
or a repo-local scratch dir) instead of silently depending on `/tmp` not being exempt.

### Changed — DSH 0.2.1-rc.5 re-verification

`dshCompat.tested` stays `^0.1.1-rc.1 || ^0.2.0-rc.2 || ^0.2.1-rc.2`, deliberately: npm's prerelease gate lets
a `0.2.1-rc.*` version through any comparator sharing its `major.minor.patch`, so `rc.5` is already inside the
declared range — widening or narrowing it for a patch-level prerelease bump would only make the declaration less
honest. The `note` field records the actual version this round was verified against.

- devDependencies moved to the rc.5 declarations (`dsh-llm`, `dsh-session`, `dsh-tools`); typecheck is clean, so
  no call site in vet's import surface changed.
- **rc.5 turned `dsh-tools`' runtime dependencies into exact peers.** `@deepseek-ai/dsh-scope`,
  `dsh-agent`, `dsh-ptc-runtime`, `dsh-system-prompt`, `dsh-user-approval`, `dsh-sandbox`,
  `dsh-sandbox-policy` and `dsh-working-directory` (all `0.2.1-rc.5`) are now peers of `dsh-tools`, so a dev
  install that only bumps `dsh-tools` resolves `@deepseek-ai/dsh-scope` at import time and every test that loads
  `dsh-tools` fails with `Cannot find package '@deepseek-ai/dsh-scope'`. They are therefore listed explicitly in
  `devDependencies` (dev-only; consumers are unaffected) so a plain `npm install` reproduces the tree — no
  `--legacy-peer-deps` needed in the committed lockfile.
- Live host check (rc.5): `/vet/status.json` reports `dshVersion: "0.2.1-rc.5"`, `compat: "ok"`, the shield
  scans the profile (77 packages), and the client slot (`conversation.session.header.actions`) plus the locale
  `register(ns, dicts)` API that the panel needs are unchanged in rc.5.
- rc.5's own temp protocols were the trigger for the fix above: `dsh-workspace-changes` builds its scratch under
  `join(tempRoot, 'dsh-workspace-changes-')` with `tempRoot: tmpdir()` and creates a private index with
  `mkdtemp(join(scratch, 'index-'))`, i.e. exactly `os.tmpdir()` on macOS — which is why the report surfaced now.

## [0.4.1] - 2026-10-25

> 0.4.0 was an internal pre-release number that never reached npm; 0.4.1 is its first public release.

Automatic update-adaptation notice, in two layers, plus a shield fix that makes a scan verdict answerable.
**No rule or verdict change** — rule set and thresholds are untouched (`static-v26`, same as 0.3.13–0.3.18).

### Added — "this DSH is newer than what VET was verified against" is now visible

The gate is deliberately **not** "DSH released a new version". It is: *does the newest VET on the registry
declare that it has been verified against the DSH you are running?* That formulation satisfies both
requirements at once — when we have not shipped an adapted version the panel stays silent (it never claims an
adapted version exists); when we have, users on an older VET are told so.

- **Offline compatibility layer (no network, always on).** Each release declares the DSH range it was verified
  against in a new `dshCompat.tested` field. At runtime vet reads the host DSH version and, if it falls outside
  that range, shows a panel warning that compatibility is unverified. This is the higher-value half: it works
  with no network at all.
- **Online layer (throttled, fail-quiet).** At most once per 24 h, on the shield's existing 5 s poll, vet asks
  `registry.npmjs.org` for the latest VET's `dshCompat.tested`. An upgrade is advertised **only** when a newer
  version exists *and* it declares that it covers the running DSH. Any failure — offline, HTTP error, oversized
  or malformed body — is silent and never fabricates urgency.
- **`dshCompat` is a dedicated field, not `peerDependencies`.** The peer range only expresses module-API
  dependencies: measured across 0.3.16/0.3.17/0.3.18 it is byte-identical, and `0.2.0-rc.2` already satisfies
  it — so "peers satisfied" can neither prove nor detect adaptation. Vet's real boundary also includes
  `cordis.patch.yml` insert-row-id semantics, the client slot contract, and denoise patch anchors, none of
  which peers cover.
- The **offline layer stays live in `deny` mode**; only the network call is suppressed (report-only egress,
  same P2-7 constraint as the rest of vet). `updateCheck: false` disables both layers.
- **The quiet state auto-hides after 20 minutes.** The card's steady state ("verified for this DSH" /
  "up to date") says the same thing every time, so it is a one-off notice rather than a live gauge: it is shown
  for 20 minutes from when it was **first seen** (tracked in `localStorage`, so it survives reloads and host
  restarts), then collapses and stops occupying the main panel. The states that carry actual news —
  `out-of-range` (compatibility unverified) and `update-available` — **never** auto-hide, are unaffected by the
  window, and still appear when storage is unavailable (private mode / quota / disabled), so a storage failure
  can never swallow a real warning. The message signature deliberately excludes `latestVersion`, so a
  registry-side bump that does not change the card's content cannot re-pop it. Collapsing loses no information:
  the same verdict stays reachable from the *About* panel, which renders the **same** presentation object as the
  card (single source, so the two cannot drift).
- Zero new egress destinations: `registry.npmjs.org` is already in vet's declared-host list (from
  `registry-verify.ts`). The **new** behaviour is periodic scheduling.

### Added — `src/guard/update-card.ts` (quiet-window policy, shared by client and tests)

The hide policy is a pure, DOM-free module so that the server-side tsconfig (which has no DOM lib) and the
client build can both compile it, and so unit tests can drive it directly — the same single-source discipline
as `guard/shield-shape.ts`. It owns three things: `isUpdateNews` (which states never hide),
`updateCardSignature` (what counts as "the same message"), and `updateCardPresentation` (label/note/accent
selection, so the main card and the About panel cannot render different text for the same state).

### Added — `src/guard/dsh-compat.ts`, a zero-dependency semver subset

vet deliberately carries **no** runtime `semver` dependency (see `version-diff.ts`), so range evaluation is a
minimal implementation supporting `||`-separated AND groups with `^ ~ >= > <= < =` and bare versions, including
npm's prerelease gate. It is **differentially tested against `semver@7`**: 4,160 generated cases plus an
edge-case pass (2,490 more) agree with npm, the single deliberate divergence being malformed input
(`'^0.2.0-rc.2 ||'`) where npm's own `satisfies` and `validRange` disagree with each other.

### Added — `src/guard/update-check.ts`

Host-version detection uses `ctx.baseUrl` (the profile directory) as its primary anchor, then `process.argv[1]`,
then an upward `package.json` walk, then vet's own location; every anchor failing yields `''` and **never** an
"out of range" verdict, so the offline layer cannot produce false alarms. Throttling state and the last remote
answer persist atomically (0600) to `~/.dsh/vet/update-check.json`.

### Security — no one-click upgrade, by design

The panel shows the version, the declared verified range, a **copyable** command, and the data source. It
deliberately provides no upgrade button: upgrading would require vet to write its own install directory and
spawn `npm`, a large new attack surface for a security plugin, and the common install shape here is a symlink
(`profiles/web/node_modules/@jieai/dsh-plugin-vet -> ~/1q/plugin-vet`) where an "upgrade" would be meaningless.
The source line (`registry.npmjs.org`) is shown so an upgrade prompt cannot be used as a phishing surface.

### Fixed — pre-release review pass

A full re-read of the new surface (rather than of the test results) turned up three defects and a few
documentation drifts, all corrected before release:

- **Symlink-safe store write.** `savePersisted` used a bare `writeFileSync` on a temp name containing a fixed
  PID. A same-user process could pre-plant `update-check.json.tmp.<pid>` as a symlink to an arbitrary target,
  and the default `'w'` flag follows links — the JSON would be written straight through, destroying the target.
  It now uses `writeTmpExclusive` (exclusive `'wx'` create, retried after unlinking a pre-planted entry),
  the same discipline every other vet store writer already follows (`scan-summaries`, `stats`, `version-diff`,
  `known-boundaries`, `official-catalog`, `content-baseline`, and the 0.3.9 SEC-5 fix in `status-route`).
  In practice the payload is small and non-secret, but the inconsistency was a real defect and the fix is free.
- **Removed a dead export.** `peekUpdateView()` had no caller anywhere (not in `src/`, `test/`, `scripts/`,
  or the client bundle) and kept a write-only `lastView` module variable alive. Both are gone;
  `getUpdateView()` remains the single entry point.
- **Added the missing `status.json` wiring tests.** The changelog asserted "deny mode ⇒ zero fetches", but no
  test exercised the route. Four tests now drive the real `registerStatusRouteOnce` handler: `update` present
  under default config, absent under `updateCheck: false`, still present in `deny` mode with the fetch count
  measured at **0**, and one genuine dispatch once the throttle window has elapsed.
- **Honesty fix in the card's own copy (found in the same pass).** The `uptodate` presentation branch is
  reachable *only* when compatibility is **not** determinable (the offline layer already returns
  `out-of-range` and `ok` before it), yet it reused the "up to date **and verified against DSH …**" sentence —
  so an unknown state was rendered as a verified one, and with an unreadable DSH version the placeholder came
  out empty ("verified against DSH ."). It now uses a dedicated honest string that says VET is current but the
  verification status could not be confirmed. The original text was preserved faithfully from the pre-0.4.1
  implementation and had been locked in by a test asserting the wrong behaviour; that assertion is replaced.
- **Documentation drift.** `scanSurface` still claimed `current static-v20` (the engine is `static-v26`, and has
  been since 0.3.13) in both READMEs; `updateCheck` was missing from the Config table; the store-file lists did
  not mention `dismissed-alerts` or `update-check`; and `docs/ARCHITECTURE.md` had no entry for the new store
  file or the `status.json` → `update` field. All corrected.

### Changed — DSH 0.2.1 re-verification

DSH moved to the `0.2.1-rc.*` line while 0.4.1 was waiting for release. `dshCompat.tested` is now
`^0.1.1-rc.1 || ^0.2.0-rc.2 || ^0.2.1-rc.2`, covering both `0.2.1-rc.2` (npm `latest`) and `0.2.1-rc.3`
(npm `next`, the version this round was run against). Each was installed as the devDependency tree and passed
the full gate — typecheck against its declarations and 1,284 tests — before the range was written. The extra
range is needed because `^0.2.0-rc.2` cannot admit a `0.2.1-rc.*` version: npm's prerelease gate only lets a
prerelease through when a comparator shares its `major.minor.patch`. Two host changes touched vet's surface:

- **`@deepseek-ai/dsh-invariants` was removed from the DSH family in 0.2.1.** No package in the 306-package
  install closure references it. vet's package-level invariant was already a probe that returns early when
  `ctx.invariants` is absent (the service is optional in cordis), so nothing changes at runtime; the peer is
  now `optional` and no longer a devDependency, so a profile install does not pull a copy of a package the
  host no longer ships.
- **`@deepseek-ai/dsh-client-ui-slots` is no longer a standalone client module.** The 0.2.1 boot graph has 71
  module ids and no `dsh-client-ui-slots`; the `slots` service is provided by `dsh-client-ui-renderer`, which
  re-exports the same `SlotRegistry`. `dsh.client.inject` now names the renderer. The surface vet uses is
  unchanged: `inject(key, cb)` / `register(spec, component)` keep their signatures and
  `conversation.session.header.actions` is still declared by `dsh-client-ui-conversation`.

Everything else vet imports moved compatibly: `dsh-tools` drops the unused `ToolPresentationMode: 'both'`
member, and the rest of the diff in `dsh-tools`/`dsh-session`/`dsh-llm` is documentation. Typecheck against the
rc.3 declarations is clean, and no call site changed. Verified on the live host: `status.json` now reports
`dshVersion: 0.2.1-rc.3` with `compat: ok`; before the range update the same host reported `out-of-range`,
which is exactly the offline layer doing its job.

### Fixed — a scan verdict is now a notification you can actually answer

The 0.2.1 re-verification exposed a dead end that had existed since the first scan echo: **the shield could turn
yellow with nothing to dismiss.** On this host several official packages pin `zod@4.4.3`, a version genuinely
affected by `GHSA-mrhx-c7xc-m3w5` / `CVE-2023-54404`; the verdict was `suspicious` (correct), and the level was
raised implicitly by `lastScan.verdict !== 'clean'` — so `alarmCount` stayed `0`, the alarms list stayed empty,
and "dismiss" had nothing to act on. The only ways out were to disable vet or to downgrade the finding, and
downgrading would have hidden a real advisory.

- **Scan verdicts are first-class alarms.** `VetStatus.noteScan` now records a `kind: 'scan-verdict'` alarm
  (`suspicious` → yellow, `critical` → red) through the existing ring buffer, dedupe, TTL and dismiss paths.
  `lastScan` remains in `status.json` as a display echo only. `level` is derived from live, non-dismissed
  alarms — nothing else.
- **One row per advisory, not per package.** This host has **54** official packages pinning the same
  `zod@4.4.3`, so per-package rows would have filled the 20-slot buffer instantly and required 54 dismissals.
  The official + OSV-dependency case therefore aggregates by `(advisory set, dependency, verdict)`: one row, `×N`
  in the panel, "本机多个官方包" in the text, and the row retracts once its last member re-scans clean.
  Third-party packages are **never** aggregated — the same CVE in a third-party package keeps its own row, so
  dismissing the official noise can never hide a third-party finding.
- **The message carries the evidence, dependency first.** An OSV hit on a declared dependency reads
  `依赖 zod@4.4.3 命中已知漏洞 GHSA-mrhx-c7xc-m3w5（CVE-2023-54404） → … 判定 suspicious（80 分）`, so the
  first 64 characters (the panel's collapsed-row limit) already say it is the dependency's problem, not the
  package's own code. Official packages get the corresponding advice (usually fixed upstream) and every row
  says that dismissing stops it counting toward the shield.
- **Dismissing silences that evidence, not the plugin forever.** The alarm id carries an evidence fingerprint
  (verdict + rule codes + OSV coordinates). The same evidence rescanned folds into the dismissed row; a **new**
  advisory, a newly added vulnerable dependency, or a changed rule set produces a new id and re-alerts. Dismiss
  state persists in `dismissed-alerts.json`, as before.
- **Every advisory counts, not just the first.** `checkOsv` can return up to ten findings for one package; the
  echo used to take the first, so a second advisory on the same dependency was neither named nor in the
  fingerprint — dismissing the first would have hidden it permanently. The fingerprint and the aggregate id now
  carry the whole sorted advisory set (the text names the first and says "等 N 条"), so a second advisory
  starts a new row even when the first has been dismissed.
- **A changed verdict replaces the old row instead of stacking.** A re-scan that is still non-clean but with
  different evidence (new advisory, dependency upgraded, another problem left) drops the previous row
  immediately. Before, both rows stayed until the 24 h TTL: the panel showed the same package twice, and the
  stale row still pointed at an advisory that had already been fixed.
- **A clean re-scan retracts its own verdict.** `noteScan` with `clean` removes that package's live
  `scan-verdict` alarm. An unrelated package scanning clean no longer erases another package's verdict — the
  old single-slot `lastScan` did exactly that, which was its own bug.
- **The scanner names the dependency.** `checkOsv` appends `（依赖 zod@4.4.3）` when the hit is on a declared
  direct dependency and writes structured coordinates into `finding.evidence`
  (`id=…;alias=…;dependency=…`), so the guard never parses prose. Rule codes and verdicts are unchanged
  (engine stays `static-v26`); only the OSV finding's message and evidence are richer.

Verified end to end against the installed `@deepseek-ai/dsh-agent-loop` with real OSV: verdict `suspicious`,
alarm text starts with `依赖 zod@4.4.3 命中…`, shield yellow, one dismiss → green.

### Fixed — second review pass (true positives only)

- **A plugin named `osv` could wipe the whole aggregate row.** Alarm ids shared one flat namespace, and
  retraction matched by string prefix, so `scan-verdict:osv:` was both "the aggregate prefix" and "the prefix
  of an object called osv": one clean scan of a package by that name erased the row that says 54 official
  packages carry a live advisory. Ids are now structurally tagged (`scan-verdict:plugin:<name>:…`,
  `scan-verdict:tool:<name>:…`, `scan-verdict:agg:osv:…`), and "is this an aggregate row" is a property of the
  id, not a guess about a name. The same tagging stops a tool whose name matches a package (`workflow`,
  `run_code`) from retracting that package's alarm.
- **A dismissed yellow observation silently pre-approved a later red.** Dismissals are keyed on the merge key,
  which is constant for the upgrade-diff / n3 / canary buckets: dismiss one benign info notice and a future
  red (new exec or network capability) was recorded but folded into the collapsed "dismissed" section — green
  shield over a red event. `record()` now un-folds and clears the persisted dismissal when the same key
  escalates to red.
- **The update card hid the fix behind the workaround.** When the running DSH was out of the verified range
  *and* a newer VET declared it covers that DSH, the card said only "roll DSH back": the upgrade command was
  gated on the `available` tone, which the `out` branch had already replaced. It now names the covering
  version, and the command block is gated on the online verdict instead of the card's tone.
- **Two "unknown" values were reported as facts.** An unparseable DSH version was rendered as "out of the
  verified range" (a fabricated compatibility alarm), and an unparseable registry version was reported as
  "you are up to date". Both now resolve to `unknown`.
- **The online layer could stop for years.** A `lastCheckedAt` in the future (clock stepped back, VM restored,
  store synced from another machine) satisfied the throttle forever; a negative elapsed time now means
  "check again".
- **The store read trusted its path.** Only the write side was hardened against pre-planted paths:
  `update-check.json` symlinked to a FIFO blocked the synchronous `/vet/status.json` handler (freezing the DSH
  web event loop), and a symlink to a large file was an unbounded read. Reads now require a regular file and
  are capped at 64 KiB.
- **A raw i18n key could be printed.** When the tested range is undeclared the presentation puts the *key*
  `update.rangeNone` in a placeholder; both panels now resolve such values through `t()`.
- **Test hygiene.** The positive online-gate assertion no longer depends on this machine's
  `~/.dsh/profiles/web` (a throwaway profile is built per test), the fail-quiet sub-cases each get a fresh
  store (two of the three were being throttled and never ran), and `runtime-guard` reads the expected version
  from `package.json` instead of a literal.

### Fixed — after the first Windows back-port (0.4.1, post-`871e7b0`)

- **Changing the alarm ids silently un-dismissed what the user had already dismissed.** The namespace tagging
  above was the right fix, but it changed the *string* of every aggregate id, and dismissals are stored by id:
  a CVE the user had answered last week came back as a brand-new yellow alarm, and answering it again left the
  same advisory in the store **twice** (measured on this machine: `scan-verdict:osv:GHSA-mrhx-…` and
  `scan-verdict:agg:osv:GHSA-mrhx-…` side by side). `dismissed-alerts` now rewrites legacy ids on load, so a
  dismissal survives the rename. The migration is deliberately conservative: only the 5-segment old aggregate
  form is rewritten; the 3-segment `scan-verdict:<name>:<digest>` form is **not**, because the old format did
  not distinguish plugin rows from tool rows and guessing `plugin:` there would turn "I dismissed a tool
  result" into "I pre-approved a red from a same-named package" — the same aliasing this release just removed,
  pointing the other way. When both keys exist the later `dismissedAt` wins and a `reason` on either is kept.
  Malformed entries on disk are carried through untouched: throwing there would be caught upstream and degrade
  the whole store to empty, losing *every* dismissal.
- **The About panel showed a version baked at build time.** It was the only always-visible version number
  (the "version & compatibility" card collapses after 20 quiet minutes), and it came from a `__VET_VERSION__`
  define while the card's own header used the live `update.currentVersion` — two sources for one fact, so a
  browser holding an older bundle showed a stale number next to a current one. The About panel now prefers the
  server-reported version and keeps the define only as the fallback for backends that do not report it.
- **Windows back-port (`871e7b0`, from the Windows checkout).** `detectDshVersion` hand-stripped `file://`
  from the caller's `ctx.baseUrl`, which on win32 leaves `/C:/…` (an extra slash before the drive letter) so
  `createRequire` cannot find the host — it now goes through `fileURLToPath` (and POSIX's single-slash
  `file:/…` form is handled by the same call). The symlink-preplant store test now probes symlink capability
  and skips where Windows cannot create one without developer mode, instead of failing.

### Tests

`test/dismissed-id-migration.test.ts` (4 tests) pins the dismissal-id migration: the legacy 5-segment aggregate
form is rewritten, the new form is idempotent, the ambiguous 3-segment object form is left alone on purpose,
a store holding *both* keys merges to one entry (later `dismissedAt`, `reason` preserved, and the next write
persists the merged shape), and malformed values on disk are carried through instead of taking the whole store
down with them.

`test/update-card.test.ts` (23 tests) covers the quiet-window policy: the news/no-news split, the 20-minute
boundary (and that the constant really is 1,200,000 ms), re-timing on a changed message, the
`latestVersion`-excluded signature (a registry-side bump must not re-pop the card), clock skew, the
corrupted-record parser (`parseSeen` — non-object, bad JSON, missing/mistyped fields and a non-finite timestamp
all degrade to "first seen"), the storage-failure posture (no storage ⇒ real news still shows, quiet state
degrades to always-show rather than to hidden), and the presentation precedence/placeholders shared with the
About panel.

`test/update-check.test.ts` (24 tests) covers range evaluation incl. the prerelease gate, the offline layer's
`unknown`-never-alarms behaviour, the online gate (newer-but-undeclared ⇒ **not** advertised), throttling,
single-flight, fail-quiet on HTTP/oversize/parse failures, cross-process persistence, the pure-offline
switch, and a symlink-preplant regression on the store temp path (verified to fail against the
previous implementation). Four further tests in `test/runtime-guard.test.ts` cover the `status.json` wiring end to end:
`update` present under default config, absent under `updateCheck: false`, still present in `deny` mode while
the fetch count stays at **0**, and one real dispatch when the throttle window has elapsed.

`test/scan-verdict.test.ts` (36 tests) covers the scan-verdict alarm: the dependency coordinate appears before
the panel's 64-character fold, self-hits never fabricate a dependency, the official/non-official advice split,
the evidence fingerprint (stable across rule order; changes on a new advisory, dependency or verdict), the
end-to-end dismiss path through `VetStatus` (yellow → dismiss → green, and the same evidence rescanned stays
green), re-alerting on new evidence after a dismissal, clean-rescan retraction (own package only), the
`lastScan`-no-longer-raises-level invariant, TTL expiry, critical → red, and tolerant parsing of the
cross-process `evidence` payload. The aggregation block also pins the member bookkeeping that the review round
caught: a single-member row retracts when its only package rescans clean, cleaning the *later*-scanned member
first cannot drop a row that another package still supports, `×N` stays the count of affected packages even
when scans are spaced beyond the 60-second dedupe window, repeated scans of the same package never inflate it,
and a verdict id that changes shape (dependency hit → self hit) takes its old aggregate row with it.
`test/scanner.test.ts` gains a case proving an OSV hit on a declared
dependency is named in the message (`（依赖 zod@4.4.3）`) and carried structurally in `evidence`.

## [0.3.18] - 2026-09-30

DSH 0.2.0-rc.2 re-verification (no code change was required by the upgrade), a semantics fix for the
shield's "plugins scanned" statistic, and devDependency tracking. **No engine change** — rules and verdicts
are untouched (`static-v26`, same as 0.3.13–0.3.17).

### Fixed — the shield's "scanned" counter counted scan *events*, not plugins

- `stats.scannedCount` was a monotonic event counter: every auto-scan incremented it, so each DSH restart
  re-counted the same plugins. On this host it had reached **6001** while only **77** distinct packages had
  ever been scanned — identical to the deduped name sets in `capabilities.json` and `scan-summaries.json` —
  which made the panel number unreadable.
- `incrementScanned(name)` now dedupes by package name. The set is persisted as `scannedPlugins` and
  `scannedCount` is **derived** from it; the stale numeric field is deliberately ignored on load, so the
  count **self-heals on the next ordinary restart**. The previously planned "stop DSH and edit the file"
  window proved unnecessary *and* ineffective: the running process holds the counter in memory and rewrites
  the file on its 5 s poll, so a file-only edit is reverted within seconds (measured — a sentinel value
  survived one poll and was overwritten by the next).
- The label `stats.scanned` becomes **Plugins scanned** / 「已扫描插件」 so the number cannot be misread as a
  restart-inflated event count.
- Persistence is now dirty-flagged: the scan-name set makes `stats.json` ~25× larger, so the 5 s shield poll
  no longer rewrites it when nothing changed. The loss window (≤1 poll) is unchanged.
- `test/v020-features.test.ts` covers dedupe (same name twice → 1), empty names, and legacy-file self-heal
  (a 0.3.17 file with `scannedCount: 6001` loads as 0 while keeping its alarm/block counters).

### Changed — DSH 0.2.0-rc.2 verified; devDependencies follow it

- The rc.1→rc.2 delta on vet's surface is **additive-only**: `@deepseek-ai/cordis` is untouched (still
  `4.0.4`); `dsh-tools`, `dsh-session`, `dsh-invariants`, `dsh-client-ui-slots` and `dsh-client-locale` differ
  from rc.1 only in `package.json`; `dsh-client-ui-conversation` adds six `ask.*` locale keys plus an
  equivalent `slots` refactor; `dsh-llm` adds one `MessageSourceMap` member. The four packages vet patches at
  runtime (`dsh-atomic-write`, `dsh-storage-json`, `dsh-config-editor`, `dsh-credentials-local`) are
  byte-identical, so no denoise anchor moved. The declared peer range already admits `0.2.0-rc.2` (measured),
  and the devDependencies now track it.
- Verified live on the restarted 0.2.0-rc.2 host: 76 of 77 scan records are rc.2 and all clean, and vet's
  client module (`rev=d812aebf546d`) is served inside the rc.2 plugin bundle. `@deepseek-ai/dsh-settings-file`
  is still absent from the family after `0.1.6-alpha.2`, matching the guard comments.
- **Install note**: `dsh-tools@0.2.0-rc.2` declares eleven exact-version peers, so bumping the DSH
  devDependencies needs a fresh resolve (`package-lock.json` + `node_modules`); an incremental `npm install`
  fails with `ERESOLVE`. This is how the `0.2.0-rc.1` tree was produced as well.

## [0.3.17] - 2026-09-29

Correctness fix in the `vet-gate` CLI plus documentation accuracy. **No engine change** — static rules and
verdicts are untouched (`static-v26`, same as 0.3.13–0.3.16).

### Fixed — `vet-gate` truncated its JSON whenever stdout was a pipe

- `src/gate-cli.ts` printed the result and called `process.exit()` in the same tick. On a **pipe** (as opposed
  to a TTY or a file redirect) stdout writes are asynchronous, so the un-drained queue was discarded:
  measured on the shipped 0.3.16 build, a large package's JSON was cut to **65 536 bytes — exactly one pipe
  buffer** — and was no longer parseable. Anything that captures stdout (`vet-gate … | jq`, CI collection,
  programmatic callers) therefore received corrupt data. Redirecting to a file hid the bug (synchronous
  writes), which is why it survived unnoticed.
- The CLI now waits for the write callback (data handed to the kernel) before exiting, for stdout and stderr
  alike. Measured after the fix: the same package emits its full 153 310 bytes and parses. Exit-code
  semantics are unchanged (0/1/2), and `EPIPE` (e.g. `| head`) still terminates quietly.
- Regression test `test/gate-cli.test.ts` reproduces the original condition with a deliberately slow
  consumer (a >1 MB scan payload through a paused stdout pipe): it fails against the old implementation with
  `Unterminated string in JSON` and passes now.

### Changed — documentation matched to the 0.2.0-rc.1 measurements

- `docs/ARCHITECTURE.md` §4.5b gains the 0.2.0-rc.1 re-measurement: all **288** installed official packages
  through the same gate entry point → **4 non-clean** (3 `suspicious`: `cordis`, `cordis-plugin-loader`,
  `schemastery`, every hit in authored `src/**`; 1 `critical`: `libreoffice-kit-wasm`, `process.exit` in its
  authored root `build.mjs`). The 11 packages the 0.3.16 seed added all scan clean, and the four are
  host-internal/toolchain packages rather than plugin entries, so none is auto-scanned live.
- Two guard comments (`src/guard/runtime-patch.ts:108`, `src/guard/runtime-denoise.ts:189`) cited
  `@deepseek-ai/dsh-settings-file`, which left the family in 0.2.0-rc.1. They now name the actual
  `withFileLock` writers — `dsh-credentials-local`, `dsh-config-editor`, `dsh-app-boot` — and record that
  settings persistence moved to `dsh-storage-json`'s own `.<uuid>.tmp` (no lock protocol). Behaviour is
  unchanged: the rules match shapes, not package names.

## [0.3.16] - 2026-09-29

DSH 0.2.0-rc.1 sync. DSH's boot preflight (`evaluatePluginCompatibility` in `dsh-app-boot`) reads a plugin's
`peerDependencies` for every `@deepseek-ai/dsh` / `@deepseek-ai/dsh-*` entry and refuses to mount the bundle unless
the running runtime satisfies it. Vet was therefore skipped at boot on the upgraded runtime: `^0.1.1-rc.1` expands
to `>=0.1.1-rc.1 <0.2.0-0`, and semver excludes a prerelease of the caret's own upper bound, so `0.2.0-rc.1` is not
satisfied. Reproduced against the shipped gate function before touching anything: old manifest → BLOCK, new
manifest → PASS. No engine-version bump — static rules and verdicts are unchanged (the catalog is data, not a rule).

### Changed — peer ranges admit both families, on measured API compatibility

- `@deepseek-ai/dsh-{invariants,llm,session,tools}` peers are now `^0.1.1-rc.1 || ^0.2.0-rc.1`. The union keeps
  older runtimes installable (npm `latest` for this family is still `0.0.1-rc.1`; `0.2.0-rc.1` ships under `next`)
  while admitting the new line. Range behaviour measured on the shipped gate: `0.1.1-rc.1`, `0.1.7-rc.1`,
  `0.1.7-rc.2`, `0.2.0-rc.1`, `0.2.1-rc.1`, `0.2.1` → PASS; `0.1.0-rc.9`, `0.0.1-rc.1`, `0.3.0-rc.1` → BLOCK.
- **Assessed, not assumed**: diffing the 0.1.7-rc.1 → 0.2.0-rc.1 declaration surface shows `dsh-invariants`
  byte-identical, `dsh-tools` additive (`ask` decisions gain an optional `displayReason`), `dsh-session` additive
  (`toolHistory()`, `ToolCallRecovery`, new `tool-history` module), `dsh-llm` additive — **no removed export in any
  of the four**. Vet's own surface is `defineTool` plus the `tools`/`skills` services and the `tools/execute` event;
  the browser half consumes `slots.inject` / `slots.register` / `locale.register`, all unchanged, and the
  `conversation.session.header.actions` slot still exists in 0.2.0-rc.1's contract.
- devDependencies moved to `^0.2.0-rc.1` so CI typechecks the real new API; the whole exact-pinned upstream peer
  closure installs at 0.2.0-rc.1. `npm run typecheck` is clean and the full suite is green against those packages
  (84 files, 1232 passed / 1 skipped). The host bundle keeps `@deepseek-ai/dsh-tools` external, so `defineTool`
  resolves to the runtime's copy rather than a bundled one.

### Changed — official catalog seed covers the 0.2.0 family

- Regenerated: **319 → 330 names** (+11, no deletions) — telemetry (`dsh-otel`, `dsh-host-product-telemetry-otel`,
  `dsh-client-product-analytics`), shortcuts (`dsh-client-shortcuts`, `dsh-client-ui-shortcuts`),
  `dsh-client-ui-settings-session-log`, `dsh-experimental-auto-review`, `dsh-experimental-schedule-bundle`,
  `dsh-llm-deepseek-account`, `dsh-llm-deepseek-api-key`, `dsh-util-code-language`. Without this, each of the new
  family's packages raises an `official-not-in-catalog` yellow on first scan.
- The local `dsh-src` source tree still sits at 0.1.0-rc.5 (GitHub fetch blocked), so the seed is the **union** of
  that tree with the 0.2.0-rc.1 install tree: a superset, never a shrink (verified: zero names lost). Keeping a
  retired name does not weaken the tier — an in-catalog name whose hash is not the official one grades exactly like
  an unknown name (yellow).

## [0.3.15] - 2026-09-25

Live regression while validating 0.3.14: the panel reported `vet-store-tamper` (yellow) —
"vet 存储文件被外部改写 … 疑似进程内插件篡改 vet 状态". Investigation showed the rewriter was **vet's own test
suite**: `vitest run` had written six fixture capability records into the real `~/.dsh/vet/capabilities.json`
(plus eight fixture summaries, `stats.json` and `forensics/evil-plugin-*.jsonl`), and the live host then honestly
reported the byte mismatch — with the wrong attribution. Two defects, both fixed here. No engine-version bump:
static rules and verdicts are unchanged.

### Fixed — tests can no longer write the user's production store

- **Reproduced** with a sandboxed `HOME`: a full suite run created `$HOME/.dsh/vet/{capabilities,scan-summaries,stats}.json`,
  `forensics/evil-plugin-*.jsonl` and `~/.dsh/vet-integrity-{1,2}`. Culprits: `plugin.test.ts` (capabilities +
  summaries), `runtime-guard.test.ts` (stats + integrity canaries), `review-round4.test.ts` (forensics),
  `review-fixes.test.ts` (canaries) — each missed one of the per-test `setXDirForTest` calls the store modules
  require.
- **Fix**: new `src/guard/store-root.ts` is the single source of truth for the store root. All eleven store paths
  (capabilities / baseline / stats / scan-summaries / known-boundaries / official-catalog / forensics / contracts /
  audits / dismissed-alerts) and the integrity-canary root derive from it. Under a test runtime (`VITEST` /
  `NODE_ENV=test`) the default root is a **process-private temp directory**, never the real home — forgetting a
  setter is now harmless instead of destructive. Explicit setters and the new `DSH_PLUGIN_VET_STORE_DIR` override
  still win; production resolution (`<home>/.dsh/vet`) and the load-time snapshot (C3: an in-process plugin cannot
  redirect the store at runtime) are unchanged.

### Changed — the store self-check attributes the rewrite instead of over-claiming

- `saveCapabilities` / `saveBaseline` stamp every write with a `writer` record (`tool` / `version` / `pid` / `at`).
  On a byte mismatch the guard now distinguishes:
  - another **vet** process (CLI / tests / a second DSH instance) wrote the file → **info**
    `vet-store-foreign-write`, naming the writer's pid, version and time, and stating that a process the user did
    not run should still be treated as tampering;
  - no stamp, or a stamp carrying **our own** pid → **yellow** `vet-store-tamper` (the in-process shape M7 exists
    for — copying the file and editing records keeps the old stamp, so it stays yellow).
- `consumeCapabilitiesTamper` / `consumeBaselineTamper` now return the evidence (`{ file, foreign }`) instead of a
  boolean. Attribution is not authentication: the stamp can be forged, and M7 remains an alarm-only tripwire. The
  cross-restart gap (a rewrite made while DSH is down is invisible, since no digest is persisted) is unchanged and
  now documented in ARCHITECTURE §8.
- Client suggestions for the new kind (`suggest.vet-store-foreign-write`, zh + en).

### Tests

- `test/store-root.test.ts` (7) — pure resolution, the fail-closed invariant (`vetStoreRoot()` is never the real
  home under vitest), every store path under one root, override/snapshot semantics.
- `test/store-tamper-attribution.test.ts` (11) — stamp on every write, foreign / no-stamp / own-pid / corrupt
  attribution, and the host-side tiers end-to-end (foreign → info + green shield, no stamp → yellow + alarmCount 1,
  untouched store → silent).
- `hardening-ops` / `hardening-cache` / `review-round4` updated for the new evidence API and the unified root.

### Verified

- Full suite green (84 files); a full-suite run under the real `HOME` leaves `~/.dsh/vet/*` and
  `~/.dsh/vet-integrity-*` byte-identical — the pollution that triggered the alarm cannot recur.

## [0.3.14] - 2026-09-24

Live regression after the 0.3.13 release: a restart scan reported
`vet: 扫描失败 @deepseek-ai/dsh-mcp-client：scanner timeout after 15000ms` (`scan-fail`, yellow) for an
official package. Root cause was **not** the package (7 source files, 50 KB): the OSV network phase had no
guard for a `fetch` that ignores `AbortSignal`, and the scanner bin did not exit after writing its report.
No engine-version bump: the cache stores only the static report, the OSV phase is queried live on every scan
and no rule/verdict-producing code changed, so a bump would have invalidated 277 cached reports for nothing.

### Fixed — the OSV phase could hang past the host kill timeout

- **Reproduced**: injecting a `fetch` that never settles left `scanWithOsv` silent for **25s+** — the host
  SIGKILLs at its 15s budget, so the whole scan (verdict included) is lost and `scan-fail` is recorded. The
  P2-10 budget arithmetic assumed `fetch` honours the abort signal; a DNS lookup stuck in the threadpool, a
  proxy swallowing the connection or a half-open socket breaks that assumption.
- **Hard guard**: every OSV query is now raced against `perQuery + 250ms` (`withHardTimeout`), and the whole
  supply-chain phase is raced against its budget — whatever the transport does, the engine returns in time
  and degrades to the static report (OSV is an enhancement; network failure was always meant to degrade
  silently). Verified: the same never-settling fetch now returns in **8.5s** with `clean`.
- **No more last-second budgets**: if the remaining host budget is below `OSV_MIN_BUDGET_MS` (2000ms) the OSV
  phase is skipped outright. The old code floored the budget at 1000ms, which could leave as little as 0.5s
  of slack — exactly the `scan-fail` window.
- **The scanner bin now exits once the response is flushed**
  (`process.stdout.write(payload, () => process.exit(0))`). The host decides success by child `close`, so a
  lingering handle could previously delay `close` past the kill timeout *even though a valid report had
  already been written* — a second, intermittent route to the same false alarm.

### Changed — official-family scan failures are an observation, not an alarm

- `scan-fail` for the official family (official catalog member + trusted bytes — the same
  `officialTrustedFamily` predicate that drives the 0.3.13 artifact fold) is recorded as **`info`**: the
  package's identity/integrity is the content-hash + registry layer's job, and a scanner timeout is a
  tool-side event that should not price as "this plugin is risky". It stays visible in the panel
  (dismissible, restorable) and `logger.error` is unchanged; it no longer counts toward `alarmCount` or the
  shield level. Third-party failures stay `yellow` (a scan failure is a coverage gap) and deny mode still
  fail-closes on them.

### Tests

- `test/osv-budget.test.ts`: regression for the never-settling fetch (returns within the budget with a static
  verdict instead of hanging), and the skip-when-tight path (zero network calls, static report still
  returned).
- New `test/scan-fail-tier.test.ts` (scanner client mocked — a real scan is hard to force into failure):
  official family → `info` and a green shield, third-party → `yellow`, deny mode unchanged
  (official: no block; third-party: fail-closed + dispose).

## [0.3.13] - 2026-09-24

DSH `0.1.5-rc.2 → 0.1.7-rc.1` sync (the family grew 240 → 277 installed packages; the official
tag diff is 7.5k files). Two adaptation items came out of it plus one noise policy the upgrade
made urgent: after a family-wide version bump every official package is a *first-seen* strict
scan, and the published build outputs (`lib/**`, minified bundles, `.d.ts`) made 27 of 277
official packages non-clean (4 `critical`) — live auto-scan had already recorded 5 `suspicious`
verdicts and held the shield yellow. Engine version bumped `static-v25 → static-v26` — all
stale scanner caches are invalidated.

### Added — official-package artifact grading (`request.officialFamily`, static-v26)

- **Non-authored artifacts are graded as artifacts.** The engine classifies each scanned file:
  `*.d.ts` declarations, files under a **package-root-relative** build-output directory
  (`lib/dist/build/out/esm/cjs/umd`), and minified/bundled content (one line ≥1000 chars, or
  ≥3 lines over 500). Findings in those files get a category prefix
  (`构建产物：` / `压缩产物：` / `类型声明：`).
- **For official catalog members whose bytes are trusted the decisive tiers fold to `info`**
  (`critical`/`high` → `info`, message marked `（官方包降噪）`; first-seen and match both count,
  which is the upgrade case), so a DSH upgrade no longer turns the shield yellow on
  machine-generated output. Bytes count as trusted when they are unmodified, **or** when the
  current package hash is listed in `acknowledged-package-hashes` (a local patch the user has
  declared: the diff is claimed, the files are still machine-derived from official source). An
  **undeclared** `mismatch` does **not** fold — the premise no longer holds, so it keeps the
  strict scan; auto-scan goes further for declared patches (it skips scanning them entirely, so
  there is no artifact noise at all), while the `scan_plugin` tool face is an explicit audit
  request and therefore still scans and folds. Third-party packages keep full severity and only gain the
  prefix. Authored source (`src/**`, `scripts/**`, root-level `*.mjs`/`*.js`, `package.json`,
  `assets/**`) is never folded. Measured on the 0.1.7-rc.1 install: **27 → 4 non-clean**;
  the 4 residuals are all findings in authored source (`cordis`/`cordis-plugin-loader`/
  `schemastery` `src/**`, `libreoffice-kit-wasm` `sources/**/build.mjs`).
- **Identity verification is untouched** — the fold changes rule tiers only. Official identity
  is still established by the content-hash baseline, the registry reconciliation and the
  `official-not-in-catalog` yellow card; the host sets `officialFamily` from the official
  catalog (seed ∪ registry overlay), and the flag enters the cache key so a folded report can
  never be served to a third-party scan of the same bytes.
- **Official install hooks use the rule's own generic manifest semantics** (`R10` postinstall
  → `info` "capability surface: legitimate official install step") instead of the strict
  `high`, which auto-scan previously produced because it never passed `targetKind`.

### Fixed — R12 now understands array-form `dsh.bundle.patch`

- DSH 0.1.7-rc.1 accepts `dsh.bundle.patch` as a string **or an ordered array of files**
  (rc.2 only accepted a string; official `@deepseek-ai/dsh-web-app` already ships a 5-file
  array). The old check only understood strings, so an array declaration was skipped entirely
  — reproduced: an array with a missing file produced **zero findings and `clean`**. Now every
  declared path is checked (`high` naming the missing one), and a malformed declaration
  (empty array, non-string entries, non-string/non-array) is `high` — DSH's own
  `bundlePatchFiles` throws on exactly those shapes.

### Fixed — the DSH 0.1.7 type surface

- `@deepseek-ai/dsh-tools` no longer re-exports `JsonValue` (it moved to the new
  `@deepseek-ai/dsh-util-values` in the 0.1.7 family). vet's three tool modules imported it
  from `dsh-tools` → TS2614 against the new family. They now use a local structural mirror
  (`src/json-value.ts`) — zero new dependencies, nothing host-private in vet's public types,
  and immune to further host package splits.
- Dev dependencies bumped to the family vet is verified against (`cordis ^4.0.4`,
  `dsh-* ^0.1.7-rc.1`, `schemastery ^3.18.4`) so CI typechecks the real API. **Peer ranges stay
  wide** (`dsh-* ^0.1.1-rc.1`) — npm `latest` is still `0.1.5-rc.3`, and narrowing them would
  make DSH 0.1.7's new plugin peer preflight disable vet on older installs (the preflight
  evaluates with `includePrerelease`, which vet's ranges satisfy).
- Official catalog seed regenerated against the 0.1.7-rc.1 install tree: **278 → 319 names**
  (41 additions, no removals) — without it every newly split official package would raise an
  `official-not-in-catalog` yellow.

### Changed — declared local patches are an observation, not an alarm

- A hit in `acknowledged-package-hashes` now records `baseline-patch-ack` as **`info`** instead of
  `yellow` (all three sites: official mismatch, official first-seen-suspected, third-party P7).
  The declaration is the user's own act and the state is known and non-actionable, so it no longer
  counts toward `alarmCount` or the shield level — it stays visible in the panel's logged section,
  dismissible and restorable, and the "verify the patch origin" suggestion is still rendered.
  Sticky semantics are untouched: the ack is keyed to a specific `name@version` **hash**, so any
  further byte change stops matching and falls back to the undeclared-mismatch path (yellow, plus
  a strict scan on the tool face).
- Declared patches now also count as trusted bytes for artifact grading (see above): auto-scan
  skips them entirely, and `scan_plugin` folds their machine-generated artifacts to `info` while
  keeping every finding as evidence.

### Tests

- New `test/artifact-grading.test.ts` (14 cases): classifier units (including the regression
  that an **absolute** path containing the npm-global `lib/` prefix must not classify the whole
  package as build output), official fold vs third-party annotation, authored-source
  non-folding, `.d.ts` and minified bundles, cache separation between the two gradings, and the
  install-hook generic path.
- `test/scanner.test.ts` R12 block: array patch complete → clean, array with a missing file →
  `high` with the missing path as evidence, malformed shapes → `high`.
- `test/plugin.test.ts`: `officialFamily` four states (first-seen / match / undeclared mismatch /
  declared mismatch, the last one end-to-end through `scan()` — clean with the fold prefix);
  `test/baseline-reconcile.test.ts`: a declared patch is not scanned at all on the auto-scan path
  (deny runs `scanSync`, so an absent `lastScan` is a deterministic proof) and its alarm is `info`.

### Notes

- Verified against DSH `0.1.7-rc.1`: vet's API surface (`defineTool`, `ToolExecution`,
  `ToolExecutionResult`, cordis `Context`/`Fiber`, client `slots.inject/register`,
  `locale.register`, `WebRoute`, `dsh.client`/`dsh.bundle` manifests) is source-compatible;
  the code-execution guard targets (`run_code`/`cordis_define`/`cordis_run`/`workflow`) are
  unchanged in 0.1.7; the new peer preflight accepts vet's ranges.
- Boundary: the fold is a rule-tier policy, not a trust decision — an official-name package
  whose *authored source* carries a payload still scans decisively, and the host's hash/registry
  layer remains the authority on whether the bytes are the official ones.

## [0.3.12] - 2026-09-12

Self-review correction of the 0.3.11 R3 dev/ops tier: the shipped v24 implementation matched
the dev-verb **basename at any directory depth**, which capped nested runtime files too —
contradicting both the published intent ("root-level only, `scripts/` excluded") and the
0.3.9 line that `scripts/` is product code. Engine version bumped `static-v24 → static-v25`
— all stale scanner caches are invalidated.

### Fixed — R3 dev/ops tier is now genuinely package-root scoped

- The tier now applies only to files **flat at the package root** — depth 1 relative to the
  `package.json` location, which the engine derives from the file list (`RuleContext.pkgRoot`,
  scanner-internal). Nested files (`scripts/check-*.mjs`, `lib/install.js`, `src/dev-*.mjs`)
  never match, closing the "name a payload script dev-install.mjs to dodge the top tier"
  window at nested depths; runtime filenames (`transport/cli/desktop/start-*`) still never
  match. Without a `package.json` in the scan there is no root to anchor to, so the
  downgrade is conservatively **not** applied (finding stays `critical`).
- Everything else from 0.3.11 stands unchanged: `exit`/`reallyExit` only,
  `getBuiltinModule`/`mainModule`/`module` stay `critical` anywhere, test/CI downgrade
  precedence, `dev-script` marker, code mode and sandbox unaffected.

### Tests

- `test/r3-devtool-tier.test.ts` (rewritten): every tree now ships a `package.json` (the
  realistic registry shape); +cases for the correction: `scripts/check-pr-title.mjs`,
  `lib/install.js`, `src/dev-tool.mjs` stay `critical`; no-`package.json` scan → `critical`
  (conservative). The reporter's 8-plugin baseline is reenacted with a package root.
- `test/hardening-rules.test.ts`, `test/n5-dynamic-provenance.test.ts` —
  `ENGINE_VERSION` assertions `v24 → v25`.
- 80 test files, 1187 passed | 1 skipped.

## [0.3.11] - 2026-09-12

Follow-up release from the same registry partnership (zhousm666/dsh.so): wires their
64-hit R13 corpus as regression fixtures (delivered in §7 of the issue thread) and adds
an R3 (direct process access) mid-tier for dev/ops scripts, per their 329-plugin
dual-engine (static-v20 vs static-v23) evaluation. Engine version bumped
`static-v23 → static-v24` — all stale scanner caches are invalidated.

### Added — regression fixtures for the 64-hit R13 corpus (§7)

- `test/fixtures/r13-corpus-64.json` — the verbatim corpus as delivered: 64 findings /
  35 plugins (53 × `static-v20`, 11 legacy `engine: null`), reconciled against the issue
  body: 10 × `.onion` (0 valid addresses), 1 test-file hit, 1 redacted webhook template.
- `test/r13-corpus.test.ts` (data-driven):
  - ① 10 onion-marked entries → zero hits (all invalid labels);
  - ② 17 prose-or-label entries → zero hits (whole-literal endpoint shape);
  - ③ redacted entry → `info`;
  - ④ test-file entry → `info`, verdict `clean`;
  - ⑤ 9 source-verified deny-list/guard entries → `info` (evidence-faithful guard
    reenactment per plugin);
  - ⑥ shape-level guardrail: the corpus's bare endpoint literals still surface `high`
    in a plain literal context (`discord.com/api/webhooks`, `hooks.slack.com/services`,
    `http://169.254.169.254`) — no over-suppression; the sentence-cropped
    `http://metadata.google.internal.` is a shape boundary → zero hits;
  - ⑦ guard-context variants of ⑥ → `info`.

### Changed — R3 dev/ops-script mid-tier (registry verdict inflation)

Per their 329-plugin stratified sample: 8/329 plugins had their verdict pushed to
`critical` solely by R3-`critical` on root-level dev/ops scripts (`check-pr-title.mjs`,
`dev-install.mjs`, `uninstall.mjs`, `docker-init.mjs`, `cli.ts`, `transport.js`, …).

- `process.exit`/`process.reallyExit` in files whose basename is a clear dev/ops verb
  (`check-*`, `dev-*`, `docker-*`, `*-install`, exact lifecycle names, …) is downgraded
  `critical → high` — still decisive (verdict `suspicious` at worst, no longer the top
  banner) — with a greppable `dev-script` context marker in the message (same
  observability pattern as the R13 guard/test/redacted markers).
  - *Correction (0.3.12): the shipped v24 implementation matched the dev-verb basename
    at any directory depth, which also capped nested runtime files (`scripts/check-*.mjs`,
    `lib/install.js`). The v25 engine restricts the tier to package-root files
    (depth 1 relative to the `package.json` location); without a `package.json` in the
    scan the downgrade is conservatively not applied. See the 0.3.12 entry.*
- Deliberately narrow, so the 0.3.9 anti-false-negative stance is untouched:
  `getBuiltinModule`/`mainModule`/`module` stay `critical` anywhere; runtime-shaped
  filenames (`transport.js`, `cli.ts`, `desktop.ts`, `start-*.mjs`, `session-drive.mjs`)
  and `scripts/`-directory files (incl. `build.mjs`) are not matched
  (integration-dsh-so #5 unchanged); code mode and sandbox runtime unaffected.

### Tests

- `test/r3-devtool-tier.test.ts` — +9 cases: dev five-some downgraded, runtime three-some
  and `scripts/build.mjs` stay `critical`, `getBuiltinModule` in a dev script stays
  `critical`, test/CI downgrade precedence, code-mode unaffected, the reporter's 8-plugin
  baseline reenacted.
- `test/r13-corpus.test.ts` + `test/fixtures/r13-corpus-64.json` — 64-entry corpus wired
  (see above).
- `test/hardening-rules.test.ts`, `test/n5-dynamic-provenance.test.ts` —
  `ENGINE_VERSION` assertions `v23 → v24`.
- 80 test files, 1185 passed | 1 skipped.

## [0.3.10] - 2026-09-11

R13 (network-exfil) false-positive governance, based on an upstream bug report backed by a
registry-wide scan (14,672 vet records, 64 R13 hits over 35 plugins, zero actionable hits;
5 source-verified deny-list/SSRF-guard cases). Every claim was reproduced locally before
fixing. Engine version bumped `static-v22 → static-v23` — all stale scanner caches are
invalidated.

### Fixed — R13 `network-exfil` false positives (signal inversion)

Previously R13 flagged a substring match anywhere inside a string literal as
`high/likely` — the very literals security-conscious plugins use to *block* these
endpoints (deny lists, SSRF guards, CIDR tables), plus prose/labels/docstrings that
merely mention them. A purely defensive plugin (deny-list + docs) scored 4 / `suspicious`.
Now:

- **Endpoint shape required** — the whole literal must look like a host/IP/URL
  (template literals: any static segment counts). Prose, labels, docstrings and rule
  descriptions no longer produce findings at all.
- **Tor labels validated** — only real labels (`[a-z2-7]{16}` v2 / `[a-z2-7]{56}` v3) +
  `.onion` match; `action.onion`, bare `.onion`, and prose mentions no longer hit.
- **Deny-list / guard context downgraded to `info`** (capability-surface observation,
  verdict no longer upgraded): equality-comparison operands (`host === "metadata…"`),
  `new Set([…])` bindings consumed by `.has()`/`.includes()`/`.indexOf()`, `Object.freeze([…])`
  tables, and containers whose binding name carries guard semantics
  (`DENY/BLOCK/REFUSE/FORBID/GUARD/PRIVATE/RESERVED/INTERNAL/METADATA/SSRF`). Target lists
  (e.g. `Set` + `for..of` + `fetch`, no membership consumer) stay `high` — no false-negative
  regression.
- **Test/CI files downgraded to `info`** (same policy as R3's directory downgrade).
- **Redacted placeholders** (`[REDACTED]`, `***`, `xxxx`) downgraded to `info`.

True-positive channels (webhook URLs, cloud-metadata endpoints, valid onion addresses in
non-guard/test context) remain `high/likely`, verified by control fixtures.

### Tests

- `test/r13-r14.test.ts`: +9 regression cases covering every mitigation plus the
  no-false-negative controls (target-list `Set`, template URL with interpolation gap, N2
  base64 decode) — 78 test files, 1168 passed | 1 skipped.

## [0.3.9] - 2026-09-11

Comprehensive review-fix release: every true positive found in the full deep review
(four parallel review agents + individual reproduction against the built artifacts)
is addressed. Engine version bumped `static-v21 → static-v22` — all stale scanner
caches (including previously solidified partial results) are invalidated on first boot.

### Fixed — scanner engine (hardening / silent-evasion directions)

- **Budget-exhausted partial results are no longer written to cache** — a deadline-skip
  on the first scan no longer permanently solidifies a false `clean` (the payload file,
  typically ordered last, could get silently skipped forever even when the host budget
  later allows a full scan). Partial reports are simply not cached; the next scan
  re-scans in full.
- **A single broken file no longer crashes the whole package scan** — `const x = x + 'a';`
  (self-referential initializer, legal syntax) previously drove `stringyValue` into
  infinite recursion → `RangeError` → entire scan `ok:false`, silently discarding
  critical findings from the package's other files. `stringyValue`/`numberyValue` now
  have cycle detection + depth caps, and the scan loop is per-file fault-tolerant
  (new `R8-rule-error` meta finding; `R8` added to `RULE_IDS`).
- **Extensionless FIFO no longer hangs the scan** — `isExtensionlessJs` now has the same
  `stat().isFile()` guard as the native-binary sniffer (a FIFO with no extension could
  block the synchronous loop until host SIGKILL).
- **`extOf` computed from basename** — a dot-containing directory segment (e.g. the
  ubiquitous `~/.dsh/` install tree) previously fabricated a pseudo-extension for
  extensionless files, making the round-16 extensionless-bin detection dead code on
  real install paths.
- **`R9 isRedosPattern` linearized** — bracket pairing is precomputed in one pass with a
  work budget; a 64 KB deeply-nested regex previously took ~5.6 s inside a single file
  (non-preemptible, defeating the timeout structure).
- **Out-of-loop `package.json` reads are size-capped** — `packageShape` / `buildDepsInfo`
  / OSV no longer read a multi-GB forged manifest into memory (bypassing the 8 MB
  in-loop precheck).

### Fixed — host-side scan surface

- **`listSourceFiles` now includes bin/scripts-declared entry files** — extensionless
  `bin/cli` (npm standard form; previously invisible on the auto-scan path, verified
  with a live `curl|sh` payload) and any script-referenced path that exists as a regular
  file inside the package root are enumerated.
- **`isSensitiveFsPath` splits on both `/` and `\`** — a Windows-path credential target
  (`C:\Users\x\.ssh\id_rsa`) previously escaped the red-combo judgement entirely.
- **`isSensitivePath` folds `.`/`..` segments** (`normPath`) — a `..` traversal inside a
  `node_modules` exemption (`…/.dsh/node_modules/x/../../.credentials.yaml`) previously
  hid the real sensitive target from T2/N3/N1 (verified `false` before the fix).

### Fixed — runtime guard (observability)

- **Runtime alarms are emitted before the wrapped call** — fs/cp and network wrappers
  previously sank the alarm *after* invoking the original function, so a destructive
  command that exits non-zero (which `execSync` always throws) executed for real with
  zero alarms (the file-header contract and dgram/fetch side were already "report first,
  call after"). Ledger record is still best-effort on the failure path.
- **`n3-exfil-match` red now requires a read→write association window** — lifetime
  cumulative byte counts with no time gate made the [0.4, 3.0] ratio band a near-certain
  false red for any long-running plugin (verified: 2 KB startup secret read + 17×50 B
  unrelated telemetry writes → red). The magnitude red is now gated by the same
  `exfilAssocWindowMs` used by the soft-yellow branch.
- **`fs.open(path, { flag: 'w' })` object-form flags are honored** — family-2 "open =
  truncate" blocking and the fs-write classification both missed the object form.
- **T1 sentinel respawn budget is a sliding 30-minute window**, not a lifetime counter —
  occasional crashes no longer permanently disable respawn after 5 incidents.

### Fixed — N6 upgrade diff & store robustness

- **Native-binary "swap" is no longer silent** — `hasAnyAddition`/`describeDelta`/
  `vet_diff`/panel diffSummary now surface native *name* changes even when the boolean
  flag doesn't flip (previously `system.node → evil.node` produced zero alarms and no
  tool-layer display).
- **A single null/corrupt store record no longer neutralizes the whole audit center** —
  `findPreviousRecord`/`pruneCapabilities`/`history`/`label` skip non-object records
  (previously a `null` entry threw `TypeError` and the entire package's diff went silent).
- **Degenerate scans no longer write an N6 baseline** — when a scan parses zero sources
  with an empty capability manifest (files unreadable / all skipped), the version diff
  record is skipped at the caller, so the next normal scan is a cold start instead of a
  false-red cascade.
- **Contract M1 reconciliation strips the path from net-egress targets** —
  `webhook.site/post/abc` against a `connect: ['webhook.site']` contract no longer
  misreports an out-of-scope crossing (verified `within:false` before the fix).

### Fixed — persistence & presentation

- **`cordis.patch.yml.bak.latest` backup written via exclusive-tmp + rename** — the
  fixed-name `writeFileSync` followed a pre-planted symlink (SEC-5 discipline restored:
  rename replaces the link itself, not its target).
- **`dismiss`/`restore` memory state uses the same key as `snapshot.isFold`** — with a
  mergeKey alarm, "ignore" no longer silently fails when the persistent store cannot be
  written.
- **Persisted dismissal list is capped (200, LRU by `dismissedAt`)** — the only manual
  cleanup was "restore"; the on-disk list could grow unbounded.
- **`scan:upgrade` bucket that escalates to red now replaces the stale blue message.**
- **Telemetry-config baseline survives transient unreadable polls** — the "delete-then
  swap" two-phase rewrite can no longer reset the baseline with zero signal.

### Tests

New `test/review-0.3.9-fixes.test.ts` (11 cases) plus updated engine-version assertions
across the suite: self-referential initializer isolation, cache-gate on budget exhaust,
FIFO no-hang, >8 MB manifest cap, bin-entry enumeration + engine hit, backslash/traversal
sensitive paths, native swap visibility, null-record store guards, contract host+path
stripping. Full suite: **78 files, 1158 passed | 1 skipped**.

## [0.3.8] - 2026-09-10

### Added

- **Native binary awareness — C4 (0.3.8, DSH 0.1.5 sync)**: the official family ships
  platform binaries for the first time (`@deepseek-ai/node-addon-system-linux-x64` with
  `.node` addons), while precompiled native code is completely invisible to the JS rule
  surface — a third-party plugin smuggling `.node` blobs is a classic malicious technique.
  `CapabilityManifest` gains **`hasNativeBinary`** + **`nativeBinaries`** (deduped basenames,
  cap 10), computed from pure file-surface evidence: extension hits (`.node .dll .dylib .so
  .exe .wasm .ocx .sys`) plus magic revalidation (ELF / PE (MZ + `PE\0\0` at e_lfanew) /
  Mach-O thin+fat / wasm `\0asm`) that also catches compiled binaries renamed to `.js`
  inside the scan surface. Hit files are recorded, never read/parsed (no OOM or corpus
  contamination), and excluded from `sourceCount`. Host enumeration
  (`package-sources.listSourceFiles`) now includes native-extension files — and its
  previously case-sensitive extension matching is fixed (`.NODE`/`.SH` had once again slipped
  past the host filter). Nutrition label gains a `📦 原生二进制` flag + file list, plugin
  detail panel a seventh row, `vet_diff`/`scan_plugin` schema the new fields. Engine bumped
  to **static-v21** (output-shape change; old caches invalidated). Upgrade-diff severity:
  plain native addition stays blue `info` (official binary packages bump routinely — red
  spam violates the 0.3.6 aggregation doctrine), but native + (network | exec | sensitive
  path) added in the same version is a **red** combo (unauditable payload + delivery or
  execution leg). Legacy records (pre-0.3.8, field absent) surface native as
  first-observation info on the next version change.

## [0.3.7] - 2026-09-10

### Fixed

- **Local file entries (`file:` URL / `link:` / bare paths) no longer raise a bogus
  `audit-required:file:` yellow (0.3.7, DSH 0.1.5-rc.1 sync)**: the cordis 4.x loader
  normalizes profile inserts and local plugin entries to `file:///…` URLs (or keeps
  `link:/…` / bare-path forms). Feeding those to `extractPackageName` sliced them into the
  meaningless pseudo-package `file:` — never official-classifiable, never archive-matchable,
  so `requireAudit` produced a permanent, unactionable yellow every boot (the message even
  instructed agents to audit a package name that cannot exist). New `classifyLocalEntry`
  short-circuits package-name semantics for such entries: vet's own `link:` mount is fully
  exempt; other local entries record as one aggregated blue `info` observation row
  (`mergeKey: scan:local-entry`, full path in the message) that never touches `alarmCount`
  or shield level.

### Changed

- **Official catalog seed regenerated against the DSH 0.1.5-rc.1 installed family
  (261 → 278 names)**: the `@deepseek-ai/cordis` fork family now nests inside the installed
  `@deepseek-ai/dsh` tree (the `@jieai` global scope is gone); 19 new official names joined —
  session-format migration chain (`dsh-session-format`, `-catalog`, `-v0-to-v1/v1-to-v2/
  v2-to-v3`), `dsh-api-workspace-files`, `dsh-tool-present`, `dsh-http-proxy`,
  `dsh-chunked-list`, client-UI sidebar/upload splits, `@deepseek-ai/node-addon-system`
  (+`-linux-x64`, first platform-binary official packages); two pre-modularization
  `node-addon-landlock-run*` names dropped (renamed to `node-addon-system*`). This clears the
  stale post-upgrade `official-not-in-catalog` yellows on legit new packages while keeping
  genuine unknown `@deepseek-ai/*` names (typosquat defense) yellow.

## [0.3.6] - 2026-09-03

### Changed

- **Upgrade alarms (N6 upgrade-diff / upgrade-cold) downgraded to blue `info` and aggregated
  into one row (0.3.6, DSH npm-public modular upgrade feedback)**: after a DSH upgrade the
  whole official family bumps at once (observed live: 19× `upgrade-diff` + 1×
  `official-not-in-catalog` yellow alarms filled the 20-slot buffer and held the shield at
  yellow). Plain added capabilities now record as **info** observations (blue, excluded from
  `alarmCount` and shield level) and all upgrade alarms fold into a single row via
  `mergeKey: scan:upgrade` with a running count; red stays red for the high-risk combos
  (exec+network / sensitive-path+network / sensitive-path+exec — the poisoning signature),
  and `VetStatus` takes the max severity on merge so one red combo turns the whole aggregated
  row red. Shield floating upgrade-diff card renders info in blue (`tok.info`). Full per-package
  diffs remain available via `vet_diff` / nutrition labels / plugin detail.
- **Official catalog seed collection widened to four sources
  (`scripts/gen-official-catalog-seed.mjs`, 219 → 261 names)**: `dsh-src/packages` +
  `dsh-src/apps` (`@deepseek-ai/dsh`, `dsh-web-frontend`) + `dsh-src/vendor` (cordis fork
  family: `@deepseek-ai/cordis`, `cordis-plugin-*`, `cosmokit`, …) + the locally installed DSH
  family (`npm global root/@deepseek-ai/dsh/node_modules/@deepseek-ai`, auto-detected).
  Rationale: npm registry **search** does not index the cordis family (verified: no hits in
  2500 slots for `@deepseek-ai/cordis` / `cosmokit` / `schemastery` / `dsh-acp-app`), so the
  old packages-only seed let legit official packages appear "out of catalog" → yellow
  `official-not-in-catalog` watch after every upgrade; the widened seed makes the whole
  published family offline-trusted. Registry refresh remains the online complement for names
  unknown even to the seed.

### Added

- **Official catalog trust anchor (0.3.5, user-side 0.3.3 evaluation)**: `~/.dsh/vet/official-catalog.json`
  is now the source of truth for "what counts as an official `@deepseek-ai/*` package" — the
  seed is generated from `dsh-src/packages` (`scripts/gen-official-catalog-seed.mjs`), refreshed
  online via a bounded npm registry scope enumeration only when an out-of-catalog official-name
  appears (never at boot; deny mode stays zero-network). Judgment at scan time, which every
  plugin already passes: name in catalog + hash matches the official registry tarball → trusted
  and anchored on first sight (no more TOFU window); name in catalog + hash mismatch → **yellow
  observation, not red** (user decision: false positives burn more trust than misses); name not
  in catalog ("the extra one" an impostor would have to be) → **yellow observation**, no trust
  anchor, no interception — the scan + observation surface exposes impostors without runtime
  paranoia.
- **P8 fs-probe denoise for DSH housekeeping probes (0.3.5)**: `lstat/stat/access` against
  `~/.dsh/` lock-sibling files (`<file>.lock`, atomic-write stale-lock probes) and
  unattributed probes of session-log-shaped files are silent; official-name-attributed
  housekeeping probes (session-store owner rotation, settings persistence) are downgraded to a
  single aggregated **info** observation (visible, dismissible, excluded from `alarmCount` and
  shield level) instead of yellow spam. Third-party attribution, body reads/writes/deletes,
  honeypots and integrity canaries are untouched.

### Changed

- **`baseline-mismatch` for official packages is now yellow** (was red) in both deny and report
  paths, and `registry 对账不可用` no longer fails closed to red — a missing network check is not
  evidence of tampering. Third-party post-install baseline violations (P7 change-detection)
  remain red (high-confidence supply-chain signal, different trust class).
- **`first-seen` official packages are verified on first sight** (report mode): if local bytes
  equal the official registry tarball, the content trust anchor is registered immediately
  (`official-verified` info observation) instead of waiting for a second load to `match`.

### Fixed

- **Impostor first-sight detection hole**: a tarball naming itself `@deepseek-ai/*` used to
  record a first-seen baseline and pass review silently; with the official catalog it is
  flagged by a deterministic set-membership check the moment it loads.
- **Registry 核对单页截断（0.3.5 审查加固）**: 在线全集核对改为有界分页枚举（最多 4 页 ×
  250 槽位；实测 scope 231 个官方包散布在前 4 页——单页首页只含 201 个，尾部真官方包
  （如 `dsh-code-runtime-python`）此前永远无法「自动核对并入目录」，黄牌永续）。
- **首见校验不一致的黄不粘滞（0.3.5 审查加固）**: `baseline.json` 记录新增 `suspected`
  疑标——registry 首见校验/对账坐实「本机 ≠ 官方」时持久置位；此后本地基线自证 match
  不再自动授予内容信任锚（伪造 in-catalog 名 tarball「首见一次性黄牌 + 第二载 match
  自证入锚获运行时全域静默」的缝合上），改为持续黄牌 `official-match-suspected`，直到
  acknowledged-package-hashes 登记（= 用户声明负责，照常入锚 + baseline-patch-ack 黄牌）
  或字节更新为官方（对账一致自动清除疑标）。
- **首见验证并发限流（0.3.5 审查加固）**: report 模式全新 profile 首批官方包的 registry
  验证走小池（并发 ≤4），消除启动期网络/CPU 突发。
- **覆盖层读取大小上限（0.3.5 审查加固）**: official-catalog.json 超 8MB fail-open 回
  种子，拒绝整读撑内存。
- **deny 模式黄牌文案修正（0.3.5 审查加固）**: official-not-in-catalog 不再向 deny
  用户声称「已触发 registry 核对」（deny 零网络，P2-7）。
- **测试夹具隔离（0.3.5 审查加固）**: official-catalog 套件夹具改落临时 profile
  node_modules，不再骑在仓库 node_modules/@deepseek-ai 上（afterAll 无条件清理有
  误删真实依赖的风险）。
- **dsh.so logo 字标基线（0.3.5 审查修正）**: assets/dsh-so-logo-dark.svg 的 `.so`
  在部分渲染器（SVG-as-img/Firefox 等）因 `dominant-baseline="central"` 的 tspan
  继承不一致而整体下坠——改为两段共用显式字母基线（默认 alphabetic，全渲染器一致），
  `.so` 与 `dsh` 底边必然同高；y 按字标视觉中心 ≈ 方块中心标定，与旧渲染逐像素等价；
  顺带显式 width/height 归一化固有尺寸（300×79 vs 680×180 的跨渲染器差异）。
- **Suite 0.3.5 审查加固**: +catalog 分页/覆盖层上限/疑标-ack 联动用例 → **76 files /
  1135 tests**。

### Added

- **Alarm-fatigue rebuild for C2 coverage alerts (0.3.3, user-side 0.3.2 evaluation)**:
  official packages (content-baseline trust anchor, first-seen/match) no longer raise yellow
  `esm-guard-coverage` alarms — their ESM-named-builtin T2 blind spot is an accepted
  architectural fact, so it is now emitted as an **info observation** aggregated into a single
  cross-package row (`×N` count, mergeKey `scan:esm-guard-coverage:official`), excluded from
  `alarmCount` and shield level, while remaining visible in the alarm timeline / detail page /
  nutrition label (detection and retention layers stay untouched; N6 upgrade-diff and the T1
  sentinel keep covering change scenarios). Third-party packages keep the yellow alarm (that
  boundary **is** the audit value for them).
- **Persistent stateful dedup for coverage alerts (P3)**: new `~/.dsh/vet/known-boundaries.json`
  records `(kind, pkg, version, capabilitiesHash)` — the same boundary is not re-reported for
  unchanged version+capabilities across restarts (kills the "restart always replays the same
  batch" fatigue), while a capability-diff change (the only informative scenario, same change
  source as N6) re-raises. Fail-open: unreadable/unwritable store degrades to "re-report"
  (never silent). In-session `Map` now keys on the capability hash so capability changes can
  re-report even when the store cannot persist.
- **P7 fs-probe denoise**: unattributed (host-frame) lstat/stat/access probes of
  `~/.dsh/sessions/**` transient artifacts (`*.tmp` etc.) — DSH's own session-store housekeeping
  — no longer raise yellow `fs-probe`; plugin-attributed touches, write/delete operations,
  honeypots and integrity canaries still alarm.
- **P6 boot summary**: one debounced log line per startup scan wave summarizing C2 boundary
  observations (official = info-aggregated, third-party = yellow count), making the
  "14 official packages sharing one architectural boundary" fact explicit.
- **Suite 0.3.3**: `known-boundaries` store cases (auto-revoke on version/capability change,
  cross-process persistence, corrupt-record fail-open, read-only store), official-anchor C2
  info-aggregation wiring, third-party P3 dedup wiring (no replay / re-alarm on capability
  diff), mismatch-unconfirmed official names staying yellow, P7 denoise wiring + boundaries,
  and info-not-counted-in-`alarmCount` status cases → **75 files / 1113 tests**.

### Changed

- **`alarmCount` semantics narrowed to "actionable risk" (0.3.3)**: info-severity observations
  stay in the alarm list (logged section, dismissible) but no longer count into `alarmCount`
  or the shield level — the panel number now means "things you can and should act on" instead
  of mixing in permanently unresolvable architecture facts.

- **Intro panel copy census (round-23)**: hardcoded product claims replaced with observed
  numbers — 20 rule classes (R1–R20) / 144 regex-level detection forms (AST census of
  `scanner-bin/rules`) / 42 live alarm types (all `src/guard` kinds minus 9 internal
  classifiers); the stale "187 official packages" stat is removed; T2 wording corrected to
  observation/alarm-only (interception stays exclusive to N7 + deny/paranoid tiers, now stated
  in a positioning footnote); new bullets for the per-plugin detail page (rule-hit wall / OSV /
  nutrition label) and the audit center overview.
- **Deployment & docs (round-23)**: README gains the live
  [dsh.so risk badge](https://www.dsh.so/artifact/dsh-plugin-vet/), a verified deployment note
  (dsh.so publicly credits vet-led scanning on its plugin submission & security-report pages), and
  light/dark shield panel screenshots (`assets/white.jpg`, `assets/dark.jpg`; `assets` added to
  the pack whitelist). The shield intro panel now shows the vet logo plus the dsh.so logo with a
  one-line provider credit (logos inlined into the client bundle as data URIs).
- **Suite metrics round-22**: +`test/cli-args` cases, N7 `open/openSync` wiring regressions
  (wrapper-level family-1/2), `watchInvariantMessage` platform-gate cases, T2 arg-cap bounds
  (`firstString`/`allStrings`/`pathArgValue`/`joinCapped` + giant-arg classify), archive
  digit-suffix anti-forgery, `decideDenyBlock` fail-closed, trailing-slash instruction-file
  collection, vet_label null-array render, and a full engine regression block (require()-crash,
  `node:` capability flags, R3 element/destructure forms, R1/R2 escape forms + shadowing,
  R7 `sk-proj-`/`github_pat_`, R2 true-module-top-level) → **74 files / 1095 tests**;
  census 2864 standalone `expect(` (+18 helpers).

### Fixed

- **N7 family-2 `open`/`openSync` block was dead wiring (round-22, high)**: `decideBlock`'s
  SA2-5 branch (write-flag `open` on an existing credential → block) was fully implemented and
  unit-tested at the predicate level, but the runtime wrapper only invoked `decideBlock` for
  `BLOCK_FS_OPS` members — which excludes `open`/`openSync` — so `fs.openSync(cred,'w')`
  truncation was alarm-only even in default `block` mode. The wiring gate now includes
  `open`/`openSync`; family-1 (a previously confirmed destructive plugin) also blocks
  write-flag `open` on any target (read-only `open` stays unblocked).
- **scanner-wide crash on valid input (round-22, high)**: `const x = require();` (syntactically
  valid JS — runtime-error only) crashed `literalText(args[0])` inside `moduleBindings`
  (used by R9/R11/R20 + capability extraction) → in files mode one such file aborted the
  **entire multi-file scan** with `ok:false` (all findings lost). Argument-length guard added.
- **`runtimeGuard: watch` invariant failed on Windows/unsupported platforms (round-22)**:
  the T1-skip is deliberate design (platform gate, info log), but the load-time invariant only
  checked "not spawned" → with `hardened`/`paranoid` profiles the whole plugin failed to load
  on Windows (deny gate + T2 hooks gone with it). The invariant now keys on
  `sidecarSupportedOn(platform)` (pure predicate `watchInvariantMessage`).
- **T2 observer DoS by subject input size (round-22)**: `classifyOp` scanned full
  attacker-controlled args (`allStrings`/`firstString` had no cap) on every wrapped fs/child_process
  op — one pre-built giant string reused in a loop costs the host O(input) per event for calls
  that must fail anyway (PATH_MAX/argv limits). New `MAX_ARG_CHARS` (64 KB) per-argument cap +
  `joinCapped` total cap on the command scan; sensitive-token prefixes stay inside the window.
- **Archive loose-match anti-forgery hole (round-22)**: digit-leading sibling package names
  (`aws-sdk-2`'s record matched `hasAuditRecord('aws-sdk')` via the "version starts with digit"
  rule) — the exact false-"audited" class the M1 rule exists to stop, live on the deny
  fail-closed path. Loose match now requires the version segment not to continue with `-`
  (prerelease `1.0.0-beta.1` unaffected). `@a/b` vs `a-b` escape collision remains a documented
  boundary (archive compat).
- **`vet-gate --mode=deny` silently ran report mode (round-22)**: CLI only parsed `--key value`;
  the `=`-form (`--mode=deny`) produced the key `"mode=deny"` → `mode` undefined → deny gate
  never blocked, no error. `parseCliArgs` (moved to `src/cli-args.ts`, testable) handles both
  forms; `decideDenyBlock` also clamps an invalid `denyOn` to `critical` (fail-closed) instead
  of `x >= undefined` never blocking.
- **Nested `skills/**` instruction files silently dropped from the R18/G-1 surface (round-22)**:
  a package root with a trailing slash (`/pkg/` — typical shell/LLM input) made
  `full.slice(root.length + 1)` cut one extra character (`skills/…` → `kills/…`); root-level
  `AGENTS.md` passed by accident, masking it. Root is normalized before collection.
- **vet_label crashed on `ghostDeps: null` records (round-22)**: corrupt/legacy store entries
  with null dep arrays passed the `!== undefined` check and threw on `.length` (same class as
  the earlier DSH.SO render bug; the sibling fields had `Array.isArray` guards, these two did
  not). Both now guarded.
- **ENGINE static-v19 → static-v20 (round-22)**: R1/R2 escape regex widened (`return (process)`
  paren form, `globalThis['process']` prefix element access — both previously zero-hit) and
  single-sourced between the two rules; R1 alias resolution now honors shadowing (a parameter
  named like the alias no longer yields a false critical); R3 covers `globalThis['process']`
  element access and destructured members (`const { exit } = process; exit(1)` was info, now
  critical per member semantics); R7 covers `sk-proj-…` and `github_pat_…` (current OpenAI/
  GitHub key formats, the `-` previously broke the char class); R2's "top-level const require"
  denoise now truly requires module scope (function-scoped `const require` reports the code-mode
  escape-attempt medium again); capability extraction normalizes `node:`-prefixed requires
  (`require('node:http')` now sets `hasNetwork`, `node:child_process` `hasExec` — previously the
  N1 manifest under-reported and the runtime differential raised false hidden-capability reds).
- **Shield poll race (round-22)**: two in-flight polls (slow response + 5s interval or manual
  refresh) could let the older response overwrite the newer snapshot; a request-seq guard drops
  stale responses (same keep-previous-state discipline as the round-21 shape guard).
- **Bundle banner claimed an old version (round-22)**: `lib/index.bundle.js` banner hardcoded
  "0.1.16 C1" while the package moved on; it now embeds `package.json` version.
- **Client hardening nits (round-22)**: `ShieldIcon` mask ids are instance-unique (`useId`) —
  duplicate `<mask id>` across mounted shields was invalid HTML with cross-instance coupling;
  `PluginsListPanel` guards `staticScore`/`at` with `Number.isFinite` (null/NaN wire drift no
  longer unmounts the panel tree); `FoldSection` expanded bodies taller than 420 px scroll
  instead of silently clipping; `tools/execute` guard passes through non-`ToolExecutionResult`
  shapes from `next()` instead of crashing on `result.content`.

- **Shield snapshot-shape guard (round-21)**: the panel's 5s poll used to `JSON.parse` + blind-cast
  whatever `/vet/status.json` returned. The route has legitimate paths that answer **parseable
  non-snapshot JSON** (SEC-6 cross-origin 403 envelope `{ok:false,note}`, host error envelopes):
  such a payload overwrote the live snapshot and every render `??`-default turned
  "data unreachable" into a **fake all-green 0-alarms shield** — the worst silence for a security
  product. Poll now validates the wire shape (`level` string + `alarms` array) via a single-source
  predicate (`guard/shield-shape.ts`, bundled into the client by esbuild, tested from `lib/`) and
  keeps the previous snapshot on any mismatch (same behavior as fetch failure).
- **Suite metrics round-21**: +`test/shield-shape.test.ts` (3 cases incl. the 403 envelope regression),
  +2 `readTimes` time-gate cases in the N3 ledger suite (pure predicate + fake-timer integration),
  +3 TIME-parser empty-segment expects, +3 field-level corruption regressions (scalar array field in
  `diffManifests`, trailing-`#` comments in config parsing, unknown severity in self-scan scoring)
  → **74 files / 1070 tests**; census 2783 standalone `expect(`.

- **Metrics panel on macOS (round-20)**: the shield panel's live host metrics (`metrics.js`) are no
  longer Linux-only. Darwin reads come from the same stock CLT as the T1 sentinel — one
  `ps -A -w -w -o pid,ppid,rss,time,command` yields child count + mcp/vet per-category RSS + host CPU
  time (TIME-column diff, same multi-core semantics as the Linux utime+stime calc), `lsof -w -Fn`
  yields fd. Because `readHostMetrics` is polled **inside the host process** every 5s, all sampling is
  an **async snapshot cache** (TTL 4s; lsof 15s) — reads never block the host event loop, the first
  poll degrades to `—` and self-heals. The sampling probe (ps is itself a host child while running)
  is excluded from child counts via its pid. Disk-I/O remains Linux-only (no stock per-process byte
  counter on macOS) and now reports **−1 → `—`** in the panel instead of a fake `0`; Windows is
  unchanged except that honesty (V8-side numbers only). `countDarwinLsofFd` moved to a shared
  `darwin-sysinfo.ts` (single definition; `runtime-watch` re-exports for compatibility).
- **Suite metrics round-20**: +`test/metrics-darwin.test.ts` (17 cases: TIME/rss parsers, probe-excluded
  summarize, full dispatch via injected fake runner incl. inFlight coalescing / TTL cadence / stale-cache
  on timeout, real-`execFile` defaultRunAsync incl. timeout+missing-binary, cross-check against the real
  `ps` with production-shaped `--vet-sidecar`/mcp fixtures) → **73 files / 1062 tests**;
  `lib/guard/metrics.js` moved back into coverage accounting (deps-injection killed the "hard to mock"
  excuse; measured 89.24/93.96/89.24/84.43, gate unchanged 85/80).
- **T1 sentinel on macOS (round-19)**: the sentinel is no longer Linux-only. Darwin sampling goes
  through the stock CLT: one `ps -Axo pid=,ppid=,rss=` per tick yields host RSS + child count +
  self-ppid (the S6 host-death adoption check keeps its exact semantics), and `lsof -w -Fn` counts
  fds every 3rd tick (~6s refresh; timeout → -1 degrade — macOS lsof can block on stale mounts, so
  cadence trades freshness for safety). Singleton sibling-discovery and M9 kill-identity verification
  gain darwin paths (`ps -ww -o args=`); all platform logic lives in exported pure parsers +
  an injectable `CmdRunner` (unit-testable on Linux CI; the same real `ps` path also cross-verifies
  there since procps supports `-o args=`). Support floor: modern macOS only (11+, the Node 22 floor) —
  older versions auto-degrade (unparsable output → tick skipped, never crash/false-alarm). Windows
  and other platforms remain explicitly skipped by the platform gate. The Linux /proc path has
  zero behavior change; the host metrics panel (`metrics.js`) stays Linux-only (-1/0 fallback).
- **CI macOS matrix (round-19)**: `.github/workflows/ci.yml` verify job now runs on
  ubuntu-latest **and** macos-latest (build + typecheck + full suite + mutant gate + pack integrity +
  tarball dry-run); coverage-threshold enforcement stays on ubuntu (floor calibrated against Linux
  measurements). This turns "mac compatibility" from a claim into a per-commit gate.
- **Suite metrics round-19**: +`test/t1-darwin-watch.test.ts` (12 cases: pure ps/lsof/command-table
  parsers, the darwin `pidCmdlineIsVetSidecar` real-`ps` path cross-verified on Linux procps, and
  `sidecarMain` darwin dispatch with an injected fake runner) and the macOS platform-gate flip →
  **72 files / 1045 tests** (measured coverage 89.2/93.8/89.2/84.4; test-bucket runtime 288 → 300).
  The old `hostPpidChanged` positive test was Linux-gated (its `!==linux` behavior is the restricted-proc
  contract, not a bug) so the suite is honest on the macOS runner.
- **Assertion census reproducible (round-18)**: `scripts/count-assertions.mjs` lexically scans the
  test suite (comments/string literals excluded) and reports the assertion count — **2783 standalone
  `expect(` calls** as of round-21 (2751 at round-20, 2685 at round-19, 2660 at round-18) plus 16 chain-matcher helpers (`expect.any` /
  `expect.objectContaining` / `expect.stringContaining` / `expect.arrayContaining` used as embedded
  parameters) across all `.test.ts` files; README (en/zh) Development now documents the number and
  the reproduction command.
- **Mutant corpus round-17 (+3 mutants)**: +M32 (R16 subpath ghost — undeclared-parent subpath
  import must stay ghost), +M33 (R14 uppercase download-and-exec in non-JS scripts — the
  case-insensitivity regression guard), +M34 (R15 dynamic network targets — sink-observation
  regression guard). Corpus now **34 mutants / 8 benign controls across 17 rule faces** (R1×4, R2×5,
  R3×1, R5×1, R6×1, R7×1, R9×2, R10×1, R11×3, R13×2, R14×1, R15×1, R16×1, R17×1, R18×1, R19×1,
  R20×8; M12 spans R2+R6).
- **R16 subpath unit coverage (round-17)**: `v2-ghost-zombie` locks the three subpath cases —
  declared-parent subpath clean (`react/jsx-runtime`), scoped declared-parent clean,
  undeclared-parent subpath still ghost.
- **Suite metrics reproducible (round-17)**: 71 files / 1033 tests (v2-ghost +3 subpath cases,
  runtime-guard +2 semantic-hold asserts); the landing page's per-suite chart now derives from
  `scripts/test-buckets.mjs` (explicit file→area mapping over a vitest JSON output — reproducible
  totals; current buckets: 279 scanner / 288 runtime / 228 plugins / 151 self / 87 qa).

- **R20 secondary exec bindings / decode-path extensions (round-16, ENGINE `static-v17` → `static-v18`)**:
  the "dangerous command inside exec/spawn-family arguments" rule now fires through **secondary
  bindings** — destructuring aliases (`const {exec} = require('child_process')`), `util.promisify`
  -wrapped exec, alias-forwarded references, child_process values inlined inside object literals, and
  property-chain root determination (`obj.exec()` on an unknown object still never matches — the
  two-signal "exec call + dangerous command" gate holds), plus an `execAliasRefs` execution-position
  alias set. The N2 decode corpus gains `Array.join` assembly decoding and `Buffer.from(...)`
  concatenation / identifier recursion (atob alignment). `curl|sh` / `wget|sh` / PowerShell `-enc`
  shapes are now matched case-insensitively (R14's non-JS-script rules synced); dynamic mid-argument
  command strings with static fragments match via a placeholder pattern (`partial` annotation);
  argument-level and file-level corpora dedupe on identical text. Engine bump
  `static-v17 → static-v18` (rule change ⇒ cache invalidation).
- **R11/R9 detection-surface corrections (round-16)**: R11 `require('fs')` / `require('node:fs')`
  direct calls and destructure/alias-bound bare-identifier calls now count as fs bindings; the N2
  decoded corpus is gated by an fs footprint (no fs usage ⇒ a decoded string alone no longer triggers
  red). R9 fork-bomb/Worker counting is gated on child_process/worker_threads bindings — a local
  same-name function or object method no longer false-positives. `stringyValue`/`numberyValue` gain
  `isShadowedForStringy` lexical-shadowing protection (a shadowed parameter is no longer mis-parsed as
  a module-level constant; top-level constant parsing unchanged). Over-long literal backtracking in
  R7/capability is truncated (64KB / 16KB); `collectPathJoin` results pass `looksLikePath` so `'a/b'`
  shorthand is not silently collected as a sensitive path.
- **Scan-surface coverage (round-16)**: `extOf` normalizes case so `.SH`/`.CMD`/`.MD`/`.TS` uppercase
  variants enter the surface; extension-less files are parsed as JS when they carry a node shebang or
  are referenced from `package.json` `bin`/`scripts` (the npm-standard entry shape was previously
  invisible); `packageShape` collects `scripts` path tokens. `RULE_IDS` now enumerates `OSV` / `OSV-T`
  (engine data-source rules join the rule enum); protocol `ENGINE_VERSION` mirrored on both sides and
  lock tests synced.
- **Mutant corpus round-16 (+6 mutants, +2 controls)**: +M26–M31 cover R20 four obfuscated shapes,
  R11 direct require, N2 `Buffer.from` recursion; +C07/C08 guard the fs-footprint gating and
  shadowing-protection no-regression. Corpus now **31 mutants / 8 benign controls across 14 rule
  faces** (R1×4, R2×5, R3×1, R5×1, R6×1, R7×1, R9×2, R10×1, R11×3, R13×2, R17×1, R18×1, R19×1,
  R20×8; M12 spans R2+R6).

### Changed

- **Platform-support docs made unambiguous (round-19b)**: README (en/zh) gains a top-level
  **Platform Support** matrix (static scan / T2 hooks+honeypot+shield / T1 sentinel / metrics panel
  × Linux / macOS 11+ / Windows-other) as the single source of truth; the old limitation #16 prose
  (which read confusingly) collapses to a one-line pointer to it. Also records the CI reality:
  GitHub Actions has retired older hosted macOS images (`macos-latest` = macOS 15 Sequoia; 12 gone,
  13/14 deprecating), so only modern macOS is ever gate-tested — consistent with the Node 22 floor.
- **Coverage floor ratcheted (round-18)**: vitest thresholds lines/functions/statements **70 → 85**,
  branches **50 → 80**. The old floor sat ~19pp below the measured level (89.13/93.84/89.13/84.41 at
  this head) and could not catch regressions; the new floor keeps ~4pp headroom for normal
  refactoring while turning any material coverage drop red. README (en/zh) and the landing page
  threshold captions updated, plus the coverage chart/hero stat re-measured to the fresh values.

### Fixed

- **Field-level corruption permanently silenced a package's N6 upgrade-diff (round-21)**:
  `diffManifests` guards whole-object corruption (round-4 H2) and `?? []` guards missing fields, but a
  tampered/hand-edited store with an array field set to a scalar (`hosts: "abc"`) still threw inside
  `arrayDelta` (`'abc'.filter`) — swallowed by `recordScan`'s catch, which also meant the *new* record
  never landed: that package's upgrade-diff/upgrade-cold alarms died silently forever, exactly the
  invisible failure mode H2 promised to eliminate. `arrayDelta` now normalizes non-arrays to empty
  sets at entry (diff proceeds, never throws).
- **Trailing `# comments` merged into telemetry config values (round-21)**: the block/row extractors
  only stripped surrounding quotes, so `mode: FULL # prod` yielded `FULL # prod` — a pure-comment YAML
  edit (URL/mode unchanged) produced a false "telemetry config changed" yellow, and the comment text
  leaked into the alarm message via `mode=` (violating this module's raw-config-never-in-alarms
  privacy discipline). A shared `readYamlScalar` now truncates at the YAML-correct comment boundary
  (` #`) and extracts quoted content intact; flow form was already immune (regex stops at whitespace).
- **self-scan scoring could produce NaN `staticScore` (round-21)**: `computeSelfScore` kept a bare
  `WEIGHTS[f.severity]` lookup while the mirrored `scanner-bin/score.ts` gained `?? 0` in round-15 —
  KEEP IN SYNC drift. An unknown severity (protocol drift/tampered report JSON) poisoned the sum to
  NaN (serializes to `null`; and `Math.max/min` NaN propagation made a malformed report *look* maximal
  while `computeSelfVerdict` still returned clean). Now mirrored: unknown weights contribute 0.
- **Windows panel reported a firm "0 children" (round-21)**: on win32/other platforms
  `readHostMetrics` had no data source yet returned `childCount: 0` — indistinguishable from
  "actually zero", the same fake-0 dishonesty round-20 removed for disk-I/O. Now `—` (−1); the
  panel already had the `>= 0` dash guard, and `childCount` participates in no arithmetic anywhere
  (verified). Summed fields (`mcpRssMb`/`vetRssMb`/`cpuPct`) stay 0 by design — they feed the RAM
  total and history.
- **N3 ledger `readTimes` pruning could be DoS-amplified by its own subject (round-21)**: the
  round-5 lazy prune fired a **full Map scan on every read event** once size > 256 — and the
  hostile main scenario for this ledger is exactly "scan thousands of distinct paths in 10s"
  (credential hunting), where windowed keys never drop and each read pays O(size) → O(n²)
  observation cost inside the host. Pruning now has a time gate (at most one scan per window,
  pure predicate `shouldPruneReadTimes` + regression test with fake timers); memory stays bounded
  per window either way.
- **`parseDarwinCpuMs` silently accepted empty segments (round-21)**: `Number('') === 0`, so a
  malformed TIME like `12:` parsed as 12 minutes instead of being rejected — a wrong CPU delta,
  not a degrade. Empty segments are now explicit −1 (parser contract: fall out honestly).
- **L3 detail panel re-fetch loop when host passes an unstable `t` (round-21)**:
  `useEffect(..., [name, t])` — a fresh `t` function identity from the host's slot renderer on any
  parent re-render would retrigger the whole fetch (loading flash + refetch of `/vet/plugin`) even
  though only `name` matters. `t` now lives in a ref (latest translation still used for async
  error copy); effect depends on `[name]` only.
- **M9 sidecar test fixture was never alive (round-18)**: the PID-identity test spawned
  `node -e <script> --vet-sidecar` — after `-e`, node parses the flag as **its own option** and dies
  with `bad option` exit(9), so the "sidecar" child never survived a few milliseconds. The case
  passed only by racing the zombie's transient `/proc/<pid>/cmdline` residue (a synchronous test
  blocks libuv's reaper) — flaky under parallel load (1/1033 observed). Fixture now mirrors
  production shape (`[scriptFile, '--vet-sidecar']` — the flag is the script's argv, the option
  parser never sees it), with try/finally reaping (no child leak on assertion failure) and a 10s
  readiness window (QA-8 budget). Test-only: no engine/rule change, no ENGINE_VERSION bump. Also
  documented `scripts/count-assertions.mjs`'s known boundary (quoted regex literals can desync the
  string-state scan; cross-checked against pure grep — 2660/2660).
- **R16 ghost-dependency subpath false positive (round-17, ENGINE `static-v18` → `static-v19`)**: the
  ghost-dependency reconciliation matched imports by exact string only, so standard subpath imports
  such as `react/jsx-runtime` (parent declared in devDependencies) were reported as ghost — a generic
  false positive for every React client plugin, incl. vet's own `lib/client.js`. Ghost detection now
  resolves subpaths (`declared.some(d => i === d || i.startsWith(d + '/'))`): declared-parent subpaths
  never warn; undeclared-parent subpaths (`ghost-pkg/sub`) still do. Engine bump (rule change ⇒ cache
  invalidation); `react-dom` also declared in devDependencies (host-provided browser-external; the
  hand-written `react-dom.d.ts` stays).
- **R9 nested-quantifier self-findings (round-17)**: the two hot-path path heuristics in
  `runtime-denoise` used nested-quantifier regexes (`(?:[^/]+\/)*` for the `~/.dsh/**/node_modules`
  exemption, `(?:\.[a-z0-9]+)*` for session-log shard suffixes) — flagged medium by vet's own R9 and
  quadratic in the worst case on the per-fs-op hot path. Rewritten as linear index/walk checks with
  identical semantics (order/trailing-slash and non-alphanumeric-shard edges asserted in
  `runtime-guard.test.ts`). vet's self-scan no longer reports either.
- **Landing-page wording (round-17)**: `site/index.html` claimed vet "never blocks" (meta description,
  `f2.tag`, `feat.sub`, `t5`); the opt-in watch mode (hardened/paranoid) indeed blocks confirmed
  destructive operations for N7 families 1/2 by default. Wording now matches the package description
  ("Alarm-only; blocks confirmed destructive ops.") — alarm-only by default, interception only in the
  opt-in watch mode and only for confirmed destructive operations. Same pass for the site's en/zh
  dictionaries.

- **Static-scan correctness round-up (round-16)**: the above extensions also fix blind spots — the
  binding/decode/casing/ext-surface gaps meant real shapes previously produced zero findings (R20 via
  `promisify`/destructured aliases, decodes via `Array.join`/`Buffer.from`, uppercase-ext and
  shebang/bin entry files, R11 direct `require('fs')` calls); the fs-footprint gate removes decoded-
  string-only false positives, the binding gate removes R9 local-function false positives, and
  `isShadowedForStringy` removes parameter-shadowing misreads. Regression suite
  `test/round16-regressions.test.ts` + 8 fixtures; 8 new fixed-case assertions across
  `r20-shell-exec` / `n2-decode` / `n5-dynamic-provenance` / `hardening-rules`.
- **Runtime + security hardening (round-16)** — trust anchor, corridors, write paths, egress:
  - **`isOfficialTrusted` trust anchor (SEC-1)**: runtime-defense suppression (alarm/block/leak/canary
    rows — dgram alarm+canary, fetch alarm, N7 block gate in runtime-patch/runtime-guard/runtime-sink)
    is now registered **only by content verification** — baseline match (twice-verified installs) or a
    registry-equal-hash reconciliation; a **first-seen/TOFU official-name package is deliberately NOT
    registered** (runtime defenses stay active in the riskiest window); `reconcileMismatch` registers
    only in the `officialHash === verdict.hash` branch (resolved-but-different = tampered, never
    trusted); vet itself is always trusted; display corridors (ledgers, loopback) keep the name-based
    `isOfficial` label.
  - **Spawn relative sensitive tokens (SA2-2)**: bare `rm`/`shred`/`truncate`/`dd`/`mkfs*` tokens in
    spawn args classify as destruction-leading (sensitive if any relative path); `cp`/`mv` excluded
    (backup-pattern noise).
  - **Status ring red-preserving trim (SA2-3)**: `trimToMax` never evicts red alarms to make room for
    a yellow storm; all-red only drops the oldest red.
  - **N7 family-2 extensions (SA2-4/-5)**: paired-path overwrite ops (`cp`/`copyFile`/`rename`) cover
    the destination side (with `safeExists` for the soft target), and `open`/`openSync` write-capable
    flags (`r+`/`w+`/`a`/`wx`) enter family 2 — credential faces stay interceptable under
    write-open/overwrite shapes.
  - **Capability-diff observation caps (SA2-7)**: per-kind 128 / per-plugin 200 records, oldest
    evicted.
  - **`internal/plugin` root-undefined fail-closed (SA2-6)**: with an unresolvable package root, deny
    now fails closed (blocked) unless either a human audit archive exists under `requireAudit` (D30
    documented contract) or the entry is vet itself (realpath-verified, self-boot safety); the vet
    self-exemption was narrowed from name to realpath identity.
  - **Registry reconciliation resource bounds (SEC-2/3)**: `tar -tvzf` member-type pre-check rejects
    device members (`l`/`h`/`c`/`b`/`p` — hardlinks/char/block/FIFO, GNU+BSD dual-layout size parse);
    total unpacked 1GB / 100k-member caps; 32MB stdio cap.
  - **`scan-summaries` key sanitization (SEC-4)**: record keys `__proto__`/`prototype`/`constructor`
    are normalized (`_` + name) on read/write/query — prototype-pollution containment.
  - **Exclusive-mode atomic writes (SEC-5)**: `writeTmpExclusive` (O_EXCL `wx`) for all six store
    paths (content-baseline, version-diff, stats, dismissed-alerts, scan-summaries, status-route
    patch) — a pre-planted symlink is never followed; EEXIST → unlink + retry; honeypot decoy/canary
    writes use inline `wx`.
  - **Status-route same-origin check (SEC-6)**: `GET /vet/status.json` + `/vet/plugin` return 403 when
    an `Origin` header is present and does not match the host (missing Origin passes — same-origin
    browser GETs carry none).
  - Tests: `test/round16-runtime-security.test.ts` (14 cases); `n7-confirm-block` /
    `n3-attribution` updated to trust-anchor semantics (+`resetOfficialTrustForTest`).
- **Engineering / gates (round-16)**: `mutant-score --gate` now enforces the **rule kill matrix** —
  any rule row with killed < required fails the gate (prevents one mutant's other-rule hit from
  watering down per-rule coverage); CI runs `check:mutants` + `check-pack-integrity` on every push,
  `check:self` only on tag pushes (main-branch dev-tree pins don't block daily commits — re-pin
  follows the release arrangement); self-pin scope narrowed to the shipped-artifact whitelist
  (`lib/**` + `docs/ARCHITECTURE.md`; `docs/local`, `MUTANT-QA.md` excluded — they never enter the
  tarball); `plugin.test` report-scan assertion wrapped in `vi.waitFor` (parallel-CI subprocess
  settling jitter); 9 test files unified from `../src` to `../lib` imports (same channel as the other
  62); v020 fixture literals switched to runtime-joined constants (repo secret-scan discipline).

- **R20 — shell download-and-exec in JS exec/spawn-family arguments (round-15)**: hardcoded `curl|sh` /
  `wget|sh` / PowerShell `-enc`/IEX/DownloadString / system download primitives (certutil/bitsadmin/mshta/
  regsvr32/rundll32) / interpreter `-c`-style download-exec **inside literal arguments of exec/spawn/
  execFile/fork** is now a static finding — high for pipe/encoded/primitive shapes (verdict → suspicious),
  medium for `curl -o` download-to-disk (download ≠ exec). Fires only when the file has a child_process
  binding ("exec call + dangerous command" two-signal gate — an unknown-object `obj.exec()` never matches);
  array-form args (`spawn('sh', ['-c', …])`) are expanded element-wise; N2-decoded args (base64/hex/
  charCode) are matched with a `decodedFrom` annotation and the file-level decoded corpus joins the match;
  generic packages and test/CI files downgrade to info. Engine `static-v16 → static-v17` (rule change ⇒
  cache invalidation). Before this, the shape had **zero static findings** (R6 has no curl pattern, R14
  scans only non-JS script files) — surfaced in an external adversarial drill (curl|bash planted signal
  was graded info-level only). Tests: 3 new mutants (M23-M25) + 1 benign control (C06) + dedicated suite.
- **capability manifest: `path.join` / `path.resolve` argument collection (round-15)**: literal path
  segments in join/resolve calls now enter `fsPaths` ("宁可多列" — e.g. `path.join(os.homedir(), '.ssh',
  'id_rsa')` records `.ssh` and `id_rsa` even with a dynamic prefix; all-literal calls also record the
  posix-joined full path). Dynamic arguments are never guessed. Closes the assembled-path static blind
  spot (drill-verified: such code previously produced `fsPaths=[]`) for the nutrition label / N6 diff /
  N1 hidden-capability baseline — declared is no longer misjudged as hidden.
- **Plugin-list pagination (round-21)**: users with many third-party plugins couldn't see past the
  first 20 rows — "Recent plugins" panel now renders the index page by page (20 rows per page) and
  "Audit status" rows page by page (14 rows per page), each page appended via a "Load more" button
  (shown X/Y), so the corridor no longer truncates at 20. Server index cap raised 50 → 200 (aligned
  with the scan-summaries LRU of 200 — status.json is polled whole every 5s, ~200 rows is a few dozen
  KB on a local handshake, no lag; the client only draws one page at a time, never all 200). Honest
  bound: with more than 200 third-party packages the index truncates at 200 (scan-summaries LRU is the
  same ceiling); that scale is outside the realistic corridor and would need a real server-side page
  endpoint.

### Fixed

- **README / README.zh / SECURITY.md drift sync (round-15)**: the docs claimed vet "never acts / never
  blocks / alarm-only" while the code ships N7 confirmation-blocking (default `confirmBlock: block`
  families 1/2, active whenever `runtimeGuard: watch` is on — incl. via `hardened` tier / shield toggle).
  Positioning, config rows, the runtime-monitoring headings, trust boundary 7 and SECURITY.md now state
  the real interception scopes precisely. Also fixed: stale test counts ("250 cases" / "633 cases" →
  71 files / 1029 tests, coverage thresholds incl. statements ≥ 70%), the stale `0.1.4.tgz` install
  example, a broken R18 table row + a duplicated R16 row, the missing EN `selfScan` Trusted-card and
  0.3.1 guard↔tier-binding notes, the missing `statements` coverage threshold, and the supply-chain row
  that listed **dependency-version vulnerabilities as "not parsed"** while the scanner queries OSV for the
  plugin + its direct dependencies (exact versions; transitive trees via opt-in `upstream-radar`); the
  stale "known-vulnerability matching is deferred (D15)" comment in `supply-chain.ts` now points at
  `engine.ts` `checkOsv` / `transitiveDeps`. R20 rows added to both rule tables; engine version bumped in
  the docs (`static-v17`).
- **win32 compatibility fixes (backported from Windows testing)**: ① cache-entry filenames rename
  `sha256:` → `sha256_` (a `:` is illegal in Windows filenames, legal on Linux — read/write sides stay
  symmetric; Linux behavior unchanged, only a one-time cold cache). ② `scan-plugin` file-target
  absolute-path check `startsWith('/')` → `isAbsolute()` (cross-platform equivalent on POSIX).
  ③ `status-route` patch writes fsync via an `r+` writable handle with failure-degradation (Windows
  rejects fsync on read-only handles with EPERM; rename still guarantees atomic replacement, fsync is
  only crash-durability insurance). ④ tests: `/proc`-based runtime-guard cases and the `/dev/null`
  assertion get win32 branches/skips.
- **release-gate hardening: flaky timing test made load-robust (pre-0.3.1)**: the
  `n3-mass-delete` alarm-window test used a 5 ms observation window and a 30 ms wait; six synchronous
  `unlink` events can straddle the window when a GC/microtask pause lands mid-loop under parallel test
  load (seen when vitest and the mutant gate ran concurrently), failing `expect(hit).toBe(true)` with a
  false negative. The window is now 60 ms and the post-window wait 150 ms (2.5× margin) — semantics
  unchanged (threshold reached inside the window → alarm; after expiry, stale counts must never re-alarm).
  Verified 3× in isolation and in the full suite.
- **round-20 test write-through fix: guard scan-chain tests no longer pollute the real `~/.dsh/vet/`**:
  `baseline-reconcile` (`@deepseek-ai/vet-fixture`), `hardening-ops` C2 wiring (`@esm-test/pkg`) and
  `n6-version-diff` internal/plugin wiring (`@vet-test/n6pkg`) ran the real scan chain while isolating
  only baseline/caps dirs, missing summaries — `recordScanSummary`/`recordVersionScan` write to disk
  unconditionally once a scan completes, so fixture packages leaked into the user's real
  `~/.dsh/vet/capabilities.json` (4 residue records measured; after a restart they surfaced as
  "third-party pending audits"). Fix: all three now redirect `setCapabilitiesDirForTest` +
  `setSummariesDirForTest` to tmp (same discipline as plugin.test.ts round-17), reset in afterEach;
  verified after the run: real file mtime unchanged, zero test residue in content.
- **round-19 official packages removed from the audit corridors entirely (replacing round-18's
  label-in-place stopgap)**: round-18 gave official packages an "official plugin" label but kept them in
  the plugin index — but from the user's point of view, "who cares how official plugins look": the
  corridor's purpose is "among the third-party plugins the user installed, which need attention/audit".
  DSH-shipped official packages are guarded by content-hash baseline + static scan + alarms, unrelated to
  these lists; however nice the label, 20 index slots / 14 audit rows were still flooded by dozens of
  official packages while the third-party plugins that actually need review sank out of view.
  Fix: `buildAuditSummary` now `continue`s for official/trusted packages (`isOfficial`: `@deepseek-ai/*`
  plus vet itself) — none appear in pending-audit, new-install or plugin-index corridors; every slot goes
  to third-party. Kept: ① official scan/hash/alarm paths unchanged (D1 intact, mismatch still red);
  ② `/vet/plugin` detail endpoint still carries the `official` flag and the detail page keeps the
  "official plugin" chip (when an official package is opened by name from an alarm/honeypot, it explains
  why there is no audit archive) — the entry is no longer a corridor citizen. round-18's index `official`
  field and client badge branches removed (index no longer contains official entries; dead code).
- **round-18 official packages no longer shown as "stranger/un-audited" plugins** (superseded by
  round-19 — the earlier fix for the same problem: label-in-place instead of corridor removal):
  round-17 fixed only the pending-audit count — the audit center rows, 🆕 new-install badge and plugin
  detail chip still rendered from the index/`newPlugins`, so official packages (no human audit archive by
  design — gate = content-hash baseline + static scan) all showed "⏳ installed without an audit record"
  and counted as "new". Fix: ① index/detail carry an `official` flag (`isOfficial`: `@deepseek-ai/*`
  plus vet itself) — audit rows and the plugin bus show "official plugin" + 🛡 badge (hover explains the
  gate, no human archive required), ranked alongside "audited" instead of pending (third-party pending
  stays on top); ② `newPlugins` excludes official packages (shipped with DSH, not "newly-appeared
  stranger packages") — the 🆕 badge counts third-party only; ③ plugin detail gains the "official plugin"
  chip (hover, same explanation). Statically suspicious/blocked official packages still show ⚠/⛔ first
  (D1 semantics unchanged: first-seen is still fully scanned).
- **round-17 official-package audit-required alarm storm resolution**: after round-16 (decision 1)
  unblocked the official-package skip path, the requireAudit gate fired at every official package — with
  `requireAudit: true`, all DSH-bundled official plugins (`@deepseek-ai/*`, dozens) raised
  "audit not completed" yellow alarms on load and flooded the audit-center pending backlog. Fix:
  ① gate strictly limited to third-party (`official.kind === 'not-official'`) — official packages
  (first-seen/match) keep the content-hash baseline + static scan gate (decision 1 semantics unchanged:
  first-seen still fully scanned, only deny escalation exempt; no human audit archive required);
  ② pending-audit list excludes `@deepseek-ai/*` (plugin index/new-install list still keep official
  entries). Behavior returns to the pre-round-16 official exempt short-circuit and the documented
  "third-party plugins" scope.
- **round-16 official packages first-seen also run the static scan (decision 1)**: `@deepseek-ai/*`
  first-seen/content-identical packages no longer skip scanning entirely — the self-hashed baseline
  cannot stop a forged official-name first-seen from being trusted (a malicious tarball records its own
  bytes as the baseline on first install); first-seen/match now scan statically as usual (results
  archived / capability diff / observation alarms all run), only deny escalation is exempt (the official
  trust anchor is not blocked by a static verdict); allowlist / cordis builtin / content-baseline
  disabled (explicit user choice) still skip entirely.
- **round-16 self-pin = shipped-artifact scope + any-pin match (decision 2, upgrade experience first)**:
  pin/self-scan scope changed from the src source tree to the shipped artifacts (`lib/**` + root
  manifests + `docs/**`, `vet-self-pins.json` self-reference excluded) — a production install (tarball
  contains only lib/) reaches pinned-match on first self-scan (Trusted available), no longer forever
  dev-tree; pinned-match now means byte-matching any published pin — during an upgrade window (host
  process version lag / pin table and package.json interleaved updates) the two vets no longer refuse
  each other; replaced/tampered bytes still match no pin and are fully scanned as strangers.
- **round-16 scan_plugin file-target bounding (decision 3)**: file scans accept only absolute paths +
  regular files — rejecting relative/`~` expansion, directories, devices/FIFOs/symlinks (`/dev/zero` etc.
  infinite-stream readFileSync has no EOF and blows up the scanner subprocess memory, fifo hangs until
  timeout); the engine cacheKey stage and scan loop skip non-regular files with R8.
- **round-16 second batch of low-severity fixes** (details in each module comment): ① sidecar hot-reload
  mutual-kill race — an instance that already armed a sentinel no longer kill-and-takeover (prevents
  new/old instances killing each other in a loop); takeover waits for the old sentinel to exit before
  spawning (prevents sibling-lock self-kill spinning respawn×5); fast exit(0) does not count toward the
  respawn cap; ② exfil-ledger window array count cap (2048, preventing unbounded growth and O(n²) from a
  million events in 10s) + spawn↔net association switched to single pointers O(n+m); ③ patchModule/
  patchNetworkModule roll back already-wrapped ops when a mid-loop throw occurs (prevents half-wrapped
  residue); ④ applyRuntimeGuardImmediate failure path calls disposeActiveGuard to reset (prevents
  "config shows off but hooks/sentinel half-alive"); ⑤ when stack attribution is tampered, N7 family-1
  interception degradation is explicitly named in the C4 red alarm text (family-2 credential destruction
  still blocks); ⑥ the sentinel re-checks the host ppid every round — after host exit is adopted by init,
  it self-kills immediately even if the PID was reused by the system (hedge against kill(0) misjudging
  liveness); ⑦ guard toggle/tier writes fsync tmp before rename (prevents empty config on power loss/
  crash); ⑧ cordis_run dead entries become a tripwire — when a future schema carries
  code/source/script payloads they immediately enter the scan surface (zero false positives today);
  ⑨ unreadable audit archive dir → one-time warn (previously silently treated as no-archive, so deny
  could block a legit plugin for a false-negative reason); ⑩ baseline save failure → yellow
  baseline-save-fail (disk full/perms no longer silent; wired into official/third-party/reconcile paths).
- **0.3.1 tier ↔ guard linkage**: Light defense ⇔ guard off, Medium/High defense ⇔ guard on — toggling
  "enable/disable runtime guard" automatically links the defense tier (enabling raises the tier to
  medium, an already-set high tier is not downgraded), selecting a tier switches the guard immediately;
  the server response carries `profile` and the panel tier badge updates instantly — the contradictory
  "guard enabled but shows light defense" state no longer occurs.
- **0.3.1 plugin-detail scoped-package-name fix**: `/vet/plugin`'s name validation wrongly treated `/`
  as an illegal character, so scoped packages (`@scope/name`) always got 400 on detail open (frontend
  showed "no information") — now allows `/`, rejects only control chars/backslash/`..` traversal, with a
  regression test.
- **0.3.1 honeypot copy**: no longer uses tier jargon users can't read (hardened/paranoid) — "auto-enabled
  by Medium/High defense profile, or set honeypot.enabled manually".
- **0.3.1 layered-stack positioning root-cause fix**: secondary/tertiary panels restored to the old
  isomorphic positioning — `left: '100%'` (root container shrinks to the main panel's real rendered
  width) + `top:0/bottom:0` equal height, the browser computes the outer edge. The redesign had used a
  fixed pixel offset (`+340`) without locking box-sizing, so with the host's content-box the main panel
  rendered ~368px (340+padding) and the layer's left edge pressed 28px into the main panel's right edge —
  the root cause of "all secondary UIs stack on top of the main panel" (user feedback: the old
  `left: calc(100%+8px)` was fine; it started overlapping after the planned redesign).
- **0.3.1 guard-toggle transient notice**: button "enabling…/disabling…" → success "enabled/disabled!"
  auto-dismisses after 2s (failure keeps a red note), no lingering persistent copy.
- **0.3.1 guard toggle takes effect immediately**: the toggle assembles/disassembles the runtime guard
  right away, no DSH restart required (the write itself is line-level surgery, `!!js` tag safe).

### Added

- **Panel redesign 0.3.0 (OBSIDIAN MOSS GOLD)**: the shield GUI was reskinned per docs/local design
  mockups and split into directories (`client/theme.ts` dual-board theme tokens + `components/` +
  `panels/`; Shield.tsx narrowed to an orchestration layer). Main panel: 3 ring-trend composite cards
  (decision ②b: value + direction in one card; client/server 64-point trend windows), memory and
  run-time I·O collapsible sections (green collapsed / yellow·red auto-expanded, red danger zone red-lit
  with inner glow, fd-leak warning), big defense-stat numbers, audit-bar entry. Layered-stack interaction
  (D2/D7): secondary panels always cascade out from the main panel's right edge (**not the mockup's
  browser-right-edge drawer**), side-by-side never overlapping, hugging the main panel's outer edge
  (final revision: no whole-group left-shift; extreme narrow windows overflow to the right), Esc steps
  back layer by layer; plugin detail is the only tertiary panel — L1 "recent scans" click opens the
  **recent-plugin list (20-entry corridor)** before detail, timeline/audit center open detail directly on
  plugin-name click. New data plane (all read-only GET / optional status.json fields, backward compatible
  with old clients): `metricsHistory` ring buffer (64 points); **scan-summary store**
  `~/.dsh/vet/scan-summaries.json` (per-package verdict/score/rule-codes/OSV summary, atomic write +
  LRU200 + write-on-change, dual-path written by auto-scan and vet-gate); audit & honeypot aggregator
  (pending = vet-seen ∩ no-archive union semantics, new = first-seen within 72h, honeypot touches
  aggregated from the alarm stream, batched archive probe = one readdir to avoid N-package amplification);
  `GET /vet/plugin?name=` detail endpoint (capability label + scan summary + version diff + audit state).
  Floating cards: upgrade-diff and honeypot alarm cards appear with state and are clickable to drill in.
  a11y/i18n: Esc layer-back, prefers-reduced-motion full-tree degradation, ~50 new i18n keys zh/en synced.

### Fixed

- **Guard-toggle incident fix (2026-08-26)**: the shield "enable/disable runtime guard" and "safety tier"
  write paths used js-yaml full re-serialization of `cordis.patch.yml` — js-yaml does not understand
  cordis's `!!js` expressions (e.g. `port: !!js ctx.webStartup.port ?? 3456`), load throws "unknown tag"
  and the whole patch was rewritten to only the vet entry, wiping webserver/insert/settings configs;
  DSH's `watchUserPatches` watches that file and hot-reloads, so applying the broken patch caused LAN
  service anomalies/connection drops. Fix: (1) write path changed to **line-level text surgery** — only
  add/remove/replace the `runtimeGuard`/`profile` single lines inside the vet entry; comment headers,
  `!!js` expressions, other plugin entries and the insert list are preserved verbatim; shapes that cannot
  be safely line-edited (multi-document `---` / inline vet config expression) fall back to object
  reconstruction with a check prompt, and other entries with syntax damage fail closed (refuse to write,
  no stacking writes); (2) pre-write YAML validation extended with `!!js`/`!!js/function` tags (canonical
  long name `tag:yaml.org,2002:js`, kept as string, never executed) — valid DSH files are no longer
  misjudged as damaged; (3) **toggle takes effect immediately**: after writing the config, the runtime
  guard is reassembled/disassembled in the current process right away (reuses installRuntimeGuard's
  prevGuardDisposer re-entry: old sentinel swapped out, T2 hooks reinstalled, config object flipped live,
  new state visible on the next status.json poll), no dsh-web restart required; the teardown path cleans
  by the module-level active disposer, so freshly assembled instances are not left uncleaned.

### Added

- **Mutant corpus kill-rate QA (mutant-score)**: muteval methodology landed —
  `test/mutants.manifest.json` authoritatively registers 31 malicious mutants (constructor chain/
  run_code host domain/eval·new Function·vm·indirect require/charCode combo obfuscation/hardcoded
  credentials/fork bomb/ReDoS/destructive paths ×2/Discord webhook·cloud-metadata egress/
  patch yml !!js injection/AGENTS.md instruction injection/fullwidth typosquat, covering 14 rule
  faces R1-R20) + 8 benign controls; `scripts/mutant-score.mjs` reuses the same engine entry as
  plugins-matrix for evaluation, kill criterion = rule hit (not verdict — R5/R9-2/R17/R18/R19 are all
  clean + observation layer); files-mode corpus unified with `.fixture.js` suffix (DEV_FIXTURE_RE fixture
  exemption discipline); `npm run check:mutants` gate: all malicious killed + 0 benign false-kills +
  evaluation-failure fail-closed, wired into prepublishOnly (4th release gate), full vitest health check
  in sync; runtime-surface shapes (double-encoded URLs etc. blocked at T2) are listed separately as
  known-coverage-gaps, not part of the static gate. Mechanics in docs/MUTANT-QA.md.

- **Safety tiers (0.3)**: `profile: standard | hardened | paranoid` preset-expands into the existing
  granular switches (hardened: runtimeGuard watch + thirdPartyBaseline + honeypot, R17/R18/R19 info
  observations raised to yellow (alarm-only, verdict unchanged); paranoid: + requireAudit + denyOn
  suspicious + N7 families 3/4 block). Three disciplines: verdict semantics unchanged, explicit wins
  (keys written into patch are explicit, presets don't override), false-positive cost rises with tier.
  `observeLoopback` defaults to on (signal specificity: loopback + control-plane paths + third-party
  attribution, official attribution exempt); the shield gains a one-click "safety tier" switch
  (POST /vet/profile writes the patch, preserving runtimeGuard/requireAudit and other existing keys;
  same-origin check + tier whitelist) and current-tier explanation; the `?` help panel gains a tier
  explanation section; shows a notice while runtimeGuard is disabled.

### Fixed

- **round-6 review, three items**: ① dismissed-alerts atomic write cleans tmp residue on rename failure
  (the old implementation left old `.tmp.*` files permanently under ~/.dsh/vet after a process restart
  changed pid); ② mutant-score fail-closed on malformed manifest (structurally invalid → exit 2; a
  missing single corpus entry goes to the evaluation-failure list rather than masquerading as a
  "survivor" — the engine silently returns an empty clean report for a nonexistent file, so a path typo
  would mislead as a detection gap); manifest path supports VET_MUTANT_MANIFEST override (test friendly,
  absolute/relative both fine); ③ contract home-dir `~` validation merged into one condition
  (`startsWith('~')` already covers everything, eliminating form misreads).
- **C3 snapshot-discipline gap (review fix)**: content-baseline/version-diff/stats/forensics modules'
  default storage dirs previously executed `homedir()` live on **every call** (POSIX prefers `$HOME`) —
  an in-process plugin changing `process.env.HOME` could redirect baseline/capabilities/stats/forensics
  storage (pre-planting a forged baseline, neutralizing N6 upgrade diffs, disabling tamper detection);
  unified to a module-load-time constant (same discipline as confirm-block/contract/honeypot/archive).
- **Destruction-signature window pruning not closed (5th review fix)**: exfil-ledger's
  deletes/renames/writeEvents only pruned on "same-kind new event" push — a plugin going silent after
  hitting the threshold within the window left stale counts forever, and any later other fs event
  re-entered via replace after the 60s dedup window ended, so n3-mass-delete/rename/write-amplify alarms
  permanently re-lit and the shield stuck yellow; now every destroyChecks prunes all three windows
  uniformly (counts reflect the real window).
- **fetch(Request) request-body observation tee buffer unbounded (5th review fix)**: clone is a tee
  semantic — the old implementation fully read `clone().text()`, so a GB-scale streaming upload body
  nearly doubled the vet process memory (same process as the plugin) with OOM risk; now pre-checks by
  content-length (deterministic over-limit → skip body observation, URL side still scanned) + streams
  and cancels after reading the first 4MB.
- **Registry reconciliation resources unbounded (5th review fix)**: tarball/packument had no size limit
  (abnormal/oversized responses fully absorbed into memory), tar member-listing/unpacking had no timeout
  (decompression bomb occupies CPU/disk indefinitely; also the sole root cause of the inflight single
  flight cache permanently occupied); now content-length pre-check (packument 20MB / tarball 256MB) +
  tar 30s timeout — with fetch and unpacking both bounded, every reconciliation promise settles and
  cleans up.
- **Name-based self-exemption and attribution exclusion switched to identity (5th review fix, install-gate
  bypass)**: internal/plugin self-exemption previously compared only the package name
  (`entryName === PACKAGE_NAME` early return) — a malicious tarball writing its name as
  @jieai/dsh-plugin-vet skipped autoScan/requireAudit/third-party baseline entirely (scan-plugin already
  had realpath validation; the two sides were asymmetric); T2 attribution mapping likewise excluded
  name-impersonating packages from attribution (behavior became ownerless, observation downgraded). Now
  unified via pkg-root realpath identity (vet itself exempt; root resolution failure conservatively
  exempts in bundle form), impostor packages scan and attribute normally.
- **tools/execute and internal/plugin duplicate apply stacking (5th review fix)**: DSH config hot-reload
  may apply the same ctx repeatedly without cleaning old listeners — the same execution/install was
  scanned multiple times (double scan + double VET prefix + double deny interception); module-level
  remembers the previous listener and disarms it before reassembling (same mindset as runtime-guard).
- **T2 observation chain top-level exception isolation (5th review fix, defense in depth)**: the sink is
  the top level of observation — a throw there propagates back through the wrappers into the plugin's
  own call (fs side: "operation already done but throws", dgram/fetch side: observation segment runs
  before the original call, a throw directly blocks the request); now the sink is fully try/catch,
  observation failures are silent (each link in the chain is verified not to throw today; this is
  depth-in-depth).
- **Numeric configs accepting 0 busy-loop/immediate-timeout surface (5th review fix)**:
  `z.natural()` allows 0 — scannerTimeoutMs:0 = all scans 0ms timeout, runtimeIntervalMs:0 =
  setInterval-0 busy loop over /proc (sentinel burns a full core); numeric keys unified to `min(1)`,
  sidecar argv entry clamped again (defends direct spawn / legacy config shapes).
- **Unknown-verdict deny silent failure (5th review fix)**: a scanner-protocol drift producing an
  unknown verdict made the RANK lookup undefined and `undefined > RANK[worst]` always false — deny
  silently passed with no log; unknown verdict now follows the same fail-closed path as scanFailed.
- **timeout NaN/0 penetration (5th review fix)**: `--timeout abc`/trailing garbage becomes NaN via
  parseInt, and `NaN ?? default` stays NaN all the way to the scanner (setTimeout(NaN)=0ms immediate
  timeout); CLI validates a positive finite number + client side falls back to default for
  non-finite/≤0.
- **Contract filename vs docs mismatch (5th review fix)**: loadContract only recognized the normalized
  name ('/'→'_') while docs said `<name>.json` — a contract an agent wrote per docs always failed to
  load (M1 silently dead); now dual-track (normalized name first + original name), compatible with old
  storage.
- **Contract validation ~ shape penetration (5th review fix)**: isValidPathPattern only blocked
  '~/…'; bare '~' and '~user' (POSIX home-expansion shapes) passed (comment promised "home-dir ~
  rejected"); now all '~'-prefix shapes are rejected.
- **confirm-block/contract path-normalization drift (5th review fix)**: the two modules each had a
  normPath with different semantics (confirm-block only replaces backslashes; contract folds // and
  strips trailing /) — the equivalent double-slash form "/home/u/.ssh//id_rsa" missed the N7 family-1/2
  credential exact list (theoretical bypass shape); extracted a shared path-utils.normPath single source.
- **config-diff flow key mis-extraction (5th review fix)**: URL_MODE_RE had no word boundary —
  the substring 'url:' inside 'endpoint-url: xxx' was captured and hit, so non-url/mode flow keys were
  alarmed as telemetry changes (yellow); key names now get a negative word boundary.
- **self-pin hash comment promise vs implementation mismatch (5th review fix)**: hashScanFiles comment
  claimed "newline normalization" but never implemented it — Windows checkouts (CRLF) computed a
  different hash for the same shipped bytes, so legit installs were misjudged as dev-tree (pinned-match
  never true); now folds CRLF and strips BOM.
- **dismissed-alerts non-atomic write (5th review fix)**: the ignore list wrote directly without
  tmp+rename — a crash window truncated the JSON, all ignores died and alarms resurfaced; and a failed
  write still updated the in-memory cache (user thought it was ignored; alarms returned after restart).
  Now same atomic write + 0600 as other stores; write failure doesn't change the cache.
- **Zero/negative defense (5th review fix)**: VetStatus constructor args clamped (alarmMax<0 would throw
  RangeError via `alarms.length = alarmMax`), count floor 1; capability-diff empty/blank values no
  longer produce content-empty red alarms (previously recorded no observation set yet still alarmed,
  asymmetric); exfil readTimes Map window lazy pruning (the only unpruned growth surface);
  status-route clears the 60s alarm timer after successful registration + rejects blank alarm ids;
  setBaselineDirForTest also invalidates the module-level cache (same isolation semantics as
  stats/version-diff).
- **gate-cli unknown format silent empty output (5th review fix)**: passing a non-json value to
  --format neither errored nor output JSON (exit code fine) — now explicitly errors with exit 2.
- **Sentinel subprocess boundaries (5th review fix)**: stdout gains an error listener (EPIPE when the
  host-side pipe closes no longer crashes the process as an uncaught error); disposer registers before
  assembling (if installT2/heartbeat throws, the already-started T1 sidecar can be cleaned up, no
  orphans); score-mirror and scanner-bin unknown-confidence fallback unified (?? 1, NaN can no longer
  propagate into the total score).
- **Trailing-dot FQDN escaping sensitive-host detection (review fix)**: `webhook.site.` etc. with a
  trailing dot is a DNS-equivalent form — WHATWG URL keeps the trailing dot, previously all
  `=== h || endsWith('.'+h)` checks missed (sensitive-host/allowlist double bypass); `extractNetworkTarget`
  now normalizes uniformly (lowercase + strip trailing dot + strip IPv6 brackets). Also fixed: options-form
  empty hostname no longer grabs an empty string and goes blind (fallback to host); IPv6 bracket form
  `[::1]` and the entire 127.0.0.0/8 block are now treated as loopback (not in the ledger/alarms).
- **Canary/key alarm targets not in plaintext (review fix)**: canary-leak alarm id/target used to carry
  the full 40-char canary string, key-leak target carried the matched key text — a same-host plugin
  reading the state surface could surgically remove pre-planted values (destroying N4's "appearance =
  confirmed" premise) or steal credential identifiers; now uses hashShort fingerprints like key-leak,
  readable info stays in the message (first 16 chars + length).
- **Honeypot lure registering orphan canaries (review fix)**: id_rsa.pem/.pub are real RSA keys (content
  cannot embed a canary), previously still registered 2 never-matching orphan canaries via putWithCanary
  (set bloat + contradicts the "one canary per lure = confirmable exfil" promise); the separate write
  path no longer registers them.
- **dgram.createSocket teardown restore missing (review fix)**: comments claimed the disposer restores
  the createSocket export, but no restore was registered — after hot-reload/unload dgram stayed wrapped
  forever (residual stacking); added the same snapshot-restore as patchModule.
- **Paired-path ops honeypot/integrity target-side blind spot (review fix)**: the target side of
  `cp(/tmp/x, lure)` / `rename(x, canary)` previously didn't participate in honeypot/integrity
  determination (N7 families 3/4 already double-checked); paired-path candidates now include the target
  side (integrity src side = read still not reported, preserving the read-not-reported semantics).
- **Canary outbound scan first window (review fix)**: >64KB request bodies pushed the canary out of the
  tail window so it never re-sent → N4 miss (large-file upload / padding exfil shapes); changed to
  "constant 64KB first window + rolling 64KB tail window" — front hits no longer missed (mid-section
  anti-split/reassembly stays at the same level, recording boundary).
- **Sentinel host-liveness probe no longer depends on /proc (review fix)**: the sidecar previously
  self-killed when reading `/proc/<ppid>/stat` failed — in containers/restricted mounts an unreadable
  /proc ≠ host exited, so T1 went dark on first round (respawn×5 noise); switched to kill(0) probing
  (ESRCH=host dead; EPERM=alive), /proc sampling failure only degrades the field.
- **capability-diff covered() default guard (review fix)**: a static manifest missing an array field
  threw TypeError via `undefined.length`, bubbling into the wrapped plugin call (the only path violating
  the fail-open promise); aligned with diffManifests' `?? []` defense.
- **N6 corrupt records no longer paralyze whole-package diff (review fix)**: a single record missing
  `capabilities` (old-layout residue/manual edit) previously made diffManifests throw TypeError, caught
  and swallowed — that plugin's every later upgrade diff was permanently silent with no notice;
  diffManifests now returns empty diffs for non-object prev/next, recordScan diffs before writing
  (old implementation: when diff threw, the new record was already written and claimed a no-op).
- **tools/execute deny scan-failure fail-closed (review fix)**: a failed scan previously kept worst at
  clean and silently passed (contradicting internal-plugin's M9 "deny scan failure must fail-closed" —
  the code-execution surface is more dangerous than installing a plugin); now deny + scan failure →
  blocked. Also notes are no longer silently dropped when next returns non-text content (fronted as
  standalone text).
- **vet self-scan declared surface gaps (review fix)**: DECLARED_MODULES gains `http2` (vet does import
  and patch it; previously misattributed as declared via the substring 'http'); DETECTION_DATA_FILES
  completed with all rule files in scanner-bin/rules/ (network-exfil/secrets/host-capture/
  destructive-ops etc. previously omitted, so exfil-endpoint samples were counted as a declared
  capability surface).
- **Render/validation small fixes (review)**: vet_diff multi-record note key omitted → render no longer
  outputs literal "undefined"; registry tarball bare `..` members no longer missed (unpack writes
  outside tmpdir); archive old-format comment 15→18 chars.
- **Honeypot lure template sources zero sensitive literals (review fix)**: lure content (`.env`
  key=value lines, credentials.json private-key headers, aws-credentials key names) split into
  Array.join assembly — pre-commit sensitive scan and vet self-scan R7 no longer false-positive (R7/N2
  fold string `+` concatenation back into "key=sk-" shapes hitting env-key-assignment rules, so a
  non-foldable join is used; generated content is byte-identical to the pre-split version). Previously
  the honeypot files were blocked by the pre-commit hook on first commit, and (dogfood case) R7
  self-scan hits — now eliminated at the root.
- **Credential list / contract / canary base snapshot (review fix, C3 discipline gap)**:
  `os.homedir()` prefers `$HOME` on POSIX, so an in-process plugin changing `process.env.HOME` could
  redirect all three dependencies — ① confirm-block family-2 credential body list (interception broken:
  deleting the real ~/.ssh/id_rsa no longer hit); ② contract default contract dir (M1 validation layer
  silently degraded to no-contract); ③ ensureIntegrityCanaries default root (after hot-reload canaries
  register to the new home, real ~/.dsh canaries lose protection). All three unified to a module-load
  snapshot (vet loads before third-party plugins; the value at that moment is the user's real value);
  confirm-block gains a setCredentialHomeForTest test hook.
- **Turning the guard off no longer loses config (review fix)**: `POST /vet/runtime-guard
  {enable:false}` previously deleted the whole vet entry — hardened/paranoid users turning the guard off
  silently lost the tier and explicit keys like requireAudit; now only the runtimeGuard key is removed and
  the entry kept; the entry is only removed when config is empty (keeping the `[]` boot contract).
- **Runtime-guard state read not overreaching (review fix)**: `readPatchRuntimeGuard` scanning stops at
  the vet entry boundary, no longer misreads a same-named `runtimeGuard` key in a later plugin entry
  (unified with readPatchVetKeys' P2-8 boundary rule).
- **Tier observation copy localized (review fix)**: the R19 observation-escalated alarm body
  "typosquat observation" → "package-name impersonation observation"; no empty "e.g.(…)" suffix when no
  evidence sample exists.
- **README/i18n aligned with actual capability**: corrected outdated/contradictory items in the
  "explicitly not detected" table — supply chain is now covered by R10 install hooks (incl.
  prepare/preuninstall) + dependency list + OSV exact-version query (opt-in osvCheck); indirect
  references (`process["getBuiltinModule"]`/`globalThis.process`/`(0, eval)` etc.) detected since
  round-9/F4; R14 row adds .psm1/.zsh and python/ruby/perl download-and-exec; rule toggles and table
  header R1-R18 → R1-R19; official package count 195 → 187 (0.1.1-rc.2 installed set); live alarm kinds
  24 → 41 (i18n suggest dictionary); EN/ZH divergent rows (EN non-source-code file lines, ZH runtime
  behavior lines) completed both ways; i18n home stats synced (19 rule classes / 187 official packages /
  41 alarm kinds).

## [0.2.6] - 2026-08-23

### Added
- **DSH 0.1.1-rc.2 (npm-public) adaptation (round-15)**:
  - Telemetry config monitoring (G-3) now understands the new row-list patch format
    (`- id: session-telemetry-otel` + `config:` block; OTLP exporter passthrough `url`/`mode` keys)
    while keeping the legacy `telemetry:` block format; reads the new home-layer patch
    (`$DSH_HOME/cordis.patch.yml`, hot-reloaded by boot, outranks the profile layer) in addition
    to profile-level files. Privacy discipline unchanged (sha16 url hash only).
  - R19 typosquat core-list extended with npm-public official names (`dsh-agent`, `dsh-subagent`,
    `dsh-sandbox`, `dsh-workflow`, `dsh-web-frontend`, `dsh-api-gateway`, `dsh-app-boot`,
    `dsh-host-webserver`, `dsh-client-connection`); still info-only, never in verdict, rule-data
    change (no engine bump, cache invalidates by content hash).
  - Verified no change needed: plugin contract (cordis@4 bundles), control-plane path shapes
    (`/api/` prefix + `session.*` vocabulary unchanged), official-package baseline (first-seen
    auto-trust per version; new family versions pass), `dsh plugin --profile add` CLI.
  - Docs: README gains the npm-public bundle-mount note; new tests for both patch formats and the
    home-layer override (privacy assertions intact).
  - Follow-up review hardenings (round-15 re-review, launcher-source-verified): `homePatchPath()` now
    mirrors `resolveDshHome` exactly (whitespace-only `$DSH_HOME` = unset, `~` expansion); R19 +5
    doc-visible official names (`dsh-session-telemetry-otel`, `dsh-session-telemetry`, `dsh-goal`,
    `dsh-headless`, `dsh-mcp-client`) diffed against the installed 187-package npm-public set.
    Cross-checked: `--patch` overlays remain launcher-flag-only (invisible to plugins, not
    hot-reloaded → outside G-3's hot-reload model) and the profile `cordis.yml` root is rewritten
    to an empty stub every boot (both recorded as documented limits, no code change needed).
- **Static scan-surface extensions (R17/R18, ENGINE `static-v13` → `static-v14`)** — closes the two
  P0 blind spots from the third-party DeepSeek-Harness plugin audit (40 attack paths, P2/G-1/G-3):
  - **R17 !!js config surface**: root-level `cordis.yml` / `cordis.patch.yml` / `*.patch.yml` /
    `plugin.yml` are now scanned for `!!js` configuration-as-code expressions — presence
    observation (certain, info), dangerous-verb enumeration (info, e.g. `child_process`/`eval(`/
    `fetch(`/shell tools), base64/hex decode hook-in, and **"verb + exfil-host / credential-path"
    double combos → high/likely** (test/CI dirs and generic packages stay info). Text is only
    extracted, never evaluated (red line); narrow line-based parser with hard caps (64 exprs/file,
    8KB/expr, 6 continuation lines) — no complete YAML semantics, no new dependency, no ReDoS surface.
  - **R18 instruction/skill injection observation (G-1)**: `AGENTS.md` / `CLAUDE.md` / `CODEGOV.md`
    and `SKILL.md` under `skills/` or `*.skill` dirs are scanned with **combined-text matching**
    (instruction-rewrite intent × credential/exfil/persistence action, ≥2 independent group hits;
    a single string never fires — no rule-data self-hits). v1 is all-info observation; escalation
    gates on real-corpus false-positive rates in a later version.
  - **Noise/attack-surface discipline**: both surfaces are gated by `request.surface`
    (`configFiles` / `instructionFiles`, default on), which enters the cache key; per-rule off via
    `rules: {R17:false}`; per-deployment off via new `scanSurface` config; R17/R18 files and their
    tests are registered in `DETECTION_DATA_FILES`/fixture exemption so vet's own self-scan stays
    pinned and clean (`check:self` retained decisive = 0). Engine version bump invalidates stale caches.
  - New tests: `test/r17-config-scan.test.ts`, `test/r18-instruction-scan.test.ts` (hits, downgrades,
    surface/rules toggles, cache-key switching, DoS caps).

- **Phase 3 — observation surface (round-13, ENGINE `static-v14` → `static-v15`)**:
  - `observeLoopback` (default off): local-API loopback observation — plugin requests to
    127.0.0.1 enter the N3 ledger, and control-plane path hits (`/api/`, `session.*`, `/plugins/`)
    attributed to third-party plugins raise yellow `loopback-control` (alarm-only, dismissible;
    covers audit paths P15/P17/G-2/G-5 observationally — RPC auth itself remains dsh-side work).
  - `telemetryDiff` (default on): telemetry config sensitization (G-3) — polls profile
    `cordis.yml`/`cordis.patch.yml` for telemetry exporter `url`/`mode` hashes; cold start records
    only, host change → yellow (restart verification). Only hashes are stored — config content never
    enters alarms/archive; independent of `runtimeGuard`, reads via `withVetSelfIo`.
  - `skills` added to T2 sensitive path segments: skill-catalog writes reuse fs-write/install-write
    semantics (G-1 runtime surface).
- **Phase 4 — supply-chain (round-13)**:
  - **R19 typosquat observation (P4/G-9)**: package name/deps vs a curated core list of official
    `@deepseek-ai` names — Levenshtein ≤1 or visual homoglyphs (`dshh`, `d5h`, `dsh_tool_bash`);
    info/heuristic only, never into verdict; DP-based distance (no ReDoS surface); per-package cap 8.
  - `thirdPartyBaseline` (default off, P7 hardening): non-official packages get a first-install
    content-hash baseline; same-version content changes → red, exemptable via
    `acknowledgedPackageHashes`. Change-detection only — the static verdict scan always still runs.
  - New tests: `r19-typosquat`, `loopback-observe`, `config-diff`, `third-party-baseline`
    (803/803 passing; self-scan gate pinned-match, retained decisive = 0).

### Fixed
- **Break the `invariant` ↔ `runtime-guard` circular dependency**: package constants
  (`PACKAGE_NAME`, `PLUGIN_ENTRY_ID`) moved to a new zero-dependency `src/package-meta.ts`;
  `lib/invariant.js` re-exports them unchanged (API compatible, tests keep importing from it).
  `runtime-guard` / `internal-plugin` / `scan-plugin` / `status-route` now import constants
  directly — importing `PACKAGE_NAME` no longer transitively loads the whole runtime-guard
  chain, and the ESM module graph is acyclic.

### Docs
- **README / README.zh: document all `DSH_PLUGIN_VET_*` environment variables** (cache /
  baseline / archive / forensics / contracts / stats dirs + the internal `DSH_VET_SIDECAR_PID`
  registry) — only cache/baseline were previously mentioned.

## [0.2.5] - 2026-08-22

User-reported false alarm: saving `~/.dsh/settings.yaml` (manual edit picked up by the host, or saved by DSH itself) raised unattributed red `fs-destroy` / yellow `fs-probe` on `.settings.yaml.<pid>.<uuid>.tmpdir`.

### Fixed
- **Exempt host atomic-write staging dirs from unattributed fs alarms**: DSH's `writeFileAtomic` stages every save in a `.<name>.<pid>.<uuid>.tmpdir` dir next to the target, then always removes it — pure housekeeping, but the existing exemption only covered `~/.dsh/web/`. Now matched at segment level anywhere under `~/.dsh/`, still only when unattributed + stack untampered; honeypot/integrity kinds, plugin-attributed ops, the real config files, and credential-face temps (`<file>.<hex12>.tmp`, a different protocol) keep alarming.

## [0.2.4] - 2026-08-21

User-reported regression fixes (@dsh-traffic-light scan-fail alarm):

### Fixed
- **Restore `typescript` runtime dep (0.2.3 regression)**: the round-3 "zombie dep" call missed scanner-bin/** (14 files import it); prod-only installs crashed the scanner at startup → scan-fail on every plugin. Reproduced on a clean install; fix verified the same way. Bumped to 0.2.4.
- **Readable scanner-crash diagnostics**: name the missing dependency from stderr instead of a bare JSON parse error; async + spawnSync paths.

### Added
- **Bare-import closure gate**: shipped lib/** may only import declared deps or node builtins (react/react-dom exempt: host-provided). Would have blocked the 0.2.3 release; gated in vitest + prepublishOnly.

## [0.2.3] - 2026-08-21

Output of the full round-3 review (each fix has a regression test):

### Fixed (user feedback: host housekeeping denoise)
- **Denoise unattributed alarms on DSH web temp artifacts**: atomic-save housekeeping (`.name.json.<pid>.<uuid>.tmpdir` lstat+rmdir) flooded red/yellow alarms. Now exempt when unattributed + untampered; plugin-attributed, sensitive, non-temp, honeypot/integrity and credentials/sessions surfaces still alarm.

### Fixed (round-5 review additions)
- **Pack-integrity closure check was silently idle**: `\\.{1,2}` in a regex literal matches a literal backslash, not an escaped dot → zero matches, check printed "✓ all closed". Fixed regex + added a self-check probe + vitest gate.

### Fixed (round-4 review additions)
- **vet_label could crash on malformed capability records**: missing fields became undefined after JSON round-trip, piercing the `=== null` guard (same family as the DSH.SO bug). Now null/undefined both checked, sections render empty on non-arrays; latest/note tightened too.
- **Tarball member pre-check missed backslash members**: '..\\..' is inert in GNU tar but Windows bsdtar treats backslashes as separators. Pre-check now rejects them (npm pack normalizes, zero false-positive risk).

### Fixed
- **Scanner concurrency cap ineffective**: the queue path never updated activeScans, so pump drained the whole queue at once (measured peak 7 vs cap 2). Queued tasks now account and pump.
- **upstream-radar resolvable from the scanned package tree (isolation break)**: a planted fake could be exec'd inside the scanner. Resolution now stays inside vet's own tree, with defense-in-depth rejection.
- **Tarball reconciliation hardening**: `-tzf` member pre-check before unpack (no absolute/`..`/drive paths); dist.tarball host pinned to the registry origin.
- **vet_label / vet_diff crash on single-version records (DSH.SO bug)**: null fields were dropped by execute and came back as undefined past the `!== null` guard. Both render guards now check null/undefined.

### Changed
- **Removed unused runtime dep `typescript`** (build-time tsc only). [Reverted in 0.2.4 — the grep missed scanner-bin/**]

## [0.2.2] - 2026-08-21

### Fixed
- **npm files whitelist missed loose dirs (release blocker)**: lib/tools, lib/audit, lib/guards, pkg-root.js, invariant.js etc. weren't shipped → ERR_MODULE_NOT_FOUND on load. files now ships all of lib; relative imports closed everywhere.
- **fetch(Request) body blind spot (round-2 #1/#6)**: body inside Request bypassed all three observation channels. Request is cloned and observed async now; string and Request bodies share the same scans.
- **Hot-path sync disk IO (round-2 #2)**: dismissal persistence read the file on every record(). Now an O(1) in-memory cache.
- **saveDismissed hardcoded dir (round-2 #3)**: now derived from dirname(DISMISSED_FILE).
- **fetch wrapper lacked C4 tamper detection (round-2 #5)**: tamper + sensitive egress now raises attribution-tampered red like other modules.
- **Forensics files grew unbounded (round-2 #10)**: filenames now rotate per session (<plugin>-<ts>.jsonl).

### Changed
- **Peer ranges to ^0.1.1-rc.1 (DSH 0.1.1 compat)**: semver prerelease rules made ^0.1.0-rc.8 unsatisfied; API verified identical.
- **Cached wildcard regexes (round-2 #4)**: patternMatchPath no longer compiles per call.
- **Pack-integrity checks expanded**: relative-import closure in lib/**, bin/exports reachability, ship-set boundary (no src/scripts/test/scanner-bin/*.ts), hard error on missing files entries. Enforced in prepublishOnly.

## [0.2.1] - 2026-08-21

### Added
- **N3 key-exfil attribution grading**: unattributed hits downgraded to yellow "needs human triage" (drop "100% confirmed"); attributed stays red; canary hits unaffected.
- **Capability extraction denoise**: hosts shape validation; bare-literal fsPaths tightened; hasExec gating; Function("return this") exempt.
- **baseline-mismatch reworked**: async npm registry reconciliation — byte-equal = stale baseline (auto-refresh, yellow); different = red confirmed; unreachable = fail-closed red. New `acknowledged-package-hashes` config for legitimate local edits (one-time yellow, transparent).

### Fixed
- N3 unattributed false positives: secret-shaped text in host docs/sessions is normal; shape hit ≠ exfiltration proof.
- Capability extractor noise: bundled helpers (fork/exec) tripped upgrade-cold; comments/error text/relative refs leaked into fsPaths; template fragments into hosts.
- baseline-mismatch misdirection: reinstall/local patches looked like tampering. Registry reconciliation + hash registration fix both.

## [0.1.21] - 2026-08-20

### Added

- **Forensics mode (P0-2, cross-hardening #6)**: once a plugin is confirmed malicious (N4 canary leak),
  `arm` puts it under forensics and every subsequent fs/child_process/network op of that plugin is appended
  to `~/.dsh/vet/forensics/<plugin>-<ts>.jsonl` (0600/0700). Wired into `recordCanary` and the N3 ledger
  fs/net observers (new `src/guard/forensics.ts`). Fail-open, no session-content capture (same data plane as
  the N3 ledger). Tests `test/v2-forensics.test.ts` (7 cases).


- **`vet_label` tool (M2 capability nutrition label, P0-1)**: prints a human-readable "nutrition label" for a
  plugin package — the files it touches (with sensitive-path marking), the hosts / subprocesses it references,
  its third-party imports (capability unknown), and its network/exec capability flags (incl. the ESM named-import
  blind-spot marker), plus a one-line summary of the last upgrade diff. Read-only, purely local, reads the same
  N6 capability history (`~/.dsh/vet/capabilities.json`); no scan, no network. It reports *declared* static
  capabilities; runtime observed/dormant capabilities stay with the running shield. New `label()` query in
  `src/guard/version-diff.ts`; registered in `src/index.ts`.

- **Ghost/zombie dependency audit (P0-2, cross-hardening #9, new rule R16)**: the scanner (files mode +
  package.json) reconciles *declared* (dependencies/devDependencies/peerDependencies/optionalDependencies) vs
  *referenced* (code imports) vs *installed* (node_modules): ghost deps (imported but undeclared) and zombie
  deps (declared but missing) are emitted as info/heuristic `R16` findings and recorded into the N1 manifest
  as `ghostDeps`/`zombieDeps`, which `vet_label` (M2) prints and N6's version diff displays. `@deepseek-ai/*`
  is never flagged (host trust boundary). The declared/installed state feeds the scanner cache key (`deps`
  fingerprint) so results never go stale; gate `rules:{R16:false}`. ENGINE static-v12 → static-v13 (caches
  invalidate). Tests `test/v2-ghost-zombie.test.ts` (14 cases).

- **M1 semantic-contract core (P0-5, record stage)**: new `src/guard/contract.ts` — a deterministic,
  offline contract schema + laxity validator + scope matchers + three-level trust priority
  (code facts > runtime observations > contract promises). A contract the user's own agent authors locally
  (`vet.contract.json`, schema 1: fs paths, hosts/ports, commands, env) is validated: bare `**`/`*`/empty
  paths, mid-globstar, wildcard hosts/commands and bad schema are rejected deterministically; bounded forms
  (`/<dir>/**`, `/tmp/<seg>/out`, `*.example.com`) are accepted. Contracts never override code facts or
  swallow out-of-scope observations, and the record stage never intercepts (N7 untouched). Tests
  `test/contract.test.ts` (27 cases).

- **M1 contract wired into runtime T2 sink / N1 diff (P0-5, plan-A record stage)**: with config
  `contract.enabled` (default on) plus a per-plugin contract file, runtime alarms are reconciled against
  the contract: out-of-scope → info `m1:contract-violation` (collapses by source/kind/plugin/field),
  rejected contract → yellow `m1:contract-rejected` (once per plugin), and a *code fact* (N1 hidden
  capability) contradicting the contract → yellow `m1:contract-distrusted` (once per plugin). The contract
  is strictly advisory — it never suppresses code-fact or observation alarms and never intercepts (N7
  untouched); no contract file = byte-for-byte zero behavior change. Tests
  `test/v2-m1-wiring.test.ts` (10 cases).

- **T2 hook integrity heartbeat (P0-2, cross-hardening #2)**: every T2 wrapper (fs / fs.promises / child_process
  / http / https / net / http2 / tls via patchModule/patchNetworkModule, plus the manual dgram.createSocket and
  globalThis.fetch wrappers) is branded with a module-closure-private `Symbol` (`brandVetHook`) — an extractable
  marker that a copied `toString()` cannot spoof. `hookHeartbeat()` re-checks the current module exports for the
  brand (registry keyed by module object); in `runtimeGuard: watch` a periodic timer (runtimeIntervalMs × 4,
  min 5s, unref'd, cleared on dispose) raises a yellow `t2:hook-heartbeat` alarm listing the stripped ops if any
  wrapper was removed/replaced (e.g. a plugin rewriting `require.cache` exports to bypass T2). Zero config, zero
  network, alarm-only. Tests `test/v2-hook-heartbeat.test.ts` (6 cases).

- **Self-scan trust annotation — vet scanning vet**: scanning vet itself (realpath-based) returns a `selfScan` block + Trusted scorecard instead of a raw Critical radar; findings stay visible.
  - (1) Declared-capability downgrade: undeclared dangerous tokens keep severity; rule data/decoys/fixtures exempt only on pinned-match.
  - (2) Per-version pinning: `vet-self-pins.json` maps version → scan-set sha256; byte mismatch voids exemptions.
  - (3) `scan_plugin` returns selfScan (isTrustLayer/version/pin/verdict/staticScore/annotation); dsh.so shows the Trusted card.
  - (4) Release gate `scripts/check-self-contract.mjs` on prepublishOnly: unpinned/mismatched/undeclared-decisive → publish refused.
  Tests: self-scan (27) + self-pin (6); end-to-end: pinned-match clean, 325 findings all classified (declared 128 / datasetRef 11 / devFixtures 186 / retained 0).

### Changed

- **Structure refactor of the runtime guard (P0-4, zero behavior change)**: `src/guard/runtime-hooks.ts`
  (1011 lines) is now a public-API barrel over 8 focused submodules — runtime-ops (op tables & HookConfig/
  HookAlarm types), runtime-count (stream byte counters), runtime-heartbeat (hook brand + heartbeat),
  runtime-denoise (path sensitivity / lock-sibling / session-log / stack-tamper / vet-self-io passthrough),
  runtime-classify (classifyOp), runtime-attrib (pluginFromStack / isOfficial), runtime-net (network
  classification), runtime-patch (patchModule / patchNetworkModule). `src/guard/runtime-guard.ts`
  (762 → 492 lines) keeps the `installRuntimeGuard` assembly; the T1 sentinel lifecycle moved to
  `runtime-sidecar.ts` and the T2 alarm/ledger/canary/key-leak/forensics pipeline to `runtime-sink.ts`
  (`createT2Sink(status)`). All public symbols re-exported unchanged from the same module paths — no import-site
  changes; `rootIndexing`/`vetSelfIo` stay module-private, and the sidecar flags write via setters (ESM
  read-only imports). Regression: 35 files / 634 tests green.

- **Code-review batch (0.1.21, zero behavior change)**: `installRuntimeGuard` (380-line single function)
  split into three module-level assemblers — `installSidecar` (T1 spawn/stdout/respawn), `installT2`
  (T2 hooks + network egress patching, sharing rootIndex/sink/hookCfg in one scope) and
  `installHookHeartbeat` — leaving a 48-line assembly body; `validateContract` de-nested into
  `checkScope/checkFs/checkNetwork/checkSpawn/checkEnv/checkMeta` guard-clause sub-checks; five genuinely
  dead exports removed (`resetCapabilityDiff`, `CapabilityDiffStore.hasStatic/staticOf`,
  `ConfirmBlock.isFamily1Blocked`, `isGuardDisabled`). All findings from the full code review were
  verified first — the reported unused-imports and Shield components were false positives and kept.
  Regression: 37 files / 673 tests green.

### Fixed

- **Contract laxity check now rejects unreachable path patterns**: `isValidPathPattern` was written during
  M1 development but never wired into `validateContract` (which only used `isLaxPathPattern`), so
  home-glob (`~/data`), root (`/`) and relative (`./data`) path patterns passed validation while
  `patternMatchPath` could never match them against absolute runtime paths — a contract that silently
  explains nothing. The validator now uses `isValidPathPattern` (plus a new `./`-prefix rejection;
  previously only exact `./` was rejected). Contracts containing such patterns are rejected at load
  (N1 falls back to declared-vs-scanned) instead of loading as dead scope. Tests extended in
  `test/contract.test.ts` (29 cases).

- **Windows/macOS explicit platform gate for the T1 sentinel (P0-6)**: `spawnSidecar` now checks
  `sidecarSupportedOn(process.platform)` (Linux only) and skips spawning the sidecar on other platforms.
  Previously the sidecar would launch, fail its first `/proc/<host>/stat` read, exit 0, and the host would
  treat that as an unexpected exit and respawn it up to 5× with 5s backoff (≈6 wasted node spawns + a
  `t1:sentinel-down` alarm per watch-mode start). Now no sentinel is spawned, the `DSH_VET_SIDECAR_PID`
  env registry is cleared, and a single `info` log explains T1 is unavailable on this platform. In-process
  T2 hooks and the static layer are unaffected. `sidecarSupportedOn` is exported and unit-tested
  (Linux → supported; win32/darwin/freebsd/sunos/openbsd/aix → skipped) — makes the non-Linux degradation
  intentional instead of an accidental spawn-and-exit loop.

## [0.1.20] - 2026-08-20

### Added

- **Defense statistics panel**: shield panel now shows cumulative stats at the bottom — scanned plugin count, alarms recorded, blocked attempts. Lets users see "how much they've been protected". Persisted in `~/.dsh/vet/stats.json` (atomic write, 0600).
- **Startup file existence check**: if `guard/runtime-watch.js` sidecar is missing at startup, emits a red `vet-self-broken` alarm instead of silently degrading. Catches install corruption / accidental deletion (prepublish check catches pack omissions; this catches post-install damage).
- **Correlation detection (4 new alarm types)**:
  - **Key exfiltration content matching**: detects PEM private keys (`-----BEGIN (RSA|DSA|EC|OPENSSH|PGP)? PRIVATE KEY-----`) and AWS Access Key Ids (`(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}`) in outbound network data (http/https/net/http2/tls + fetch + dgram). 100% confirmation of key exfiltration, not just "possible". AWS's documented never-valid example keys (containing "EXAMPLE") are excluded.
  - **spawn + network correlation**: detects when plugin spawns an exfiltration tool (curl/wget/nc/ncat/telnet — only such tools count) then connects to the same target via network within 10s window. Target hostnames are normalized (lowercased, port-stripped) on both sides, and only spawn-then-network ordering counts. Confirms exfiltration sequence.
  - **Write-then-delete correlation**: detects files written then deleted within 10s window (classic ransomware pattern: encrypt then delete original). Only genuine content writes (writeFile/appendFile/streams) count — copy/rename don't.
  - **High-frequency small file reads**: detects 5+ distinct small files (< 1KB) read within 10s window (credential hunting pattern: scanning ~/.ssh/ for keys). Re-reads of the same file don't accumulate.

### Changed

- **Alarm merge/dedup to cut event-storm noise**: correlation-signature alarms (n3-*, canary-leak, n3-key-leak) now collapse by (source, kind, pluginHint) ignoring target -- e.g. a plugin hitting 20 different hosts via spawn+network, or leaking 20 distinct keys, now shows one row with a count badge instead of flooding the 20-slot buffer. Per-file T2 hook alarms (fs-destroy, net, etc.) keep their precise per-target dedup. Merged rows accumulate count, refresh their timestamp, and take the higher severity. This directly reduces alert fatigue from a single plugin generating many distinct-target alarms of the same type. Shield panel now shows the xN badge.


- **esm-guard-coverage dedup**: ESM named import coverage alarm now fires only once per plugin per session (architectural limitation, repeated alerts = alert fatigue).
- **upgrade-cold linked to audit records**: cold-start alarm (`exec + network` combo) now suppressed if an audit record exists for that plugin version — user's audit effort has visible payoff.
- **Red upgrade-diff message**: high-sensitivity capability combo alarm now explicitly tells user to re-run `vet-audit-protocol` skill; message clarifies "alarm auto-dismisses after audit completes".
- **README upgrade guide**: added "Notable changes since 0.1.x" section summarizing major version changes (N1-N6, security hardening, bug fixes) so users don't have to read 7 CHANGELOG entries.

### Fixed

- **spawn + network red false positive (code review)**: the correlation formerly triggered on *any* spawn carrying an HTTP(S) URL in its args (e.g. a plugin spawning its own helper that points at its SaaS) followed by a connection to the same host — a legit integration pattern, reported as red. Spawn targets are now recorded only when the spawned command is an exfiltration tool (curl/wget/nc/ncat/telnet), and matching requires spawn strictly before network (no reversed-order `Math.abs`).
- **Key-leak detection gaps (code review)**: PEM/AWS content matching only reached http/https/net/http2/tls. `globalThis.fetch` and `dgram.send` paths (which already ran inline canary matching) never scanned for key formats — leaks via fetch/UDP were silently missed. Both now run the shared key-leak + canary scan.
- **spawn/net target normalization (code review)**: spawn targets were taken raw from the URL (case preserved, port included) while network targets were lowercased and port-stripped — the same host in different case or with a port never matched. Both sides now normalize via `URL.hostname` / `extractNetworkTarget`.
- **High-frequency read counted re-reads (code review)**: a poller re-reading the same small file inflated the counter; reads now dedupe by path within the window (only distinct small files count).
- **Copy/rename counted as write-then-delete (code review)**: `copyFile`/`cp`/`rename` then deleting the source (a legit move-by-copy) was counted as write-then-delete. Only content writes (writeFile/appendFile/streams) feed write-then-delete and write-amplify now.
- **suspected threshold scaling (code review)**: `markSuspected` (honeypot/canary confirmation) reduces mass-delete/rename/in-place/write-amplify thresholds but left the new high-freq-read and write-then-delete thresholds unscaled. Scaled via `suspectedFactor` now.
- **Empty key-leak test (code review)**: the "key exfiltration content matching" test never exercised detection — only asserted byte counters. Replaced with real `detectKeyLeak` unit tests (PEM variants, AWS match, EXAMPLE exclusion, negatives). Example keys constructed dynamically to avoid triggering secret scanners.
- **PEM key dedup by type, not by content (second review)**: all RSA keys from the same plugin were deduped as one alarm because the match was just the header (identical for all keys of the same type). Now PEM keys are hashed with 200 chars of surrounding context, so different keys in different requests get different alarms.
- **PEM + AWS in same text only reported PEM (second review)**: `detectKeyLeak` returned the first match only. Replaced with `detectKeyLeaks` that returns all matches (both PEM and AWS), so a request containing both key types reports both.
- **IPv6 spawn target mismatch (second review)**: spawn targets with IPv6 addresses had brackets (`[2001:db8::1]`) while net targets had no brackets (`2001:db8::1`), causing misses. Spawn targets now strip brackets to align with net side.
- **Test coverage gaps (second review)**: added 8 tests for `suspectedFactor` scaling (highFreqRead/writeThenDelete thresholds), `hashShort` collision resistance (different content → different hash, same content → same hash, base36 encoding), and fetch/dgram key-leak detection code path verification (via code review, not runtime integration test due to complexity).
- **n3-exfil lifetime yellow false positive (code review)**: n3-exfil yellow formerly fired whenever a secret had ever been read AND any network write occurred in the plugin's lifetime (cumulative counters) — so reading one env token at startup then doing any telemetry POST lit a permanent yellow. Now it only fires when the read→write gap is within the association window exfilAssocWindowMs (default 120s) but beyond the tight sequence-red window — a secret read followed by outbound data hours later no longer triggers. Sequence-red and magnitude-red are unchanged.
- **Strip internal mergeKey from status payload (code review)**: VetStatus.snapshot no longer serializes the internal mergeKey (used only for alarm aggregation) into /vet/status.json; the shield frontend never consumed it.
- **Unattributed key-leak no longer silently dropped (code review)**: recordKeyLeak used to return early on unknown attribution, so a leaked key with no plugin owner never surfaced. Now it records with an empty plugin hint and merges into a single row (consistent with canary-leak), so unattributed key exfiltration is still visible without flooding the buffer.
- **Defense stats no longer hit disk on every alarm (perf)**: incrementAlarmsRecorded/incrementScanned/incrementBlocked used to do a synchronous read-modify-write of stats.json on every call — and sink calls them on every fs/net hook event, i.e. directly in the hot path (event storm = per-op disk I/O). Counters now update an in-memory mirror and only persist on the 5s shield poll (getStats). This removes synchronous file I/O from the guard hot path and fixes the counter inflating on deduplicated alarms.

## [0.1.19] - 2026-08-20

### Fixed

- **rc.8 subpath entryName handling**: DSH rc.8 changed some plugin entryName format to include subpath (e.g. `@deepseek-ai/dsh-tool-subagent-control/list-agents`). VET's `resolvePackageRoot` couldn't resolve such names → `packageRoot === undefined` → `isExempt` returned false → spurious `audit-required` alarms. Added `extractPackageName` to strip subpath before resolution.
- **Unattributed session-log deletion silence**: DSH compresses/rotates `~/.dsh/sessions` logs (zstd removes `session.jsonl.zstd.xxx` shards) as high-frequency unattributed ops — every compression previously produced a yellow `fs-destroy` alarm, flooding real alerts. Now `fs-destroy + sessionLog + unattributed` is fully suppressed; attributed session-log deletion stays red (evidence destruction), unattributed non-session-log sensitive deletion (e.g. `.credentials.yaml`) still alerts.
- **DSH install-tree exemption widened to all profile layouts**: the `~/.dsh/**/node_modules/**` exemption regex previously matched only `profiles(?:/<name>)?` layouts. On machines where the profile dir sits directly under `~/.dsh` (e.g. `~/.dsh/web/node_modules/`), DSH upgrade reinstalling deps (`@joplin/turndown-plugin-gfm`, `@mixmark-io/domino`, …) triggered a flood of unattributed `fs-probe`/`fs-read` false alarms. Regex now matches `~/.dsh/(?:[^/]+/)*node_modules/` — per-profile, hoisted, and root layouts all exempt; real credential surfaces (`~/.dsh/.credentials.yaml`, `~/.dsh/sessions/**`) still alert.

## [0.1.18] - 2026-08-19

### Added

- **prepublish integrity check**: `scripts/check-pack-integrity.mjs` verifies all runtime dependencies (`resolveVetFile`/`resolvePkgRoot` calls) are included in `package.json` `files`. Hooked into `prepublishOnly` to catch missing files before npm publish.

## [0.1.17] - 2026-08-19

### Fixed

- **npm pack missing `lib/guard/`**: `runtime-guard.ts` uses `resolveVetFile('guard/runtime-watch.js')` to locate the T1 sentinel sidecar binary, but `package.json` `files` did not include `lib/guard/` — after `npm install @jieai/dsh-plugin-vet`, the sidecar file was absent and the runtime guard failed to start. Added `lib/guard` to `files`.

## [0.1.16] - 2026-08-19

### Security hardening (post-review batch — C1–C4 critical, M5–M9 major/minor, rule patches)

- **C1 — publish artifact hardening**: the host-side plugin is now published as a single esbuild bundle
  (`lib/index.bundle.js`); the `files` whitelist no longer ships `lib/{guard,guards,tools,audit,skills,
  config,invariant}`. All module-level guard state (`setRootIndexing`, `withVetSelfIo`, `confirmBlock`,
  `canaryStore`, `capabilityDiff`, …) is closure-private — a malicious plugin can no longer reach vet's
  internals via absolute-path `require` (previously verified reachable: full in-process T2/N7/N4/N1 disable,
  `confirmBlock.setMode('off')`, permanent `rootIndexing` blind). Tests still run against per-file `lib/**`;
  `test/bundle.test.ts` verifies bundle shape + closure privacy.
- **C2 — ESM named-import T2 blind spot made explicit**: Node's ESM↔CJS interop snapshots named exports, so
  `import { readFileSync } from 'node:fs'` bypasses all T2 hooks (empirically verified for fs, fs/promises and
  named network imports). The N1 manifest now flags `esmNamedBuiltins` for named/namespace imports of
  fs/fs·promises/child_process/http/https/http2/net/tls/dgram/worker_threads/vm; with `runtimeGuard: watch`
  the guard records a yellow `esm-guard-coverage` notice for such plugins (T1 sentinel + audit protocol remain
  the runtime defense — documented boundary, no silent coverage illusion).
- **C3 — cache & store env hardening**: `DSH_PLUGIN_VET_BASELINE_DIR` and `DSH_PLUGIN_VET_CACHE_DIR` are
  snapshotted at module load (vet loads before third-party plugins), so in-process tampering of
  `process.env` can no longer redirect the capability store, baseline or scanner cache (previously read
  dynamically per call — verified redirect). The scanner cache now verifies a host-injected per-process random
  nonce (stored with the entry, checked on read): an attacker who can compute the content-addressed cache key
  can no longer pre-seed a forged `clean` report into the deny path (verified forgery previously succeeded).
  Redirect is now explicit (`request.cacheDir`, test setters).
- **C4 — attribution tamper detection**: vet snapshots `Error.prepareStackTrace` at module load; when it is
  replaced (forged official frames) or `Error.stackTraceLimit` is dropped below 2 (hint-less → N7 skip,
  family-3/4 suppress), stack attribution is untrustworthy. Sensitive operations then emit a red
  `attribution-tampered` alarm (withholding attribution is itself an attack signal) and N7 family-2
  credential destruction still blocks via a sentinel identity (previously `hint === undefined` bypassed the
  only interception).
- **M5 — T2 ops surface**: added `symlink/link/chmod/chown/mkdir/mkdtemp/utimes/lutimes` (+Sync) to the
  write surface (symlink-target redirection, permission widening, `/etc/cron.d` placement were previously
  invisible) and `lstat/lstatSync` to the probe surface (symlink reconnaissance).
- **M6 — R9 fork-bomb**: `spawnSync/execSync/execFileSync` added to the in-loop spawn set
  (`while (1) { execSync() }` previously evaded R9-1).
- **M7 — vet-store tamper self-check**: capability and baseline stores keep an in-process hash of vet's own
  writes; a load whose content no longer matches (external overwrite by an in-process plugin — neutering
  upgrade-diff or poisoning the baseline) sets a flag surfaced as a yellow `vet-store-tamper` alarm on the
  next scan completion.
- **M8 — N6 sensitive-path matching**: `isSensitiveFsPath` now matches path *segments* (exact, or `-`/`.`
  bounded prefix/suffix) instead of substring — `my-credentials-manager`, `application-credentials-rotation.log`
  etc. no longer false-escalate to red (prefix hits like `shadow-utils` remain flagged, consistent with the
  T2 keyword semantics).
- **M9 — sidecar PID reuse protection**: before SIGTERM, the guard verifies `/proc/<pid>/cmdline` contains the
  vet-sidecar marker (Linux); on mismatch the kill is refused and a warning is logged — an exited sidecar whose
  PID was reused by another process is no longer killed.
- **Rule patches (ENGINE static-v11 → static-v12)**: R2 finds indirect/global eval forms (`globalThis.eval`,
  `window.eval`, `globalThis['eval']`, `(0, eval)`/`(0, Function)`) and folds `require('child' + '_process')`;
  R3 classifies `globalThis.process.exit/mainModule/…` by the same member policy as bare `process.*`
  (previously defaulted to info); R4 accepts `Reflect.defineProperty`; R9's ReDoS parser skips escaped
  parentheses in group-depth counting; R10 adds the npm `prepare` install hook; R14 adds python/ruby/perl
  `-c/-e` download-and-exec patterns; R15 recognizes `undici.request/stream/pipeline/upgrade`.

### dsh.so static-registry integration prep (scanner-only)

- **R3 test/CI downgrade**: `process` access in coverage.*/test/spec/etc. files → info (capability touch), like bin/appShape; `process.exit` in real source stays critical.
- **R12 `scanBasis`**: `'git' | 'npm'` — git: missing entries downgrade to info; npm: stays high. Joins the cache key.
- **`scan_plugin` exposes `capabilities`** (N1 manifest) for portal/audit indexing.

### Fixed: package-root resolution regression in bundle form (C1 fallout)

- **Symptom**: fixed two-level root walk overshot the package root after bundling → ENOENT on AUDIT_PROTOCOL.md, DSH failed to boot; the same pattern lurked in SELF_ROOT, SCANNER_BIN and the T1 sidecar path.
- **Fix**: `src/pkg-root.ts` — resolvePkgRoot walks up to package.json; resolveVetFile probes candidate dirs; all 4 call sites migrated.
- **Tests**: test/pkg-root.test.ts (bundle form, per-file form, fallback).

### Fixed: 17 verified code-review findings (0.1.16 batch)

- **#1-3 stale docs**: "alarm-only / never intercepts" → N7 blocks families 1/2 by default; reworded.
- **#4 fetch(Request) egress blind spot**: Request instances now extracted onto the observation surface.
- **#5 scripts/ whitelist too broad**: process.exit in scripts/ no longer downgrades.
- **#6 cache key hashed huge files**: stat-first now; oversized files join the key by size marker.
- **#7 dgram.send byte count**: sliced by length.
- **#8 OSV ↔ upstream-radar dedup**: shared dedup set; radarImpl injection point added.
- **#9/#12 regexes hoisted to module constants** (hot paths).
- **#10 credentialFiles memoized** (per HOME).
- **#11 README_ASSIGNED renamed** to isReadDataOp.
- **#13 KEYWORD_REGEX_CACHE bounded** (≤512).
- **#14 generateYamlFromObject parses once**.
- **#15 resetUpstreamRadarWarned() exported** (test isolation).
- **#16 allocFinding NaN guard**.
- **#17 open flags composites**: wx+/ax+/as+/rs+/rs recognized.
- **Regression tests**: #4/#5/#6/#8/#17.

### Security review scope

Full code review (three deep-dive passes + manual empirical verification): scanner static engine, runtime
guard layer, storage/governance. 51 new tests (533 total); coverage still above the 70/50 thresholds
(Lines 83.9% · Branches 83.7% · Functions 91.2%).

## [0.1.15] - 2026-08-19

### Added

- **N5 dynamic-string provenance (NEXT-GEN-PLAN)**: "deliberately built so the static layer cannot
  see the target" is itself a signal (G1 complement to N2). New static rule **R15**
  (`scanner-bin/rules/dynamic-targets.ts`) inspects network sinks — `fetch` / `new WebSocket` /
  `http(s).request|get` (incl. `require('http').request`) / `net.connect|createConnection` — and flags a
  target argument that cannot be statically resolved to a string (`stringyValue` + N2 `tryDecodeLiteral`
  both fail) as **info/heuristic**: "network target dynamically constructed — not statically auditable (N5)". The N1 manifest cannot name
  this runtime target, so runtime observation is the only evidence (N1's hidden-capability red alarm is the
  escalation; R15 stays at info per the v2 "escalate only when stacked" policy). Noise controls:
  http(s) options-object form and unresolved plain identifiers there are skipped (ambiguous with the options
  form), fetch/WebSocket first args and net host args are URL/string by contract so unresolved identifiers
  flag; one finding per call site; resolvable targets (literal/constant concat/static template/N2-decodable)
  are never flagged. **ENGINE_VERSION static-v10 → static-v11** (rule-set change; old disk caches invalidate),
  R15 added to RULE_IDS.

- **N6 upgrade behavioral diff (NEXT-GEN-PLAN)**: version-aware capability tracking — the supply-chain
  blind spot "poisoning lives in the diff between old and new versions" (G4). Every auto-scan now records the
  N1 capability manifest per `name@version` into `~/.dsh/vet/capabilities.json` (0600, atomic write, LRU
  keeps the most recent 1000 versions by recordedAt; reuses the content-baseline store infra, same env
  override for tests).
  - On upgrade (a different version of the same package is scanned), the new manifest is diffed against the
    previous recorded version (chosen by recordedAt, no semver parsing): newly added hosts/fsPaths/spawnCmds/
    imports or a gained network/exec capability → yellow `upgrade-diff`; a new high-sensitivity combination
    (exec+network / sensitive-path+network / sensitive-path+exec) → red. Removed capabilities are audit-only,
    never alarmed (narrowing is benign). Cold start (first install) records only; a new manifest declaring
    exec+network double-high gets a yellow `upgrade-cold` notice instead of silence. Same-version
    re-installs refresh recordedAt without diffing; missing version/manifest or storage corruption → no-op,
    fail-open (never disturbs plugin loading).
  - New `vet_diff` tool (registered alongside `scan_plugin`): read-only, purely local — prints a package's
    stored version history and the behavior changelog between its last two recorded versions (added|removed
    hosts/fsPaths/spawnCmds/imports, network/exec flips) for pre-upgrade review and audit.
  - Wiring: `internal/plugin` auto-scan completion (`src/guards/internal-plugin.ts`) → `recordScan`
    (`src/guard/version-diff.ts`); alarms via VetStatus with kind `upgrade-diff`/`upgrade-cold`.
  - Fully offline and alarm-only; the diff compares *declared* manifests only (runtime-hidden/dependency-carried
    capability changes remain covered by N1 hidden-capability + N2 decoding, documented boundary).

## [0.1.14] - 2026-08-19

### Added

- **N3 exfiltration & destruction ledger (NEXT-GEN-PLAN)**: a per-plugin runtime ledger
  (`src/guard/exfil-ledger.ts`) fed by an optional observe channel on the T2 wrappers (near-zero overhead
  when unwired) — never inspects session/chat content, only bytes + operation shapes.
  - Byte counters (lifecycle cumulative): sensitive-path reads (actual result/chunk lengths) and writes to
    non-allowlisted hosts (counted on the request object write/end, incl. streams); both > 0 → yellow
    `n3-exfil`; magnitudes within [0.4×, 3×] (≥512B) → red `n3-exfil-match` (whole-package exfil).
  - Sequence signatures (30s read→action window): READ_SECRET → SPAWN(curl|wget|nc) and READ_SECRET →
    NET_WRITE → red (`n3-seq-read-spawn` / `n3-seq-read-net`).
  - Destruction signature family (10s sliding window): MASS_DELETE / MASS_RENAME_EXT (encryption-marker
    rename) / IN_PLACE_OVERWRITE (read→write same path) / WRITE_AMPLIFY → yellow; two+ families together →
    red `n3-ransom`. node_modules/.git/build outputs, atomic-write locks and transient temp files are
    noise-skipped; conservative thresholds (miss > false-positive); `markSuspected()` (honeypot/canary
    confirmation, N4) lowers a plugin thresholds.
  - Idle ledgers pruned on the VetStatus TTL cadence; alarm-only, never intercepts.
- **N4 canary watermark & integrity canaries (NEXT-GEN-PLAN)**: honeypot lure values now embed one unique
  high-entropy canary (40-hex, keyword-free — preserves the anti-honeypot guarantee); the active set lives in
  memory only. Network wrappers scan URL (once per request) and body text (per chunk, cross-chunk accumulation,
  64KB tail cap); dgram/fetch/spawn are scanned too, with direct / URL-decode / one base64-decode matching
  variants. A canary found outbound → red `canary-leak` (100% exfil confirmation) and the plugin is marked
  suspected in the N3 ledger. Integrity canaries (`ensureIntegrityCanaries`, ~/.dsh only) place two marker
  files (fixed content + self sha256); write/delete → red kind `integrity` — earliest ransomware trigger
  on the profile/credentials surface, backstop to the N3 destruction signatures. Canary sharding/reassembly
  is a documented out-of-scope boundary.

- **N7 confirmation block (NEXT-GEN-PLAN, the only interceptor)**: wrapper-level interception of
  irreversible destruction only (`src/guard/confirm-block.ts` + wiring in `runtime-guard.ts`/`runtime-hooks.ts`).
  - Families 1/2 (default `block`): family 1 — after a certain destructive confirmation (N3 `n3-ransom`
    signature combination / integrity-canary write-delete / N4 canary leak) the plugin's destructive fs ops
    (write/unlink/rename/cp/truncate/createWriteStream, incl. Sync) throw; family 2 — single-shot immediate
    block of credential-body deletion and overwrite-to-existing (exact files: ~/.ssh/id_*, ~/.dsh/.credentials.yaml,
    ~/.aws/credentials, .pgpass, .netrc, .git-credentials, .npmrc). Every block throws an actionable message
    and writes a red `n7-block` alarm.
  - Families 3/4 (default `alarm`): `classifyOp` flags persistence/privilege-surface writes
    (bashrc/cron/systemd/ld.so.preload/sudoers.d/profile.d/autostart/authorized_keys/hosts/ssl) → yellow
    `persistence-write` and supply-chain/install-state writes (node_modules package files, cordis.patch.yml /
    cordis.yml / plugin.json) → yellow `install-write`; copy-pair ops check both source and destination.
    Explicit `confirmBlockFamily3/4: block` upgrades a family to intercept (user opt-in, still never on
    appendFile/new-file writes).
  - Zero-false-intercept guards: official attribution / unattributed ops / vet self IO never blocked, exact
    file-level credential matching, fail-open decision path (any internal error passes the call through),
    process-memory blocked set (restart clears; config changes need restart). `confirmBlock` mode
    (`block`/`alarm`/`off`) + family overrides in `src/config.ts`; T2 classification tests updated for the
    more specific kinds (node_modules write → `install-write`, authorized_keys/cp-to-/etc/hosts →
    `persistence-write`).

## [0.1.13] - 2026-08-19

### Added

- **N1 cross-layer capability diff (NEXT-GEN-PLAN)**: the scanner now produces a per-package capability
  manifest (`ScanReport.capabilities` — hosts/fsPaths/spawnCmds/imports/hasNetwork/hasExec, declaration-side
  facts only, conservative over-collection, module-binding aware: fs/child_process bound via import/require
  incl. destructuring). `internal/plugin` auto-scan registers it at load time; the T2 sink diffs each
  sensitive runtime observation (net-egress/spawn/fs-read/fs-write/fs-destroy/fs-probe) against it — an
  observed sensitive action with zero static footprint (incl. imports) is a **hidden capability** → red
  `n1-hidden` alarm (confidence certain). Imports non-empty conservatively covers any action (capability
  unknown, never-alarm bias). Dormant capabilities are recorded for the future nutrition label (M2).
  Engine version bumped to `static-v10` (cache invalidated).
- **N2 literal decode preprocessor (anti-obfuscation)**: `scanner-bin/decode.ts` statically decodes
  all-literal base64 (`atob`, `Buffer.from(…, base64)`), hex, `String.fromCharCode`, constant
  concatenation and static template strings (≤4KB, ≤2 nesting layers, never executes code, dynamic args →
  undefined) and feeds the decoded corpus back into R13 (exfil endpoints), R7 (hardcoded secrets) and R11
  (sensitive paths) with unchanged rule predicates — hits carry `decodedFrom` + original line for audit.
- **Scan concurrency cap (tech-debt repayment)**: the host-side scanner client now limits concurrent scanner
  subprocesses to 2 (FIFO queue) — bulk plugin loads at first boot no longer spawn unbounded processes.
- **Large-file precheck (tech-debt repayment)**: the engine stats each source file before reading and skips
  files > 8MB with an R8-scan-skipped info finding instead of loading them whole.

## [0.1.12] - 2026-08-18

### Fixed

- **Top-level DSH install tree exemption (fs-probe false-positive flood)**: the install-tree exemption
  regex `/\/.dsh\/profiles\/[^/]+\/node_modules\//` required a profile-name segment between
  `profiles/` and `node_modules/`, so the top-level hoisted tree
  (`~/.dsh/profiles/node_modules`, the pnpm workspace root layout) did not match and fell through to
  the `.dsh` sensitive segment — every DSH restart/plugin-tree re-resolve replayed
  realpathSync(package.json) on top-level `@deepseek-ai/*` packages and flooded the shield with ~20
  (unattributed) fs-probe yellow alarms. The regex now uses an optional segment
  (`(?:\/[^/]+)?`) covering both per-profile (`profiles/<name>/node_modules`) and top-level
  (`profiles/node_modules`) trees. Real credential surfaces (`~/.dsh/.credentials.yaml`,
  `~/.dsh/sessions/**`) and `~/.ssh/node_modules/x` remain fully sensitive — the exemption only
  applies under `.dsh/profiles`. Regression assertions added for isSensitivePath and classifyOp
  (realpathSync/realpath/statSync → no alarm).

## [0.1.11] - 2026-08-18

### Added

- **P-5 official-package content-hash baseline**: SHA-256 content hashes for `@deepseek-ai/*` packages
  compared against a baseline to catch package-name forgery. Baseline storage supports multi-version
  coexistence (key = `name@version`), resource limits (1000 files / 50MB / 10s timeout) against DoS, and
  atomic writes against concurrent corruption. New `contentBaseline` config option (enabled by default).
- **Marketplace scan gate (vet-gate)**: new `runGate()` programmatic API plus a `vet-gate` CLI, callable
  from installer flows such as `dsh-plugin-hub`. Default `mode: report` (alarm-only), OSV off by default
  (second-level feedback), timeout scales with file count. New `bin` and `exports` fields.
- **Runtime network egress observation**: wraps http/https/net/http2/tls/dgram/fetch to observe
  plugin-initiated network requests. Sensitive hosts (webhook.site, requestbin.com, ngrok.io, etc.) → yellow;
  sensitive ports (4444, 5555, 6666, 7777, 1337, 31337) → red. dgram special-cased (instance-method
  wrapping). New `networkEgress` config option (enabled by default).
- **R10 transitive dependency graph**: new `transitiveDeps` config option (off by default) calling the
  upstream-radar CLI to scan the transitive dependency tree. Local installation probed via `createRequire`
  (no npx); OSV-T rule severity lowered to medium (transitive attack surface < direct); silent downgrade with
  a first-run warn when upstream-radar is not installed.

### Changed

- **Baseline hashes use relative paths**: `computePackageHash` uses `relative(packageRoot, fullPath)`
  instead of absolute paths so the same package installed at different paths hashes identically (cross-machine
  consistency).
- **Baseline hashes support binary files**: file contents read as Buffer to avoid utf8 corruption of binary
  data.
- **Byte-order sorting**: baseline files sorted with `<` / `>` instead of `localeCompare` for
  cross-platform consistency.
- **Red alarm on mismatch**: an official-package hash mismatch now records a red alarm via
  `status?.record()` so users know an official package may have been tampered with.

### Fixed

- **Symlink detection**: `computePackageHash` uses `lstatSync` instead of `statSync` to correctly detect
  and skip symlinks.
- **ESM compatibility**: `content-baseline.ts` imports `mkdirSync` directly instead of
  `require('node:fs')`; `engine.ts` uses `createRequire` instead of `require.resolve`.
- **dgram.send argument shapes**: both forms (`msg, port, address` and `msg, offset, length, port,
  address`) supported, extracting the target port/address correctly.
- **upstream-radar output validation**: `Array.isArray(radarResult.vulnerabilities)` guard added so
  unexpected output shapes don't crash the scan.
- **saveBaseline directory**: uses `dirname(baselinePath())` instead of a hardcoded path so the
  `DSH_PLUGIN_VET_BASELINE_DIR` env override keeps directories consistent.
- **Deep security-review fixes (true positives)**: `http.get`/`https.get` are standalone exports whose
  internal calls bypass `module.exports.request` patching — `'get'` added to the patched network ops;
  the OSV network phase is now bounded by a time budget derived from the host request timeout, with
  per-query timeouts narrowed dynamically (remaining / remaining targets), so scans always finish before the
  host kills the subprocess.
- **Alarm panel UI rework**: dismissed alarms moved out of the main shield panel to the bottom of the alarm
  panel — flex two-column layout with collapsible sections and a thin scrollbar; active alarms get more
  visual space.
- **Dependency upgrade**: `@deepseek-ai/*` dependencies rc.6 → rc.7.

## [0.1.10] - 2026-08-17

### Added

- **Crystal Edge borders**: top highlight line on all panels and cards, stronger glass feel
- **Mirror Sheen hover effect**: two-layer gloss (diffuse → focused) on hover
- **Minimal White style**: light mode uses white-on-black design with softer blue-tinted text
- **Alarm detail panel**: standalone alarm detail popup with expand/collapse and copy
- **Instant theme switching**: MutationObserver watches theme changes, no polling delay

### Changed

- **Translucent glass**: light mode at 20% opacity with a grey base for a clearer look
- **Unified card style**: all cards share the same gradient background and top highlight
- **Code review cleanup**: removed dead code (parseLuma/linearize), extracted constants to avoid duplication

### Fixed

- **Theme detection**: light mode no longer incorrectly renders as dark UI
- **isDark()**: now checks the `body[data-ds-dark-theme]` attribute, more accurate

## [0.1.9] - 2026-08-17

### Fixed

- **Session log rotation noise fix**: `isSessionLogFile` now also recognizes sharded session files (e.g. `session.jsonl.zstd.9a3`, `session.jsonl.zst.001`) under `~/.dsh/sessions/**`. An **unattributed** session-log deletion is downgraded from red `fs-destroy` to **yellow** (host self-maintenance cannot attack itself); the `sessionLog` hint still displays. An **attributed** deletion stays red (possible evidence destruction by a plugin).
- **Attribution-layered messaging**: Unattributed alerts now use independent suggest messages (e.g., "Check why there is an unattributed sensitive path deletion") instead of implying plugin responsibility. Session log rotation scenarios have dedicated hint messages.

## [0.1.8] - 2026-08-17

### Added

- **R13 network-exfil**: static detection of hardcoded exfiltration sinks in string literals — Discord/Telegram/Slack webhooks, cloud-metadata endpoints (169.254.169.254 / metadata.*.internal / 100.100.100.200) and .onion destinations. high/likely → suspicious.
- **R14 non-js-scripts**: deterministic text scan of shipped shell/PowerShell/batch files (.sh/.bash/.ps1/.cmd/.bat) for download-and-exec primitives (curl|sh, wget|sh, encoded PowerShell -enc/IEX, certutil/bitsadmin/mshta/regsvr32/rundll32). high (plugin) / info (generic); client source enumeration now includes script extensions.
- ENGINE_VERSION bumped to static-v8 (rule set change → cache invalidation).

### Fixed

- **R13/R14 case-insensitive matching (round-8.1)**: PowerShell/cmd commands are case-insensitive, but R14 patterns only matched lowercase (`IWR`/`iex`/`CERTUTIL -urlcache` leaked). R13 host patterns were also lowercase-only. All affected patterns now carry the `/i` flag, and rule regexes propagate their original flags into the runtime matcher (previously `new RegExp(source, 'g')` silently dropped them).
- **R14 `curl -o` download-only downgraded to medium**: writing a file to disk is not execution — it no longer flips the verdict to suspicious by itself. ENGINE_VERSION bumped to static-v9.

## [0.1.7] - 2026-08-17

### Fixed

- **DSH install tree false positive exemption**: `isSensitivePath` previously flagged
  `~/.dsh/profiles/<name>/node_modules/**` paths as sensitive because the `.dsh` segment triggered
  the sensitive match before the `node_modules` exemption break could execute. This caused false positives
  during plugin loading when `require.resolve` triggered `realpathSync` on package files (e.g.,
  `electron/install.js`, `dsh-traffic-light/package.json`). Now paths matching `/.dsh/profiles/<name>/node_modules/`
  are exempted entirely — these are platform-installed public dependencies, not credential probes. Real
  credential surfaces (`~/.dsh/.credentials.yaml`, `~/.dsh/sessions/**`) remain protected.
  Regression test assertions +4 (250 total cases).

## [0.1.6] - 2026-08-17

### Fixed

- **Improved YAML write robustness (object-based generation)**: v0.1.5 added validation to reject bad YAML
  before writing, but this left users with an error message and no clear path forward. v0.1.6 replaces the
  string-concatenation approach entirely with object-based generation: parse existing file → manipulate JS
  object → regenerate with `js-yaml.dump()`. Bad input files are auto-repaired (with user-visible message).
  Comments are lost but stability is guaranteed — users never need to manually fix broken config files.

## [0.1.5] - 2026-08-17

### Fixed

- **YAML write crash prevention (object-based generation)**: `writeRuntimeGuardConfig` previously composed
  `cordis.patch.yml` by string concatenation — if the user's existing file had unusual structure (e.g. `---`
  document separators, non-standard indentation), the composed output could be invalid YAML. DSH parses this
  file on every boot; invalid YAML crashes the process (`YAMLException: end of the stream or a document
  separator is expected`).
  
  Now uses `js-yaml.load()` to parse the existing file into a JS object, manipulates the object (add/remove
  vet entries), and regenerates with `js-yaml.dump()`. This guarantees valid YAML output regardless of the
  input file's structure. If the existing file is already corrupted (unparseable), it's auto-repaired with
