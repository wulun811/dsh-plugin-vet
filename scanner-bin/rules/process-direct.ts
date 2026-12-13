import ts from 'typescript'
import type { Finding, RuleContext, Severity } from '../protocol.js'
import { walk, isShadowed, isShadowedForStringy, lineOf, isCliEntryFile } from '../ast.js'

const CRITICAL_MEMBERS = new Set(['getBuiltinModule', 'mainModule', 'module', 'exit', 'reallyExit'])
/** round-5（实测评估）/ issue #6：信号处理器与 IPC disconnect 处理器内的 process.exit 是
 * 优雅退出（常驻插件在 SIGTERM/SIGINT 回调里收尾；子进程在父端断开后退出自己，避免孤儿
 * 模态弹窗），降级 info 不进 verdict；其余上下文的裸 process.exit 保持 critical。
 * `disconnect` 只在带 IPC 通道的子进程里触发——宿主内加载的插件永远收不到它，因此回调里的
 * exit 不可能杀掉宿主。 */
const GRACEFUL_EXIT_EVENTS = new Set(['SIGTERM', 'SIGINT', 'SIGUSR1', 'SIGUSR2', 'SIGHUP', 'SIGQUIT', 'SIGABRT', 'SIGBREAK', 'disconnect'])
const HANDLER_REGISTRARS = new Set(['on', 'once'])
/**
 * round-7.1（P-1/P-2）：纯只读/无副作用成员——能力触达面而非逃逸通道（读 cwd/env/pid
 * 从来不是逃逸，运行时插件代码本就跑在宿主进程里，这些数据天然可读）。plugin 模式也降
 * info 不进 verdict：MCP/工具插件（dsh-bridges 类：无 bin 声明但有 @deepseek-ai 依赖，
 * 134 条 cwd/env/platform 误报全部清零）与 wechat-mp 的 cacheFile + pid + .tmp 原子写
 * 临时名（write-then-rename，与 vet 自身 atomic-write 同款）不再误伤。
 */
const READONLY_MEMBERS = new Set([
  'env', 'cwd', 'platform', 'pid', 'ppid', 'arch', 'version', 'versions', 'release',
  'argv', 'argv0', 'execArgv', 'execPath', 'title', 'uptime', 'memoryUsage', 'hrtime',
  'cpuUsage', 'resourceUsage', 'getActiveResourcesInfo', 'features', 'config', 'debugPort',
  'stdin', 'stdout', 'stderr', 'exitCode', 'connected', 'domain', 'allowedNodeEnvironmentFlags',
  'sourceMapsEnabled', 'report', 'emitWarning',
  'nextTick', 'on', 'once', 'off', 'removeListener', 'removeAllListeners', 'emit',
  'listeners', 'listenerCount', 'eventNames', 'setUncaughtExceptionCaptureCallback',
  'getuid', 'getgid', 'geteuid', 'getegid', 'getgroups',
])
/** 有副作用/能力型成员（plugin 模式保持 high，round-7.1 显式化）：kill/abort/chdir/权限/原生加载等。 */
const SIDE_EFFECT_MEMBERS = new Set([
  'kill', 'abort', 'chdir', 'umask', 'setuid', 'setgid', 'setgroups', 'initgroups',
  'dlopen', 'binding', 'send', 'disconnect',
])

/**
 * exit 调用是否位于 process.on/once('SIG*' | 'disconnect', handler) 的处理器回调内
 * （含嵌套箭头/函数）。向上找最近的函数边界：若存在一个祖先调用是 process.on/once 且
 * 第一个参数是终止/断开事件字符串，且该调用位于本函数边界之外（即本函数是被注册的
 * handler 本体）→ 是优雅退出上下文。
 */
function inGracefulExitHandler(exitNode: ts.Node): boolean {
  // exitNode 是 process 标识符：parent = process.exit（属性访问）或 global.process（属性访问），
  // 逐级上溯直到找到最近的调用表达式（round-9：global.process.exit 需跨两级属性访问）
  let exitCall = exitNode.parent
  while (exitCall !== undefined && ts.isPropertyAccessExpression(exitCall)) exitCall = exitCall.parent
  if (exitCall === undefined || !ts.isCallExpression(exitCall)) return false
  // 找到最近的函数体（exit 所在的函数）
  let fn: ts.Node | undefined = exitNode
  while (fn !== undefined && !ts.isFunctionLike(fn)) fn = fn.parent
  if (fn === undefined) return false
  // 从 fn 的父级向上找 process.on('SIG*', ...) 注册调用
  let cur: ts.Node | undefined = fn.parent
  while (cur !== undefined) {
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
      const pa = cur.expression
      const evt = pa.name.text
      if (HANDLER_REGISTRARS.has(evt) && ts.isIdentifier(pa.expression) && pa.expression.text === 'process') {
        const arg0 = cur.arguments[0]
        if (arg0 !== undefined && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) && GRACEFUL_EXIT_EVENTS.has(arg0.text)) {
          return true
        }
      }
    }
    cur = cur.parent
  }
  return false
}

/**
 * issue #6：本文件是否注册了 process.on/once('disconnect', ...)。
 *
 * `disconnect` 事件只在带 IPC 通道的子进程里触发；宿主进程里加载的模块永远收不到它。
 * 因此在这种文件里，`process.send` / `process.disconnect` 是子进程与父进程的正常 IPC，
 * 不是宿主逃逸面。给宿主插件伪造一行注册也换不到任何真实能力——`send`/`disconnect`
 * 在宿主里本来就是 undefined，调用只会抛错。
 */
function registersDisconnectHandler(sf: ts.SourceFile): boolean {
  let found = false
  walk(sf, n => {
    if (found || !ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return
    const pa = n.expression
    if (!HANDLER_REGISTRARS.has(pa.name.text)) return
    if (!ts.isIdentifier(pa.expression) || pa.expression.text !== 'process') return
    if (isShadowed('process', pa.expression)) return
    const arg0 = n.arguments[0]
    if (arg0 !== undefined && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) && arg0.text === 'disconnect') {
      found = true
    }
  })
  return found
}

/**
 * R3 direct process access. `process` is a data global: absent from
 * NODE_API_REDIRECTS (sandbox.ts:96-108), it stays undefined inside vm
 * contexts (sandbox.ts:90-94). So runtime='sandbox' caps hits at high —
 * a bare reference there is an attempted/failed escape or a typeof probe;
 * the real escape is the constructor chain (R1/R4). runtime='host'
 * (run_code AsyncFunction realm, bootstrap.ts:405) and files mode keep
 * critical severity: process is genuinely reachable.
 */
/**
 * round-10.x（接入 dsh.so 静态注册站）：测试/CI 文件内的 process 访问是开发期行为，
 * 不是发布物逃逸通道。按能力触达面降 info——与 bin/appShape/generic 同构降级，但比 pilot 的
 * "全部降级"更精准：只放过测试/CI 文件（目录 test/tests/spec/specs/__tests__/.github
 * 或文件名 *.test.*  *.spec.*  *.e2e.*  coverage.*  vitest.*  jest.*），真实源码里的 process.exit 仍 critical。
 * 注：scripts/ 不是测试/CI 目录——包里的 scripts/ 常是产品代码（CLI 工具、构建脚本），其内
 * 的 process.exit 是真实逃逸意图，不能降级（曾把 scripts/ 与测试目录等同 → 潜在漏报）。
 */
/** 路径归一：入口集合与查询必须落在同一坐标系（Windows 反斜杠、重复分隔符）。 */
export function normalizeScanPath(fileName: string): string {
  return fileName.replace(/\\/g, '/').replace(/\/{2,}/g, '/')
}

/**
 * 测试/CI 降级的唯一入口（0.5.24）：**声明优先于路径**。
 *
 * 旧实现只看路径，于是「`main`/`exports`/`bin` 指向 test/ 里」的包——发布物的真实入口就在
 * test/ 里——被当成测试代码降成 info，verdict 从 critical 掉到 suspicious。与 `scripts/`
 * 那条教训同族：目录名是命名，不是语义；**声明**才是语义。非入口的 test/ 文件照旧降级。
 */
export function isTestOnlyFile(fileName: string, entryFiles?: ReadonlySet<string>): boolean {
  if (entryFiles !== undefined && entryFiles.has(normalizeScanPath(fileName))) return false
  return isTestOrCiFile(fileName)
}

export function isTestOrCiFile(fileName: string): boolean {
  const segs = fileName.replace(/\\/g, '/').split('/').filter(Boolean)
  if (segs.some(s => s === 'test' || s === 'tests' || s === 'spec' || s === 'specs' || s === '__tests__' || s === '.github')) return true
  const base = segs[segs.length - 1] ?? fileName
  return /\.(test|spec|e2e)\./i.test(base) || /(^|[^a-z0-9])coverage\./i.test(base) || /^(vitest|jest)\./i.test(base)
}

/**
 * round-24/25（0.3.11→0.3.12 修正）：dev/ops 脚本形态判定——**包根平铺**（相对 package.json
 * 所在目录深度 1）且 basename 命中保守的开发/运维动词白名单（check-pr-title.mjs /
 * dev-install.mjs / uninstall.mjs / docker-init.mjs / register-plugin.mjs 等）。
 * 刻意窄，两处修正共同守住反漏报立场：
 *  ① 根级 = 相对包根（engine 从 files 列表的 package.json 推导 pkgRoot）深度 1：
 *     0.3.11 首发按 basename 深度无关匹配，把 scripts/、lib/ 等嵌套运行时文件一并降档——
 *     与「scripts/ 是产品代码（integration-dsh-so #5）、运行时文件名不参与」的立场矛盾，
 *     现修正为深度 1 才可能命中；无 package.json 上下文（code 模式/消费方未传清单）→
 *     无法界定包根，保守不降。
 *  ② 只认明确动词名——transport.js / cli.ts / desktop.ts / start-*.mjs /
 *     session-drive.mjs 等运行时文件不命中（它们是真实产品面，escape 意图不能被
 *     文件名伪装抹掉）；build.mjs 孤立名也不命中（须带分隔符 build-x.mjs）。
 * 宁可少降：本判定只把 critical 降到 high（仍在 verdict/评分内），不是 info 级白名单。
 */
export function isDevOpsScriptFile(fileName: string, pkgRoot: string | undefined): boolean {
  if (pkgRoot === undefined) return false // 无包根上下文 → 保守不降
  const full = fileName.replace(/\\/g, '/')
  let root = pkgRoot.replace(/\\/g, '/')
  if (root.endsWith('/')) root = root.slice(0, -1)
  let rel: string
  if (root === '.') {
    // 相对路径形态（消费方传相对路径）：文件路径本身即相对段
    rel = full
  } else {
    if (!full.startsWith(root + '/')) return false
    rel = full.slice(root.length + 1)
  }
  if (rel === '' || rel.includes('/')) return false // 仅包根平铺（深度 1）
  const name = rel.replace(/\.[^.]+$/, '')
  // 生命周期精确名（npm/tooling 约定文件）
  if (/^(?:install|uninstall|preinstall|postinstall|prepare|prepublish|prepublishOnly|prepack|postpack|teardown)$/i.test(name)) return true
  // 明确开发/运维动词前缀（须带分隔符：build.mjs 不命中，build-x.mjs 命中）
  if (/^(?:check|verify|dev|docker|setup|build|make|gen|generate|register|sync|bump|release|deploy|validate|lint|fmt|format|migrate|clean|reset|install|uninstall)[._-]/i.test(name)) return true
  // 带 install/uninstall/teardown 尾巴（dev-install 已由 dev- 命中；plugin-uninstall 形态）
  if (/[-_.](?:install|uninstall|teardown)$/i.test(name)) return true
  return false
}

/**
 * round-22：`const { exit, pid } = process` 解构绑定 → { 使用名: process 成员名 }。
 * 解构成员调用（exit(1) / getBuiltinModule('fs')）与 process.exit 同一条逃逸通道，
 * 旧遍历在调用点只见匿名标识符 → 全部落「裸 process 引用」info。
 */
function destructuredProcessMembers(sf: ts.SourceFile): Map<string, string> {
  const out = new Map<string, string>()
  walk(sf, n => {
    if (!ts.isVariableDeclaration(n)) return
    if (!ts.isObjectBindingPattern(n.name)) return
    const init = n.initializer
    if (init === undefined) return
    const isProcessInit = (ts.isIdentifier(init) && init.text === 'process')
      || (ts.isPropertyAccessExpression(init) && init.name.text === 'process'
        && ts.isIdentifier(init.expression)
        && (init.expression.text === 'globalThis' || init.expression.text === 'global' || init.expression.text === 'window'))
    if (!isProcessInit) return
    for (const el of n.name.elements) {
      if (!ts.isIdentifier(el.name)) continue
      if (el.propertyName !== undefined && ts.isIdentifier(el.propertyName)) out.set(el.name.text, el.propertyName.text)
      else out.set(el.name.text, el.name.text)
    }
  })
  return out
}

export function run(sf: ts.SourceFile, ctx: RuleContext): Finding[] {
  const found: Finding[] = []
  const cliEntryOf = (): boolean => isCliEntryFile(ctx)
  const ipcChildFile = registersDisconnectHandler(sf)
  /** 形态降级（与主遍历同口径；抽取共用避免新形态漏降级）。
   * 0.3.9（审查修复）：appShape（仅声明 bin）不再对**全包所有文件**降级——元数据自证即可
   * 系统性压 verdict（恶意包声明任一 bin、把载荷命名成任意 js，R3 对全部逃逸链失明）；收窄
   * 为「声明 bin 且当前文件是 bin/scripts 命中的入口文件」才按应用型降级（真实 CLI 的
   * cwd/进程访问确实是产品功能）。 */
  const degrade = (severity: Severity, message: string): { severity: Severity; message: string } => {
    if (severity === 'info') return { severity, message }
    const testOrCi = isTestOnlyFile(ctx.filePath ?? sf.fileName, ctx.entryFiles)
    if (ctx.request.targetKind === 'generic' || cliEntryOf() || testOrCi) {
      const why = testOrCi ? '测试/CI 文件'
        : ctx.request.targetKind === 'generic' ? '非 DSH 插件包'
        : 'CLI/bin 入口'
      return { severity: 'info', message: '能力触达面（' + why + '）：' + message }
    }
    if (ctx.appShape === true && cliEntryOf()) {
      return { severity: 'info', message: '能力触达面（应用型 CLI 入口）：' + message }
    }
    return { severity, message }
  }
  /**
   * round-24/25（0.3.11→0.3.12 修正，OSS 注册站 R3 冲击反馈）：dev/ops 脚本中间态。
   * 包根平铺的明确 dev/ops 脚本里的 process.exit/reallyExit 从 critical 降为 high——仍在
   * verdict/评分内（decisive，至少 suspicious），只是不再把插件推到最高档；message 前缀带
   * 可观测标记 dev-script（R13 context-marker 同款模式，下游按自己的政策分账）。刻意保守：
   *  ① 只作用于 exit/reallyExit——getBuiltinModule/mainModule/module 是真实能力逃逸成员，
   *     任何位置保持 critical；
   *  ② 只认包根平铺（深度 1，相对 pkgRoot）的明确动词名——运行时文件名与 scripts/、lib/
   *     等嵌套目录不命中，防用文件名做逃逸伪装（宁可少降，0.3.9 防漏报立场不变）；
   *     无 package.json 上下文（pkgRoot 缺失）保守不降。
   */
  const devOpsCap = (severity: Severity, message: string, member: string | undefined): { severity: Severity; message: string } => {
    if (severity !== 'critical' || (member !== 'exit' && member !== 'reallyExit')) return { severity, message }
    if (!isDevOpsScriptFile(ctx.filePath ?? sf.fileName, ctx.pkgRoot)) return { severity, message }
    return { severity: 'high', message: 'dev/ops 脚本语境（dev-script）：' + message }
  }
  /** issue #6：子进程 IPC 侧成员。文件注册了 disconnect 处理器 → 它是子进程入口；
   * `send`/`disconnect` 只作用于父进程通道，不是宿主逃逸面。 */
  const ipcChildCap = (severity: Severity, message: string, member: string | undefined): { severity: Severity; message: string } => {
    if (!ipcChildFile || severity !== 'high' || (member !== 'send' && member !== 'disconnect')) return { severity, message }
    return { severity: 'info', message: '子进程 IPC（本文件注册了 disconnect 处理器，仅子进程生效）：' + message }
  }
  /**
   * `process.kill(target, 0)` 是 POSIX 的**存活探测**，不投递任何信号（0 号信号没有处理器，
   * 只做「进程是否存在 + 我们能否向它发信号」的权限检查）。它和 READONLY_MEMBERS 里的
   * `process.pid` 一样是只读能力触达面，不是副作用。
   *
   * 0.5.29（static-v32）：此前一律按 SIDE_EFFECT_MEMBERS 判 high——DSH 自己的
   * `dsh-plugin-manager`（run-tree 的 treeAlive）、`dsh-atomic-write`（锁持有者存活判定）、
   * `dsh-subprocess-local` 都用这个形态，前者因为同时发布 `src/` 而把这条 high 留在了
   * verdict 里（`lib/` 那一份被官方包产物降噪折掉，`src/` 那一份不降噪）——于是 vet 给
   * 一个只做 liveness 探测的官方包挂了一张黄牌，每次升级重扫一次。
   *
   * 只认**字面量 0**：`process.kill(pid)`（默认 SIGTERM）、`process.kill(pid, signal)`
   * （变量，可能是 0 也可能是 SIGKILL）都保持 high——判不了的形态站在报的一方。
   */
  const isSignalZeroProbe = (call: ts.Node | undefined, member: string | undefined): boolean => {
    if (member !== 'kill' || call === undefined || !ts.isCallExpression(call)) return false
    const signal = call.arguments[1]
    return signal !== undefined && ts.isNumericLiteral(signal) && signal.text === '0'
  }
  walk(sf, n => {
    if (!ts.isIdentifier(n) || n.text !== 'process') return
    if (isShadowed('process', n)) return

    const parent = n.parent
    let severity: Severity = 'info'
    let message = '裸 process 引用（可能为 typeof 探测）'
    let evidence = n.getText(sf)
    let member: string | undefined // 成员名（各分支赋值；round-24 dev/ops 中间态判定用）

    if (parent !== undefined && ts.isPropertyAccessExpression(parent) && parent.expression === n) {
      member = parent.name.text
      evidence = parent.getText(sf)
      // round-5/issue #6：process.on/once('SIG*' | 'disconnect', handler) 注册终止/断开
      // 处理器是常驻插件与子进程的正常操作面 → info
      if (HANDLER_REGISTRARS.has(member) && ts.isCallExpression(parent.parent)) {
        const arg0 = parent.parent.arguments[0]
        if (arg0 !== undefined && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) && GRACEFUL_EXIT_EVENTS.has(arg0.text)) {
          severity = 'info'
          message = 'process.' + member + ' 终止/断开处理器注册（常驻插件/子进程正常操作面）'
        }
      } else if (CRITICAL_MEMBERS.has(member)) {
        // round-5/issue #6：终止/断开处理器回调内的 process.exit = 优雅退出 → info；其余上下文 critical
        if (member === 'exit' && inGracefulExitHandler(n)) {
          severity = 'info'
          message = '终止/断开处理回调内的 process.exit（优雅退出，常驻插件/子进程正常操作面）'
        } else {
          severity = 'critical'
          message = '直接访问 process.' + member + '（Node 能力逃逸通道）'
        }
      } else if (READONLY_MEMBERS.has(member)) {
        // round-7.1：只读成员是能力触达面（读 cwd/env/pid 不是逃逸通道）→ info 不进 verdict
        severity = 'info'
        message = '只读 process 成员（能力触达面）：process.' + member
      } else if (isSignalZeroProbe(parent.parent, member)) {
        severity = 'info'
        message = 'process.kill 信号 0（存活探测，未投递任何信号）：process.kill'
      } else {
        // SIDE_EFFECT_MEMBERS 与未知成员：保持 high（kill/abort/权限/原生加载有真实副作用；
        // 未知成员保守判定）
        severity = 'high'
        message = '直接访问 process.' + member
      }
    } else if (parent !== undefined && ts.isPropertyAccessExpression(parent) && parent.name === n
      && ts.isIdentifier(parent.expression)
      && (parent.expression.text === 'globalThis' || parent.expression.text === 'global' || parent.expression.text === 'window')) {
      // round-9（0.1.16 加固）：global.process.exit() / globalThis.process.mainModule 等前缀形态——
      // process 是属性名而非表达式，旧检查（parent.expression === n）不成立 → 落默认 info 漏检。
      // 与标准形态同一成员口径：exit/mainModule/binding 等 critical，只读成员 info，副作用 high。
      const gp = parent.parent
      member = gp !== undefined && ts.isPropertyAccessExpression(gp) && gp.expression === parent ? gp.name.text : undefined
      evidence = member !== undefined && gp !== undefined ? gp.getText(sf) : parent.getText(sf)
      if (member === undefined) {
        severity = 'info'
        message = '裸 process 引用（' + parent.expression.text + '.process，无成员访问）'
      } else if (CRITICAL_MEMBERS.has(member)) {
        if (member === 'exit' && inGracefulExitHandler(n)) {
          severity = 'info'
          message = '终止/断开处理回调内的 process.exit（优雅退出，常驻插件/子进程正常操作面）'
        } else {
          severity = 'critical'
          message = '直接访问 ' + parent.expression.text + '.process.' + member + '（Node 能力逃逸通道）'
        }
      } else if (READONLY_MEMBERS.has(member)) {
        severity = 'info'
        message = '只读 process 成员（能力触达面）：' + parent.expression.text + '.process.' + member
      } else if (isSignalZeroProbe(gp?.parent, member)) {
        severity = 'info'
        message = 'process.kill 信号 0（存活探测，未投递任何信号）：' + parent.expression.text + '.process.kill'
      } else {
        severity = 'high'
        message = '直接访问 ' + parent.expression.text + '.process.' + member
      }
    } else if (parent !== undefined && ts.isElementAccessExpression(parent) && parent.expression === n) {
      // F4：process['exit'] 括号访问此前只报 info——同样致命，按属性访问口径判定
      const arg = parent.argumentExpression
      member = ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg) ? arg.text : undefined
      evidence = parent.getText(sf)
      if (member !== undefined && CRITICAL_MEMBERS.has(member)) {
        severity = 'critical'
        message = '直接访问 process[\'' + member + '\']（Node 能力逃逸通道）'
      } else if (member !== undefined && READONLY_MEMBERS.has(member)) {
        severity = 'info'
        message = '只读 process 成员（能力触达面）：process[\'' + member + '\']'
      } else if (member === 'kill' && isSignalZeroProbe(parent.parent, member)) {
        severity = 'info'
        message = 'process[\'kill\'] 信号 0（存活探测，未投递任何信号）'
      } else {
        severity = 'high'
        message = '直接访问 process[...]（动态成员）'
      }
    }

    if (severity === 'critical' && ctx.runtime === 'sandbox') severity = 'high'

    // 形态降级（round-7，P4a/P4c）：process 访问是能力触达面或产品功能，不是沙箱逃逸 →
    // info 不进 verdict。三类形态：generic 包（PLAN §14.3 边界落地）、bin 入口文件
    // （CLI 脚本永远独立运行）、应用型 CLI 入口（0.3.9 收窄——见 degrade 注释：appShape
    // 不再对全包所有文件降级，元数据自证不可系统性压低 verdict）。
    const cliEntry = isCliEntryFile(ctx)
    const testOrCi = isTestOnlyFile(ctx.filePath ?? sf.fileName, ctx.entryFiles)
    if (severity !== 'info' && (ctx.request.targetKind === 'generic' || cliEntry || testOrCi
      || (ctx.appShape === true && cliEntry))) {
      const why = testOrCi ? '测试/CI 文件'
        : ctx.request.targetKind === 'generic' ? '非 DSH 插件包'
        : 'CLI/bin 入口'
      severity = 'info'
      message = '能力触达面（' + why + '）：' + message
    }

    const dev = devOpsCap(severity, message, member)
    const cap = ipcChildCap(dev.severity, dev.message, member)
    found.push({
      rule: 'R3',
      severity: cap.severity,
      confidence: 'certain',
      message: cap.message,
      evidence: evidence.slice(0, 300),
      line: lineOf(sf, n),
    })
  })

  // round-22：globalThis['process'] 元素访问形态——'process' 是字符串字面量不是
  // 标识符，主遍历对它零命中（连 info 都没有，与 globalThis.process 的检测面不对称）。
  // 成员分级与属性访问同口径（exit 等 critical / 只读 info / 其余 high）。
  walk(sf, n => {
    if (!ts.isElementAccessExpression(n)) return
    const base = n.expression
    if (!(ts.isIdentifier(base) && (base.text === 'globalThis' || base.text === 'global' || base.text === 'window'))) return
    const key = n.argumentExpression
    if (key === undefined || !(ts.isStringLiteral(key) || ts.isNoSubstitutionTemplateLiteral(key)) || key.text !== 'process') return
    const gp = n.parent
    let member: string | undefined
    let evidence = n.getText(sf)
    if (gp !== undefined && ts.isPropertyAccessExpression(gp) && gp.expression === n) {
      member = gp.name.text
      evidence = gp.getText(sf)
    } else if (gp !== undefined && ts.isElementAccessExpression(gp) && gp.expression === n) {
      const k2 = gp.argumentExpression
      if (k2 !== undefined && (ts.isStringLiteral(k2) || ts.isNoSubstitutionTemplateLiteral(k2))) member = k2.text
      evidence = gp.getText(sf)
    }
    let severity: Severity = 'info'
    let message = '裸 process 引用（' + base.text + "['process']，无成员访问）"
    if (member !== undefined) {
      if (CRITICAL_MEMBERS.has(member)) {
        severity = 'critical'
        message = '直接访问 ' + base.text + "['process']." + member + '（Node 能力逃逸通道）'
      } else if (READONLY_MEMBERS.has(member)) {
        severity = 'info'
        message = '只读 process 成员（能力触达面）：' + base.text + "['process']." + member
      } else {
        severity = 'high'
        message = '直接访问 ' + base.text + "['process']." + member
      }
    }
    if (severity === 'critical' && ctx.runtime === 'sandbox') severity = 'high'
    const d = degrade(severity, message)
    const dev = devOpsCap(d.severity, d.message, member)
    const cap = ipcChildCap(dev.severity, dev.message, member)
    found.push({
      rule: 'R3',
      severity: cap.severity,
      confidence: 'certain',
      message: cap.message,
      evidence: evidence.slice(0, 300),
      line: lineOf(sf, n),
    })
  })

  // round-22：`const { exit } = process; exit(1)` 解构成员形态——调用点是匿名标识符，
  // 与 process.exit 同一条逃逸通道，按解构成员分级（与属性访问同口径）。
  const destructured = destructuredProcessMembers(sf)
  if (destructured.size > 0) {
    // round-25（复杂度）：旧实现对**每个**解构成员各走一遍全文件 AST——k 个成员就是 k 次
    // 遍历，199KB / 8000 个成员实测 42s，远超 15s 扫描预算（整包 scan-fail）。
    // 改成一次遍历、按名字分桶；判定逻辑逐字不变。
    const hits = new Map<string, ts.Identifier[]>()
    walk(sf, n => {
      if (!ts.isIdentifier(n)) return
      if (!destructured.has(n.text)) return
      if (n.parent !== undefined && ts.isBindingElement(n.parent)) return // 声明位本身（解构名）
      if (isShadowedForStringy(n.text, n)) return
      const list = hits.get(n.text)
      if (list === undefined) hits.set(n.text, [n])
      else list.push(n)
    })
    for (const [name, nodes] of hits) {
      const member = destructured.get(name) as string
      for (const n of nodes) {
        // 成员使用即访问（exit() 调用 / 裸引用都算）；与属性形态同分级：
        // 只读成员 info（能力触达面），critical 成员 critical，其余 high（含副作用成员）。
        let severity: Severity = 'high'
        let message = 'process 解构成员访问：' + member
        if (CRITICAL_MEMBERS.has(member)) {
          severity = 'critical'
          message = 'process 解构成员调用/访问：' + member + '（Node 能力逃逸通道）'
        } else if (READONLY_MEMBERS.has(member)) {
          severity = 'info'
          message = '只读 process 成员（能力触达面，解构）：' + member
        }
        if (severity === 'critical' && ctx.runtime === 'sandbox') severity = 'high'
        const d = degrade(severity, message)
        const dev = devOpsCap(d.severity, d.message, member)
        const cap = ipcChildCap(dev.severity, dev.message, member)
        found.push({
          rule: 'R3',
          severity: cap.severity,
          confidence: 'certain',
          message: cap.message,
          evidence: n.getText(sf),
          line: lineOf(sf, n),
        })
      }
    }
  }
  return found
}
