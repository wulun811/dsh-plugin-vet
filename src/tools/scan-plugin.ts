import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { defineTool } from '@deepseek-ai/dsh-tools'
import type { JsonValue } from '../json-value.js'
import { scan, scanBudget } from '../scanner/client.js'
import { buildFileScanRequest } from '../scanner/scan-request.js'
import type { ScanRequest } from '../scanner/protocol.js'
import type { PluginScorecard } from '../report/types.js'
import { renderScorecard } from '../report/render.js'
import { coverageForScan } from '../guard/coverage.js'
import { withUnknownDefaults } from '../domain/coverage.js'
import { PACKAGE_NAME } from '../package-meta.js'
import { isVetSelfPath } from '../pkg-root.js'
import { withVetSelfIo } from '../guard/runtime-hooks.js'
import { computePackageHash, checkBaseline, recordBaseline, saveBaseline, getBaseline, isRecordSuspected } from '../guards/content-baseline.js'
import { isOfficialPackageName } from '../guards/official-catalog.js'
import { annotateSelfScan, type SelfScanInfo } from '../report/self-scan.js'
import { hashScanFiles, pinStateFor, loadSelfPins } from '../report/self-pin.js'
import { listShippedFiles } from '../report/self-scope.js'

export interface ScanPluginArgs {
  target: 'dynamic-code' | 'package' | 'file'
  source?: string
  packagePath?: string
  reason?: string
  /** 扫描基础（协议已支持，P0-3 接线到工具面）：'git' = 仅源码仓（通常不提交构建产物，R12 入口/patch 缺失降 info）；'npm' = registry tarball 真实发布物（默认）。 */
  scanBasis?: 'git' | 'npm'
}

/** 扫描目标是否是当前运行的 vet 实例本身（realpath 比对，round-7.1 P-3；
 * round-5 review B-A1：身份校验收编到 pkg-root 共享实现）。 */
function isSelfPackage(packagePath: string): boolean {
  return isVetSelfPath(packagePath)
}

/**
 * 目标身份判定（PLAN §14.3 边界落地）：DSH 插件包（依赖 @deepseek-ai/* 或声明
 * dsh/cordis bundle）→ 'plugin' 严格逃逸判定；否则 'generic'——process 访问降级为
 * 能力触达面（info），避免把普通 npm 工具包/信任锚的合法宿主进程使用误报为逃逸。
 * P2-2：读用户指定路径属 vet 审计操作——withVetSelfIo 直通（.dsh 下不产生无主自报警）。
 * round-7.1（P-3）：vet 自豁免必须 realpath 验证，不只比 name——本地 file: 安装无
 * registry 校验，恶意 tarball 可把 package.json 的 name 写成 @jieai/dsh-plugin-vet
 * 骗过 generic 降级（R3/R4 全降级、deny 放行）；同名冒名包按最严格 plugin 判定。
 */
export function detectTargetKind(packagePath: string): 'plugin' | 'generic' {
  return classifyTarget(packagePath).targetKind
}

/** 已声明本机补丁表（config.acknowledgedPackageHashes）：`name@version` → 认领的包内容哈希列表。 */
export type AcknowledgedPackageHashes = Record<string, string[]>

/** 目标分类结果（0.3.13）：规则档位 + 官方产物降噪位。 */
export interface TargetClass {
  targetKind: 'plugin' | 'generic'
  /**
   * 官方产物降噪位（0.3.13）：仅当「官方目录成员 **且** 字节可信」时开启——
   * first-seen/match（字节未改动；首见由 registry 对账补锚，是 DSH 升级的主场景），
   * 以及 mismatch 但该 hash 已在 acknowledged-package-hashes 登记（用户声明为本机合法补丁：
   * 差异已被认领，文件仍是官方源码的机器派生）→ 同享降噪。
   * 未登记的 mismatch（疑似篡改）与目录外名字（冒充候选）不开启。
   * 注：自动扫描路径对已登记补丁**提前 return（不扫描）**——零产物噪音，比降噪更彻底；
   * 本工具面是 agent 显式审计请求，照常严格扫描，只是产物命中按官方家族降档。
   * 0.5.38：first-seen 只开 artifacts 档（officialFoldScope='artifacts'）——自身哈希无注册表
   * 背书，首见窗口里源码判定必须保持严格（round-16 决策 1）；match 且非 suspected 才全包折档，
   * suspected（registry 已证伪）的 match 不享任何降噪（与 internal-plugin 同口径，旧实现在
   * 本工具面缺这道检查、等于把已修的洞复活）。
   */
  officialFamily: boolean
  /** 官方降噪范围：'artifacts' 仅产物折档（first-seen）；缺省 = 全包折档。 */
  officialFoldScope?: 'full' | 'artifacts'
}

/**
 * 一次读盘完成 targetKind 与 officialFamily 判定（哈希只算一次）。
 * 首见记录基线、match 开信任降噪、mismatch 严格；targetKind 不再随基线状态翻转
 * （issue #6：官方包首见与 match 都按 plugin 判，信任只体现在 officialFamily/折档范围）。
 * acknowledged 缺省 = 无补丁声明（mismatch 一律不降噪，与旧行为一致）。
 */
export function classifyTarget(packagePath: string, acknowledged?: AcknowledgedPackageHashes): TargetClass {
  return withVetSelfIo(() => {
    let pkg: Record<string, unknown>
    let manifestText: string
    try {
      manifestText = readFileSync(join(packagePath, 'package.json'), 'utf8')
    } catch {
      // 无 manifest 的普通目录（任意代码文件夹审计）→ generic（旧口径，是合法功能面）；
      // 与「manifest 存在但坏掉」分开：后者走下面严格档——generic 对插件判定是宽松方向
      //（R3 全降 info、R2 降 medium），坏清单包恰恰拿到最松判定，与加载面强制 plugin 相反。
      return { targetKind: 'generic', officialFamily: false }
    }
    try {
      pkg = JSON.parse(manifestText) as Record<string, unknown>
    } catch {
      return { targetKind: 'plugin', officialFamily: false }
    }
    if (pkg === null || typeof pkg !== 'object' || Array.isArray(pkg)) {
      return { targetKind: 'plugin', officialFamily: false }
    }
    if (pkg.name === PACKAGE_NAME) {
      // vet 自身（信任锚工具包，process 为子进程实现）→ generic；同名冒名包 → 最严格 plugin
      return { targetKind: isSelfPackage(packagePath) ? 'generic' : 'plugin', officialFamily: false }
    }
    // 官方包：P-5 内容哈希校验（v5 修订：信任内容而非名字；预算参数取默认，B-A4）
    if (typeof pkg.name === 'string' && pkg.name.startsWith('@deepseek-ai/')) {
      const official = isOfficialPackageName(pkg.name)
      const hashResult = computePackageHash(packagePath)
      if (hashResult === null) return { targetKind: 'plugin', officialFamily: false }  // 超限/超时：严格判定
      const hash = hashResult.hash
      const version = typeof pkg.version === 'string' ? pkg.version : 'unknown'
      const store = getBaseline()
      const result = checkBaseline(pkg.name, version, hash, store)
      if (result === 'first-seen') {
        // round-16 review（决策 1）：首见不得降级——自生哈希基线挡得住「改完再装」，
        // 挡不住伪造包名的首见即信（恶意 tarball 首装即记录自身字节为基线）。
        // 首见按最严格 plugin 判定全扫（结果如实呈现给 agent/用户），内容入基线；
        // 后续同内容（match）仍是 plugin，只是开启官方家族降噪（issue #6）。
        recordBaseline(pkg.name, version, hash, store)
        if (!saveBaseline(store)) {
          // S10：基线落盘失败要可见（disk full/权限）——扫描照常，但记录失败
          // （基线不落盘 = 每次加载都按首见严格扫，安全方向，只是性能退化）
          console.error(`vet: baseline 保存失败（${pkg.name}@${version}）——后续加载将重复全量扫描`)
        }
        // 0.3.13：目录成员的首见享产物降噪（升级主场景）；目录外名字不享
        // 0.5.38：只折产物（artifacts 档），源码维持严格——0.5.37 的全包折档把这条首见
        // 窗口的唯一确定性信号也抹掉了；注释上文 round-16「首见不得降级」在产物面上让步，
        // 源码面上不让。
        return { targetKind: 'plugin', officialFamily: official, officialFoldScope: official ? 'artifacts' : undefined }
      }
      if (result === 'match') {
        // 0.5.38：suspected 粘滞检查与 internal-plugin 同口径——registry 已坐实的
        // 「本机字节 ≠ 官方 tarball」即便本地基线自证 match 也不得降噪；已登记补丁除外。
        if (official && isRecordSuspected(pkg.name, version)) {
          const ackList = acknowledged?.[`${pkg.name}@${version}`] ?? []
          if (!ackList.includes(hash)) return { targetKind: 'plugin', officialFamily: false }
        }
        // issue #6（0.5.40）：身份不随基线状态翻转——首见是 plugin，match 后仍然是 plugin。
        // 「字节可信」由 officialFamily/降噪档表达，不再顺手把 targetKind 改成 generic：
        // 同一份字节在加载面（永远 plugin）与工具面（曾经 match→generic）给出两种判定，
        // 用户无法判断哪次可信。官方包的信任降噪仍然生效（critical/high 折 info）。
        return { targetKind: 'plugin', officialFamily: official }
      }
      // mismatch：同名但内容变了 → targetKind 维持最严格 plugin（身份层不因声明放松）；
      // 0.3.13（用户决策「纳入降噪」）：hash 已在 acknowledged-package-hashes 登记 = 用户认领
      // 本机补丁 → 官方家族降噪照给（差异已声明，文件仍是官方源码的机器派生）；未登记不降噪。
      const ackList = acknowledged?.[`${pkg.name}@${version}`] ?? []
      return { targetKind: 'plugin', officialFamily: official && ackList.includes(hash) }
    }
    const deps: Record<string, unknown> = {
      ...(pkg.dependencies as Record<string, unknown> | undefined),
      ...(pkg.peerDependencies as Record<string, unknown> | undefined),
    }
    const hasDshDep = Object.keys(deps).some(k => k.startsWith('@deepseek-ai/'))
    const hasBundleDecl = pkg.dsh !== undefined || pkg.cordis !== undefined
    return { targetKind: hasDshDep || hasBundleDecl ? 'plugin' : 'generic', officialFamily: false }
  })
}

/**
 * round-16 review（决策 3）：file 目标定界——LLM 可控路径不得指向任意设备/管道。
 * 只接受：绝对路径 + 已存在的常规文件；拒绝相对路径/~/展开、目录、非常规文件
 * （fifo/设备/socket——/dev/zero 等无限流会让 readFileSync 无 EOF 直接打爆扫描子进程
 * 内存；fifo 会挂死子进程到超时）、符号链接（与 package-sources 的 walk 纪律一致，
 * 防面越出包根）。vetSelfIo 直通（审计读操作，不自报警）。 */
function validateFileTarget(source: string): void {
  if (!isAbsolute(source)) throw new Error('vet: file target 需要绝对路径（拒绝相对路径 / ~ 展开）')
  let st
  try {
    st = withVetSelfIo(() => lstatSync(source))
  } catch {
    throw new Error('vet: file 不存在或不可访问：' + source)
  }
  if (!st.isFile()) {
    throw new Error('vet: file target 只接受常规文件（拒绝目录/设备/FIFO/符号链接）：' + source)
  }
}

/** 从文件所在目录向上找最近的 package.json 所在目录（上限 4 层；P3-4）。
 * round-4：existsSync 探测也属 vet 审计读操作——不包 vetSelfIo 时，扫描 ~/.dsh 下
 * 非 node_modules 文件会产生无主 fs-probe 自报警（P2-2 修复缺口）。 */
function nearestPackageRoot(file: string): string | undefined {
  return withVetSelfIo(() => {
    let dir = dirname(file)
    for (let i = 0; i < 4; i++) {
      try {
        if (existsSync(join(dir, 'package.json'))) return dir
      } catch {
        return undefined
      }
      const parent = dirname(dir)
      if (parent === dir) return undefined
      dir = parent
    }
    return undefined
  })
}

/** 读包根 package.json 的 version（P-2 计划：scan_plugin 输出带版本，供档案/版本核对）。 */
function readPackageVersion(root: string): string | undefined {
  return withVetSelfIo(() => {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version?: unknown }
      return typeof pkg.version === 'string' && pkg.version !== '' ? pkg.version : undefined
    } catch {
      return undefined
    }
  })
}

/** 工具面/门禁面的策略输入（0.5.10）：扫描面与网络增强项由部署者配置决定，不由调用方拼。 */
export interface ScanPolicyOptions {
  /** 部署者的扫描面开关（config.scanSurface）。undefined = 全开。 */
  surface?: { configFiles?: boolean; instructionFiles?: boolean }
  osv?: boolean
  transitiveDeps?: boolean
  /**
   * 部署者的规则开关（config.rules，0.5.15）。undefined / `{}` = 全开。
   * 0.5.14 及以前这个键只存在于配置里，从不进入 `ScanRequest`——用户照 README 写
   * `rules: {R17: false}` 什么也没关掉（见 `docs/FAILURES.md` F12 同类）。
   */
  rules?: Record<string, boolean>
}

export function buildRequest(args: ScanPluginArgs, acknowledged?: AcknowledgedPackageHashes, policy: ScanPolicyOptions = {}): { request: ScanRequest; pluginName: string; pluginVersion?: string } {
  if (args.target === 'dynamic-code') {
    if (typeof args.source !== 'string') throw new Error('vet: dynamic-code 需要 source')
    return {
      pluginName: 'dynamic-code',
      request: { kind: 'code', language: 'js', runtime: 'host', code: args.source },
    }
  }
  if (args.target === 'file') {
    if (typeof args.source !== 'string') throw new Error('vet: file 需要 source')
    // round-16 review（决策 3）：路径定界（绝对路径 + 常规文件），见 validateFileTarget
    validateFileTarget(args.source)
    // P3-4：file 目标也尝试识别插件形态——从文件所在目录向上找最近的 package.json（上限
    // 4 层，覆盖包内嵌套子目录），找到则按包判定（插件文件的逃逸判定不再恒降级 generic）；
    // 找不到则 generic。detectTargetKind 内部已 vetSelfIo 直通。
    let targetKind: 'plugin' | 'generic' = 'generic'
    let officialFamily = false
    let officialFoldScope: 'full' | 'artifacts' | undefined
    const pkgRoot = nearestPackageRoot(args.source)
    try {
      if (pkgRoot !== undefined) {
        const cls = classifyTarget(pkgRoot, acknowledged)
        targetKind = cls.targetKind
        officialFamily = cls.officialFamily
        officialFoldScope = cls.officialFoldScope
      }
    } catch {
      targetKind = 'plugin'  // 0.5.38：分类异常按严格档（fail-safe 方向），不再静默 generic
    }
    return {
      pluginName: basename(args.source),
      pluginVersion: targetKind === 'plugin' && pkgRoot !== undefined ? readPackageVersion(pkgRoot) : undefined,
      request: {
        kind: 'files',
        files: [args.source],
        targetKind,
        ...(officialFamily ? { officialFamily: true } : {}),
        ...(officialFamily && officialFoldScope === 'artifacts' ? { officialFoldScope: 'artifacts' as const } : {}),
        ...(policy.rules !== undefined ? { rules: policy.rules } : {}),
      },
    }
  }
  if (args.target === 'package') {
    if (typeof args.packagePath !== 'string') throw new Error('vet: package 需要 packagePath')
    const packagePath = args.packagePath // 闭包内 TS 不保留属性 narrowing（同 status-route 修法）
    return {
      pluginName: basename(packagePath),
      pluginVersion: readPackageVersion(packagePath),
      request: packageScanRequest(packagePath, acknowledged, policy),
    }
  }
  throw new Error('vet: 未知 target ' + String(args.target))
}

/**
 * 包目录 → 扫描请求（0.5.10）。从 `buildRequest` 里拆出来，一是让三分支的入口函数回到可读长度，
 * 二是让「工具面怎么给策略」单独可读：身份、扫描面、网络增强项各自从哪儿来，一目了然。
 */
function packageScanRequest(packagePath: string, acknowledged: AcknowledgedPackageHashes | undefined, policy: ScanPolicyOptions): ScanRequest {
  // P2-2：列目录/读 package.json 属 vet 审计操作——vetSelfIo 直通，.dsh 下不自报警
  // vet 本体自扫：用权威自扫范围（排除 lib/dsh-src/plugin-scan-tmp 等非本体目录，且已含
  // 经 self-scope 过滤的指令/技能文件——R18 面），与钉扎/门禁同集——否则 pin 算不一致、
  // 豁免失效（普通插件仍全量扫安装产物 + 追加指令文件）。
  // round-16 review（决策 2）：vet 本体自扫用发布物范围（self-scope.listShippedFiles）
  // ——与钉扎/门禁同集：生产安装（tarball 只含 lib/）与开发树字节一致时可 pinned-match，
  // Trusted 可达；旧范围（src 源码树）生产永远 dev-tree（升级后自己不认自己）。
  const selfFiles = withVetSelfIo(() => isSelfPackage(packagePath) ? listShippedFiles(packagePath) : undefined)
  // 0.3.13：官方目录成员 + 字节可信（first-seen/match，或 mismatch 但已声明补丁）→ 非授权源码
  // 产物降噪；未登记 mismatch / 第三方不加此位
  const cls = classifyTarget(packagePath, acknowledged)
  // 0.5.10：请求形状收口到 scan-request——与「加载前自动扫描」同一构造点（不变式 9）。
  // 指令文件开关从此由部署者的 scanSurface 决定，工具面不再无条件扫 AGENTS.md。
  const request = buildFileScanRequest(packagePath, {
    ...(selfFiles !== undefined ? { files: selfFiles } : {}),
    ...(policy.surface?.instructionFiles !== undefined ? { instructionFiles: policy.surface.instructionFiles } : {}),
    ...(policy.surface?.configFiles !== undefined ? { configFiles: policy.surface.configFiles } : {}),
    targetKind: cls.targetKind,
    officialFamily: cls.officialFamily,
    ...(cls.officialFoldScope !== undefined ? { officialFoldScope: cls.officialFoldScope } : {}),
    ...(policy.osv === true ? { osv: true } : {}),
    ...(policy.transitiveDeps === true ? { transitiveDeps: true } : {}),
    ...(policy.rules !== undefined ? { rules: policy.rules } : {}),
  })
  if ((request.files ?? []).length === 0) throw new Error('vet: ' + packagePath + ' 下没有可扫描的源码')
  return request
}

/** scan_plugin：确定性静态扫描工具（verdict 只来自静态层，LLM 不参与）。 */
export function createScanPluginTool(config: { osvCheck?: boolean; scannerTimeoutMs?: number; transitiveDeps?: boolean; acknowledgedPackageHashes?: AcknowledgedPackageHashes; scanSurface?: { configFiles?: boolean; instructionFiles?: boolean }; rules?: Record<string, boolean> } = {}): ReturnType<typeof defineTool> {
  return defineTool({
    name: 'scan_plugin',
    description: 'Static-scan plugin code or an installed package for escape patterns (constructor-chain, direct process access), dynamic execution, hardcoded secrets, and Cordis/DSH bundle contract. Deterministic rule engine in an isolated process; returns a scorecard with verdict (critical/suspicious/clean) and staticScore. 静态层为确定性判定，LLM 不参与。',
    parameters: {
      target: {
        // 实现决策：dsh-tools 类型不支持 enum（ValueSchemaSpec 无 enum 字段），选项写入 description
        type: 'string', required: true,
        description: '扫描目标类型：dynamic-code（源码字符串）| package（插件包目录）| file（单文件路径）',
      },
      source: { type: 'string', description: 'dynamic-code 的源码字符串 / file 的文件路径（绝对路径 + 常规文件；拒绝相对路径/目录/设备/FIFO/符号链接）' },
      packagePath: { type: 'string', description: 'package 的插件包目录（绝对路径）' },
      reason: { type: 'string', description: '扫描原因（审计留痕）' },
      scanBasis: { type: 'string', description: '扫描基础：git（仅源码仓——通常不提交 lib/ 构建产物，R12 入口/patch 缺失降 info 不误报）| npm（registry tarball 真实发布物，默认，R12 按发布物校验）' },
    },
    output: {
      // schema 内联以保留字面量推断（repo 约定，tool-skill 同款）
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          pluginName: { type: 'string', required: true },
          pluginVersion: { type: 'string' },
          scannedAt: { type: 'string', required: true },
          static: {
            type: 'object',
            additionalProperties: false,
            required: true,
            properties: {
              verdict: { type: 'string', required: true },
              staticScore: { type: 'number', required: true },
              // 0.5.20：产出这条结论的引擎。审计档案要写 `rule_set_version:`，而 agent 只能从这里
              // 拿到它——没有这个字段，协议里那一行就成了让 agent 自己猜的值。
              engine: { type: 'string' },
              findings: { type: 'array', required: true, items: { type: 'object', additionalProperties: true } },
              capabilities: {
                type: 'object',
                additionalProperties: false,
                description: '插件静态能力清单（N1 能力差分基础）',
                properties: {
                  hosts: { type: 'array', items: { type: 'string' } },
                  fsPaths: { type: 'array', items: { type: 'string' } },
                  spawnCmds: { type: 'array', items: { type: 'string' } },
                  imports: { type: 'array', items: { type: 'string' } },
                  hasNetwork: { type: 'boolean' },
                  hasExec: { type: 'boolean' },
                  esmNamedBuiltins: { type: 'boolean' },
                  // 0.5.3：命中的具体内建模块（布尔说不出哪个执行面有盲区）
                  esmNamedBuiltinModules: { type: 'array', items: { type: 'string' } },
                  ghostDeps: { type: 'array', items: { type: 'string' } },
                  zombieDeps: { type: 'array', items: { type: 'string' } },
                  // C4（0.3.8）：原生二进制感知（文件面证据：.node/.so/.dll/.dylib/.exe/.wasm 等
                  // 扩展名或 ELF/PE/Mach-O/wasm 魔数；预编译产物对 JS 规则面不可审）
                  hasNativeBinary: { type: 'boolean' },
                  nativeBinaries: { type: 'array', items: { type: 'string' } },
                },
              },
            },
          },
          coverage: {
            type: 'array',
            description: '九个观测面的结论（九行固定；没表态的面是 unknown，不是「没问题」）',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                surface: { type: 'string', required: true },
                result: { type: 'string', required: true },
                reasons: { type: 'array', required: true, items: { type: 'string' } },
                observedAt: { type: 'number', required: true },
              },
            },
          },
          selfScan: {
            type: 'object',
            additionalProperties: false,
            description: 'vet 本体自扫注解（仅被扫目标 realpath 确认为 vet 自身时输出）',
            properties: {
              isTrustLayer: { type: 'boolean', required: true },
              version: { type: 'string' },
              pin: { type: 'string', required: true },
              declared: { type: 'object', additionalProperties: true },
              annotation: { type: 'object', additionalProperties: true },
              verdict: { type: 'string', required: true },
              staticScore: { type: 'number', required: true },
            },
          },
        },
      },
      render: (_args, value) => [{ type: 'text', text: renderScorecard(value as unknown as PluginScorecard) }],
    },
    async execute(args) {
      // 0.5.10：扫描面与网络增强项由部署者配置决定——工具面与加载前扫描从此同一份策略、
      // 同一个构造点（不变式 9）。此前 request.osv 之类是这里逐行补的，补漏一个就分叉。
      const { request, pluginName, pluginVersion } = buildRequest(
        args as unknown as ScanPluginArgs,
        config.acknowledgedPackageHashes,
        {
          ...(config.scanSurface !== undefined ? { surface: config.scanSurface } : {}),
          ...(config.osvCheck === true ? { osv: true } : {}),
          ...(config.transitiveDeps === true ? { transitiveDeps: true } : {}),
          ...(config.rules !== undefined ? { rules: config.rules } : {}),
        },
      )
      // P0-3：scanBasis 接线（协议已支持——git 源码仓回扫不误报 R12 入口缺失）
      if (args.scanBasis === 'git' || args.scanBasis === 'npm') request.scanBasis = args.scanBasis
      // P2-1 系列：工具超时与 internal/plugin 同公式（scanBudget：按文件数放大、60s 封顶），
      // 配合 engine 预算对齐（budget=min(files×2s, timeout-1.5s)），大包走 R8-skip 而不是被 kill 报错
      const fileCount = request.files?.length ?? 0
      const timeoutMs = scanBudget(fileCount, config.scannerTimeoutMs)
      const response = await scan(request, { timeoutMs })
      if (!response.ok || response.report === undefined) {
        throw new Error('vet: 扫描失败 ' + (response.error ?? 'unknown'))
      }
      // vet 本体自扫（①+②）：realpath 身份判定 → 版本钉扎 → 声明能力注解（有界豁免）。
      // 非本体一律不产 selfScan——普通插件走原静态判定路径，行为零变化。
      let selfScan: SelfScanInfo | undefined
      if (args.target === 'package' && typeof args.packagePath === 'string' && isSelfPackage(args.packagePath) && request.files !== undefined) {
        const pin = pinStateFor(loadSelfPins(), pluginVersion, hashScanFiles(request.files, args.packagePath))
        selfScan = annotateSelfScan(response.report.findings, { pin, ...(pluginVersion !== undefined ? { version: pluginVersion } : {}) })
      }
      // 0.5.0（补漏）：单次扫描也要说清「哪些面没看」。agent 在审计协议里最需要知道的
      // 不是「clean」，而是「这份 clean 建立在什么之上」——被跳过的文件、没问到情报的 OSV。
      const coverage = withUnknownDefaults(coverageForScan({
        osvEnabled: request.osv === true,
        // 0.5.4：把扫描器自述的 OSV 统计带进覆盖面——单次扫描同样要能说「问了没有问到」。
        osv: response.report.osv,
        transitiveDeps: false,
        runtimeGuard: 'off',
        scanFailed: false,
        sourceCount: response.report.sourceCount,
        skippedFiles: response.report.findings.filter((f) => f.rule === 'R8').length,
        observedAt: Date.now(),
        scope: 'tool',
      })).map((entry) => ({
        surface: entry.surface,
        result: entry.result,
        reasons: [...entry.reasons],
        observedAt: entry.observedAt,
      }))
      return {
        pluginName,
        coverage,
        ...(selfScan !== undefined ? { selfScan } : {}),
        ...(pluginVersion !== undefined ? { pluginVersion } : {}),
        scannedAt: new Date().toISOString(),
        static: {
          verdict: response.report.verdict,
          staticScore: response.report.staticScore,
          engine: response.report.engine,
          // 输出 schema 推断的 findings 项为开放对象，静态 Finding[] 断言为 JSON 值形状
          findings: response.report.findings as unknown as Record<string, JsonValue>[],
          // N1 能力清单：插件静态触达面（hosts/fsPaths/spawnCmds/imports/hasNetwork/hasExec）
          // 供门户/审计工具入库作能力索引；capabilities 缺失时不输出（code 模式无文件上下文）
          ...(response.report.capabilities !== undefined ? { capabilities: response.report.capabilities } : {}),
        },
      }
    },
    presentCall: (args) => ({ card: 'generic', title: 'Scan plugin: ' + args.target, kind: 'read', rawInput: args.target }),
  })
}
