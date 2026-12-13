import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Context, Fiber } from '@deepseek-ai/cordis'
import type { ScanResponse } from '../scanner/protocol.js'
import type { VetConfig } from '../config.js'
import { scan, scanSync, scanBudget } from '../scanner/client.js'
import { buildFileScanRequest } from '../scanner/scan-request.js'
import { resolvePackageRoot } from '../scanner/package-sources.js'
import { PACKAGE_NAME } from '../package-meta.js'
import { isVetSelfPath } from '../pkg-root.js'
import { incrementScanned, incrementBlocked } from '../guard/stats.js'
import { probeQualification, auditRequiredMessage, setArchiveIoWarn } from '../audit/archive.js'
import { canLoad } from '../domain/qualify.js'
import { withVetSelfIo, markOfficialTrusted } from '../guard/runtime-hooks.js'
import { capabilityDiff } from '../guard/capability-diff.js'
import { recordScan as recordVersionScan, isEmptyManifest, consumeCapabilitiesTamper } from '../guard/version-diff.js'
import { classifyStoreRewrite } from '../guard/store-stamp.js'
import { recordScanSummary } from '../guard/scan-summaries.js'
import type { VetStatus } from '../guard/status.js'
import { computePackageHash, checkBaseline, recordBaseline, saveBaseline, getBaseline, consumeBaselineTamper, setRecordSuspected, isRecordSuspected } from './content-baseline.js'
import { verifyAgainstRegistry } from './registry-verify.js'
import { isOfficialPackageName, refreshOfficialCatalogFromRegistry } from './official-catalog.js'
import { parseOsvEvidence } from '../guard/scan-verdict.js'
import { emitAlarm } from '../guard/alarm-emit.js'
import { localSubject, npmSubject } from '../domain/project.js'
import { captureSnapshot, detectDrift } from '../guard/snapshot.js'
import { coverageForScan } from '../guard/coverage.js'
import { SELF_SUBJECT } from '../domain/types.js'

/** typert loader 为 Fiber 附加的 entry 元数据（loader.ts:412 同款访问）。 */
type VetFiber = Fiber & { entry?: { options?: { name?: string } } }

/**
 * 0.3 档位观察抬升（round-16）：hardened/paranoid 下把 R17/R18/R19 的 info 观测报告为黄牌
 * （alarm-only；verdict 不变——静态层产出恒为 info 观测，这里只是把「已经看见的」抬到报警面，
 * 不改任何判定）。standard 档不产生任何额外报警。
 *
 * 0.5.22：R17 的**存在性**观测不抬升。那条记录只说「这个配置里有 !!js」，不含量级也不含动作：
 * 官方 bundle 自己就用 !!js 做合法配置（实测 DSH 本体 13 处），把它抬成黄牌等于按使用宿主
 * 能力报红——用户唯一能做的动作是关掉这个功能，这不叫报警。带危险动词的观测仍然抬升。
 */
export interface ObservationAlarm {
  kind: 'r17-observation' | 'r18-observation' | 'r19-observation'
  message: string
}

/** R17 存在性观测的文案前缀。与 scanner-bin/rules/config-scan.ts 的 CONFIG_PRESENCE_MESSAGE
 * 同源；两个编译单元不能互相 import，一致性由 test/config-profile.test.ts 拿真实
 * runConfigScan 产物钉住（不是再抄一遍字符串互相比对）。 */
const R17_PRESENCE_PREFIX = '配置含 !!js 表达式'

export function observationAlarmsFor(
  findings: readonly { rule: string; severity: string; message?: string; evidence?: string }[],
): ObservationAlarm[] {
  const groups = new Map<string, { rule: string; n: number; sample: string }>()
  for (const f of findings) {
    if (f.severity !== 'info') continue
    if (f.rule === 'R17' && (f.message ?? '').startsWith(R17_PRESENCE_PREFIX)) continue
    if (f.rule === 'R17' || f.rule === 'R18' || f.rule === 'R19') {
      const g = groups.get(f.rule) ?? { rule: f.rule, n: 0, sample: '' }
      g.n += 1
      if (g.sample === '') g.sample = (f.evidence ?? f.message ?? '').slice(0, 80)
      groups.set(f.rule, g)
    }
  }
  const label: Record<string, string> = {
    R17: '!!js 配置注入观测',
    R18: '指令/技能注入观测',
    R19: '包名仿冒观测',
  }
  const out: ObservationAlarm[] = []
  for (const g of groups.values()) {
    const sample = g.sample !== '' ? `（例：${g.sample}）` : ''
    out.push({
      kind: (g.rule.toLowerCase() + '-observation') as ObservationAlarm['kind'],
      message: `${g.rule} ${label[g.rule]} ${g.n} 条${sample}`,
    })
  }
  return out
}

const RANK: Record<string, number> = { critical: 3, suspicious: 2, clean: 1 }
const DENY_RANK: Record<VetConfig['denyOn'], number> = { critical: 3, suspicious: 2 }

/**
 * 读取插件根目录的装机版本（P-1 档案精确匹配用）。包根在 ~/.dsh 下，
 * withVetSelfIo 直通，避免 .dsh 敏感段下每次装插件产出一条无主 fs-probe 自报警（P2-2）。
 */
function readInstalledVersion(root: string): string | undefined {
  return withVetSelfIo(() => {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version?: unknown }
      return typeof pkg.version === 'string' && pkg.version !== '' ? pkg.version : undefined
    } catch {
      return undefined
    }
  })
}

/**
 * 提取包名（处理 rc.8 引入的子模块路径格式）。
 * - '@deepseek-ai/dsh-tool-subagent-control/list-agents' → '@deepseek-ai/dsh-tool-subagent-control'
 * - '@deepseek-ai/dsh-web-app' → '@deepseek-ai/dsh-web-app'
 * - '/path/to/file.mjs' → 原样返回（本地文件路径）
 * 0.3.7 注：`file:`/`link:`/路径形态条目在进入本函数前已由 classifyLocalEntry 分流，不再走包名语义。
 */
function extractPackageName(packageName: string): string {
  // @scope/name/subpath 格式
  if (packageName.startsWith('@') && packageName.includes('/')) {
    const parts = packageName.split('/')
    // @scope/name 至少 3 段（@scope, name, 可能更多）
    if (parts.length >= 3) {
      return parts.slice(0, 2).join('/')
    }
  }
  // name/subpath 格式（非 scoped）
  if (!packageName.startsWith('@') && packageName.includes('/')) {
    // 检查是否是本地文件路径（以 / 或 ./ 开头）
    if (packageName.startsWith('/') || packageName.startsWith('./')) {
      return packageName  // 本地文件路径，原样返回
    }
    // npm 包名带子路径
    return packageName.split('/')[0]
  }
  return packageName
}

/**
 * 0.3.7（DSH 0.1.5-rc.1 同步）：识别「本地文件条目」——非 npm 包名的 entry.options.name。
 * cordis 4.x loader 会把 profile 自置的 insert（绝对路径）规范成 `file:///…` URL；`link:` spec
 * （开发态安装，如 vet 本体 link:/path/plugin-vet）保持 `link:/path` 形态。此前这类名字被
 * extractPackageName 按 `/` 切段成无意义的 `file:`——官方分类必不命中、审计档案名永远无法匹配，
 * requireAudit 下变成**永久伪黄牌**（文案还指挥 agent 去审一个不存在名字的包）。
 * 命中返回解析后的路径，非本地条目返回 null。
 */
export function classifyLocalEntry(rawName: string): string | null {
  const scheme = /^(file|link):(.*)$/i.exec(rawName)
  if (scheme !== null) {
    let p = scheme[2]
    // file:///home/x → /home/x；file://host/x（localhost 语境）→ /x
    if (p.startsWith('///')) p = p.slice(2)
    else if (p.startsWith('//')) p = p.slice(1)
    try { p = decodeURIComponent(p) } catch { /* 非法编码保留原样 */ }
    return p === '' ? rawName : p
  }
  if (rawName.startsWith('/') || rawName.startsWith('./') || rawName.startsWith('../')) return rawName
  return null
}

/** P-5 判定结果：官方包是否豁免；mismatch 携带上下文供 report 模式 registry 对账。
 * round-16 review（决策 1）：exempt 细分原因——first-seen/match 只豁免 deny 升级、
 * 仍跑静态扫描（TOFU 窗口修复）；allowlist/cordis builtin/内容基线关闭（用户显式选择）
 * 才完全跳过。
 * 0.3.5（M2）：first-seen/match 增带 hash/version——首见入锚验证（verifyFirstSeenOfficial）
 * 复用 classify 已算好的哈希，避免二次 computePackageHash（预算 10s/1000 文件）。 */
type OfficialVerdict =
  | { kind: 'exempt'; reason: 'cordis' | 'allowlist' | 'config-off' }
  | { kind: 'exempt'; reason: 'first-seen' | 'match'; hash?: string; version?: string }
  | { kind: 'not-official' }
  | { kind: 'mismatch'; version: string; hash: string; acknowledged: boolean }

/**
 * 官方包判定（P-5，0.1.21 重构）：内容哈希基线 + 已声明本机补丁。
 * - first-seen 自动信任并记录基线（v5 方案）→ 但仍跑扫描（决策 1，deny 升级豁免）；
 * - match 豁免 → 同样仍跑扫描（内容与记录一致，扫描结果留档/差分）；
 * - mismatch 且 hash 在 acknowledged-package-hashes 登记 → 豁免 + info 观察（0.3.13：降为观察档，
 *   面板可见、不计盾牌；声明是用户动作，且字节再变即不再命中登记表）；
 * - 其余 mismatch 不豁免：report 由调用方异步对账 registry 后定性（0.3.5：统一黄牌观察——
 *   用户决策「哈希对不上也只是黄，别红了——误报比漏报更消耗信任」；deny 模式零网络记黄）。
 * 0.3.5（M2，官方全集判据）：新增 inCatalog——官方目录（official-catalog）成员判定。
 * 目录外（@deepseek-ai/* 但官方全集没有的名字 = "多出来的那个"）不写信任锚（即使本地基线
 * match），黄牌观察由调用方在 observer 里补发；目录内 match 才入锚。 */
function classifyOfficial(packageName: string, packageRoot: string | undefined, config: VetConfig, status?: VetStatus, inCatalog = true): OfficialVerdict {
  // cordis builtin 命名空间（cordis:group 等框架内置分组入口，非可安装的第三方插件）——不扫描不审计
  if (packageName.startsWith('cordis:')) return { kind: 'exempt', reason: 'cordis' }
  if (config.allowlist.includes(packageName)) return { kind: 'exempt', reason: 'allowlist' }
  if (!packageName.startsWith('@deepseek-ai/')) return { kind: 'not-official' }
  if (!config.contentBaseline) return { kind: 'exempt', reason: 'config-off' }  // 配置关闭时维持旧行为
  if (packageRoot === undefined) return { kind: 'not-official' }  // 无法解析包根，不豁免

  // 官方包：内容哈希校验（P-5）
  // round-5 review（B-A4）：预算参数取函数默认值（content-baseline 单点维护），
  // 不再三处重复字面量（maxFiles/maxSizeBytes/timeoutMs 漂移即 DoS 口径分歧）。
  const hashResult = computePackageHash(packageRoot)
  if (hashResult === null) return { kind: 'not-official' }  // 超限/超时：不豁免
  const hash = hashResult.hash
  const version = readInstalledVersion(packageRoot) ?? 'unknown'
  const result = checkBaseline(packageName, version, hash, getBaseline())
  if (result === 'first-seen') {
    const store = getBaseline()
    recordBaseline(packageName, version, hash, store)
    // round-16 review（S10）：落盘失败不再静默——基线不落盘 = 每次加载都 first-seen
    // （严格全扫，安全方向，但性能退化 + 用户无感知）；黄色告警让事实可见。
    if (!saveBaseline(store)) {
      emitAlarm(status, {
        id: 'baseline-save-fail:' + packageName,
        severity: 'yellow',
        source: 'scan',
        kind: 'baseline-save-fail',
        message: `官方包基线落盘失败（${packageName}@${version}）——磁盘满/权限问题？后续加载将重复首次全量判定`,
        target: packageName,
        pluginHint: packageName,
        at: Date.now(),
      }, { subject: npmSubject(packageName, version), official: true }, config.domainProjection)
    }
    // 首次见到：携带 hash/version 供调用方做首见入锚验证（verifyFirstSeenOfficial——
    // 目录内 + registry 字节一致 → 本进程即入内容信任锚，TOFU 窗口合上；不再强制等第二次 match）
    return { kind: 'exempt', reason: 'first-seen', hash, version }
  }
  if (result === 'match') {
    // round-16（SEC-1）：内容哈希与历史基线一致 → 写入官方信任锚（运行时防线抑制的
    // 真值源之一；first-seen 由 0.3.5 的 verifyFirstSeenOfficial 异步补锚）。
    // 0.3.5（M2）：目录外（冒充/官方新包）不给锚——名字不在官方全集，本地自证基线不作数。
    // 0.3.5（审查加固）：首见 registry 校验不一致的疑标（suspected）持久化后，本地自证
    // match 不再自动入锚——「哈希对不上只是黄」的黄必须粘滞，否则伪造包第二载即获运行时
    // 全域静默（首见黄牌一次性 + match 自证入锚 = 洞）。已登记 hash 的补丁 = 用户声明负责，
    // 照常入锚 + info 观察（0.3.13 用户决策「已声明补丁纳入降噪」：声明是用户自己的动作，
    // 状态已知且不可行动——面板 logged 区仍可见、可 dismiss，但不再计 alarmCount/盾牌；
    // 字节再变即 hash 不再命中登记表 → 回到未登记路径的黄牌，粘滞语义不受影响）；
    // 未登记 → 不入锚 + 每次会话黄牌，直到 ack 或字节更新为官方。
    if (inCatalog && isRecordSuspected(packageName, version)) {
      const ackList = config.acknowledgedPackageHashes[`${packageName}@${version}`] ?? []
      if (ackList.includes(hash)) {
        markOfficialTrusted(packageName)
        emitAlarm(status, {
          id: `baseline-patch-ack:${packageName}`,
          severity: 'info',
          source: 'scan',
          kind: 'baseline-patch-ack',
          message: `官方包 ${packageName}@${version} 内容与官方 registry 不一致但已在 acknowledged-package-hashes 登记补丁（hash ${hash.slice(0, 12)}…）——内容信任锚按用户声明授予，请确保补丁来源可信`,
          target: packageName,
          pluginHint: packageName,
          at: Date.now(),
        }, { subject: npmSubject(packageName, version), official: true }, config.domainProjection)
      } else {
        emitAlarm(status, {
          id: `official-match-suspected:${packageName}`,
          severity: 'yellow',
          source: 'scan',
          kind: 'official-match-suspected',
          message: `官方包 ${packageName}@${version} 首见 registry 校验不一致（本机字节 ≠ 官方 tarball），本地基线自证 match 不授予内容信任锚——如为本机合法补丁请在 acknowledged-package-hashes 登记 hash ${hash.slice(0, 12)}…；如为冒充/篡改请更新为官方字节后清除疑标`,
          target: packageName,
          pluginHint: packageName,
          at: Date.now(),
        }, { subject: npmSubject(packageName, version), official: true }, config.domainProjection)
      }
      return { kind: 'exempt', reason: 'match', hash, version }
    }
    if (inCatalog) markOfficialTrusted(packageName)
    return { kind: 'exempt', reason: 'match', hash, version }  // 内容一致，信任
  }
  const ackList = config.acknowledgedPackageHashes[`${packageName}@${version}`] ?? []
  return { kind: 'mismatch', version, hash, acknowledged: ackList.includes(hash) }
}

/**
 * mismatch 告警（deny 同步路径 / report 对账失败路径共用）。
 * 0.3.5（用户决策）：官方侧一律黄牌（不红）——哈希对不上先按「可能误报」对待，误报比漏报更
 * 消耗信任；第三方 P7 安装后基线（变更检测，高置信供应链信号）仍传 'red'。
 */
function recordMismatchAlarm(
  status: VetStatus | undefined,
  name: string,
  version: string,
  hash: string,
  why: string,
  config: VetConfig,
  opts: { readonly severity?: 'red' | 'yellow'; readonly official?: boolean } = {},
): void {
  // 严重度与 official 是同一件事的两面：官方侧黄牌（先按可能误报）、第三方红牌（变更检测）。
  // 分成两个参数是因为投影器要的是「这个主体是不是官方」，不是「我打算报什么颜色」。
  const severity = opts.severity ?? 'red'
  emitAlarm(status, {
    id: `baseline-mismatch:${name}`,
    severity,
    source: 'scan',
    kind: 'baseline-mismatch',
    message: `官方包 ${name}@${version} 内容哈希与基线不一致（${why}）。若为本机合法修改（如 LAN 补丁），在配置 acknowledged-package-hashes 登记 hash ${hash.slice(0, 12)}…；否则疑似供应链篡改`,
    target: name,
    pluginHint: name,
    at: Date.now(),
  }, { subject: npmSubject(name, version), official: opts.official === true }, config.domainProjection)
}

/**
 * round-13（Phase 4）：第三方安装后完整性基线（P7 强化，默认关）。
 * 对非官方包记录首装内容哈希，后续加载同版本内容变化（字节不一致）→ red。
 * 复用 P-5 的 content-baseline 存储与 acknowledgedPackageHashes 豁免（用户本地 patch 零误报；
 * 0.3.13 起登记命中记 info 观察——与官方侧同档，面板可见、不计盾牌）。
 * 定位是"变更检测"而非信任锚：first-seen 自动信任仍有窗口（PLAN §5.2 明示），
 * 与 deny/requireAudit 叠加才有完整语义。无论结果如何都**不跳过静态扫描**（与官方包
 * exempt 语义不同——第三方包仍要过 verdict）。
 */
export function checkThirdPartyBaseline(packageName: string, packageRoot: string, version: string | undefined, config: VetConfig, status?: VetStatus): 'ok' | 'mismatch' | 'acknowledged' | 'first-seen' | 'unverifiable' {
  if (config.thirdPartyBaseline !== true) return 'ok'
  const hashResult = computePackageHash(packageRoot)
  // round-25：算不出哈希（超预算/超文件数/超时）不是「对得上」——旧实现返回 'ok'，
  // 相当于「P7 在这类包上静默关闭」。返回独立状态，由调用方记一条 info：不阻断加载，
  // 但面板上看得见「这个包的内容基线没验成」。
  if (hashResult === null) return 'unverifiable'
  const v = version ?? 'unknown'
  const store = getBaseline()
  const result = checkBaseline(packageName, v, hashResult.hash, store)
  if (result === 'first-seen') {
    recordBaseline(packageName, v, hashResult.hash, store)
    // S10：落盘失败可见（磁盘满/权限）；基线不落盘 = 每次加载重复 first-seen 判定（安全方向）
    if (!saveBaseline(store)) {
      emitAlarm(status, {
        id: 'baseline-save-fail:' + packageName,
        severity: 'yellow',
        source: 'scan',
        kind: 'baseline-save-fail',
        message: `第三方包基线落盘失败（${packageName}@${v}）——后续加载将重复首次判定`,
        target: packageName,
        pluginHint: packageName,
        at: Date.now(),
      }, { subject: npmSubject(packageName, v) }, config.domainProjection)
    }
    return 'first-seen'
  }
  if (result === 'match') return 'ok'
  const ackList = config.acknowledgedPackageHashes[`${packageName}@${v}`] ?? []
  if (ackList.includes(hashResult.hash)) {
    emitAlarm(status, {
      id: `third-party-patch-ack:${packageName}`,
      // 0.3.13：与官方侧同档——已登记补丁 = 用户声明负责，info 观察（面板可见、不计盾牌）
      severity: 'info',
      source: 'scan',
      kind: 'baseline-patch-ack',
      message: `第三方包 ${packageName}@${v} 内容与首装基线不同但已在 acknowledged-package-hashes 登记（hash ${hashResult.hash.slice(0, 12)}…）——豁免基线比对，请确保变更来源可信`,
      target: packageName,
      pluginHint: packageName,
      at: Date.now(),
    }, { subject: npmSubject(packageName, v) }, config.domainProjection)
    return 'acknowledged'
  }
  recordMismatchAlarm(status, packageName, v, hashResult.hash, '第三方包内容被修改（首装基线不一致，P7 形态）', config)
  return 'mismatch'
}

/**
 * report 模式 registry 对账（0.1.21）：npm 同版本发布内容不可变 = 内容真值。
 * - 本机字节 == registry → 基线陈旧（记录早于官方发布/来自开发通道），刷新基线 + yellow；
 * - 本机字节 != registry → 非官方修改（0.3.5：黄牌观察，不再红——用户决策「哈希对不上
 *   也只是黄，别红了」；误报比漏报更消耗信任）；
 * - 对账不可用 → 黄牌（fail-open，提示可登记补丁；不再红——对账不可用 ≠ 篡改坐实）。
 */
async function reconcileMismatch(status: VetStatus | undefined, name: string, verdict: Extract<OfficialVerdict, { kind: 'mismatch' }>, config: VetConfig): Promise<void> {
  const v = await verifyAgainstRegistry(name, verdict.version)
  if (v.status === 'resolved' && v.officialHash === verdict.hash) {
    const store = getBaseline()
    recordBaseline(name, verdict.version, verdict.hash, store)
    // round-16（SEC-1）：本机字节 == 官方 registry tarball → 内容验证通过，登记官方信任锚
    // （运行时防线抑制的真值源之一；registry-verify 自身不感知本机 hash，故信任登记在
    // 「哈希相等」成立的本分支——resolved 但字节不一致是坐实篡改，绝不能给信任）
    markOfficialTrusted(name)
    // 0.3.5（审查加固）：字节已与官方一致 → 清除疑标（若此前置位）
    setRecordSuspected(name, verdict.version, false)
    if (!saveBaseline(store)) {
      emitAlarm(status, {
        id: 'baseline-save-fail:' + name,
        severity: 'yellow',
        source: 'scan',
        kind: 'baseline-save-fail',
        message: `官方包基线刷新后落盘失败（${name}@${verdict.version}）——磁盘满/权限问题？`,
        target: name,
        pluginHint: name,
        at: Date.now(),
      }, { subject: npmSubject(name, verdict.version) }, config.domainProjection)
    }
    emitAlarm(status, {
      id: `baseline-refreshed:${name}`,
      severity: 'yellow',
      source: 'scan',
      kind: 'baseline-refreshed',
      message: `官方包 ${name}@${verdict.version} 本机字节与官方 registry 一致——原基线记录已过期，已自动刷新（此前 baseline-mismatch 为基线陈旧，非篡改）`,
      target: name,
      pluginHint: name,
      at: Date.now(),
    }, { subject: npmSubject(name, verdict.version) }, config.domainProjection)
    return
  }
  if (v.status === 'resolved') {
    recordMismatchAlarm(status, name, verdict.version, verdict.hash, '与官方 registry 字节也不一致', config, { severity: 'yellow', official: true })
    // 0.3.5（审查加固）：registry 坐实本机 ≠ 官方 → 置疑标（后续 match 自证不再入锚）
    setRecordSuspected(name, verdict.version, true)
  } else {
    recordMismatchAlarm(status, name, verdict.version, verdict.hash, `registry 对账不可用：${v.detail ?? 'unknown'}`, config, { severity: 'yellow', official: true })
  }
}

/**
 * 0.3.5（M2 首见入锚验证）：目录内官方包 first-seen 时异步对账官方 registry——
 * 本机字节 == 官方 tarball → **首见即入内容信任锚**（TOFU 窗口合上，官方家务不再等
 * 第二次加载 match 才静默）；不一致 → 黄牌观察 + 基线疑标（suspected，持久——match
 * 自证不再入锚，见 classifyOfficial）；对账不可用（离线/网络失败）→ 静默维持
 * first-seen 观察（运行时 Tier B info 地板兜噪，不打扰；疑标不置位）。
 * 仅 report 模式调用（P2-7：deny 同步路径零网络）。classifyOfficial 首次见到时已把
 * 哈希记入基线并随 verdict 返回 hash/version（见 OfficialVerdict），此处复用不重复计算。
 */
async function verifyFirstSeenOfficial(
  status: VetStatus | undefined,
  name: string,
  version: string,
  localHash: string,
  config: VetConfig,
): Promise<void> {
  await withVerifySlot(async () => {
    const v = await verifyAgainstRegistry(name, version)
    if (v.status !== 'resolved') return // 离线/不可用：维持观察（fail-open，绝不误伤）
    if (v.officialHash !== localHash) {
      emitAlarm(status, {
        id: `official-verify-mismatch:${name}`,
        severity: 'yellow',
        source: 'scan',
        kind: 'official-verify-mismatch',
        message: `官方包 ${name}@${version} 首见内容与官方 registry 不一致——疑为官方包被修改或本机补丁；黄牌观察不拦截，可在 acknowledged-package-hashes 登记补丁或联系核对`,
        target: name,
        pluginHint: name,
        at: Date.now(),
      }, { subject: npmSubject(name, version) }, config.domainProjection)
      // 审查加固：疑标持久化——下次加载的本地基线自证 match 不再自动授予内容信任锚
      // （黄必须粘滞，否则伪造包第二载即获运行时全域静默）；落盘失败 fail-open（下次加载
      // 重新首见校验路径，黄牌重来一次，安全方向不损失）。
      setRecordSuspected(name, version, true)
      return
    }
    // 本机字节 == 官方 registry：内容验证通过 → 登记信任锚（无需等第二次 match）；
    // 疑标在位时顺带清除（字节已更新为官方）。
    markOfficialTrusted(name)
    setRecordSuspected(name, version, false)
    emitAlarm(status, {
      id: `official-verified:${name}`,
      severity: 'info',
      source: 'scan',
      kind: 'official-verified',
      message: `官方包 ${name}@${version} 首见验证通过（本机字节与官方 registry 一致）——已纳入内容信任锚`,
      target: name,
      pluginHint: name,
      at: Date.now(),
    }, { subject: npmSubject(name, version) }, config.domainProjection)
  })
}

/**
 * 0.3.5（审查加固）：首见 registry 验证的并发限流——全新 profile 首批官方包逐包 verify
 * （2 fetch + tar 解包），无界并发会在启动期造成网络/CPU 突发；小池限 4，超限排队。
 */
const VERIFY_MAX_CONCURRENCY = 4
let verifyActive = 0
const verifyWaiters: Array<() => void> = []
async function withVerifySlot<T>(fn: () => Promise<T>): Promise<T> {
  if (verifyActive >= VERIFY_MAX_CONCURRENCY) {
    await new Promise<void>((resolve) => { verifyWaiters.push(resolve) })
  }
  verifyActive += 1
  try {
    return await fn()
  } finally {
    verifyActive -= 1
    verifyWaiters.shift()?.()
  }
}

/**
 * 审计门槛（D30）的「这个包要不要人工档案」判据。
 *
 * 完整判据是 `classifyOfficial().kind === 'not-official'`，但它要算包内容哈希——正是
 * `autoScan: false` 要省掉的那一件事。门槛这里只用三个便宜事实：命名空间、allowlist、
 * 包根能不能解析。三者的取舍都对着「官方包不要求人工档案」这条文档口径：
 * - `cordis:` 内置分组入口不是可安装插件，allowlist 是用户显式放行；两者都不设门槛。
 * - 非 `@deepseek-ai/` 命名空间：一定第三方（`classifyOfficial` 对此无条件返回 not-official）。
 * - 官方命名空间 + 包根解析不出来：与 `classifyOfficial` 的 `root === undefined` 分支同判——
 *   名字自证不了身份，按第三方设门槛（round-16 SA2-6 的冒名构造正是这一形）。
 * - 官方命名空间 + 包根解析得到：没有哈希就证明不了它不是官方，按官方处理、不设门槛。
 *
 * 与完整判据相比只有两处偏离，都不是「把手伸开」：多拦「根不可解析的官方名」（更严），
 * 不再拦「包根超预算/超时导致哈希算空」（更松）——后者本来也落在文档口径之外：官方包
 * 靠内容哈希基线 + 静态扫描，不靠人工档案。
 */
export function isThirdPartyForAuditGate(
  entryName: string,
  root: string | undefined,
  config: Pick<VetConfig, 'allowlist'>,
): boolean {
  if (entryName.startsWith('cordis:')) return false
  if (config.allowlist.includes(entryName)) return false
  if (!entryName.startsWith('@deepseek-ai/')) return true
  return root === undefined
}

interface AuditGateInput {
  readonly logger: { warn(msg: string): void }
  readonly config: VetConfig
  readonly status: VetStatus | undefined
  readonly fiber: Fiber
  readonly entryName: string
  readonly root: string | undefined
  readonly installedVersion: string | undefined
}

/**
 * D30 强制层：`requireAudit` 开启时，没有可加载健康档案的第三方插件在加载时被拦截（deny）
 * / 报警（report）。门槛独立于扫描——档案存在与否只取决于 agent 是否按协议审查过。
 *
 * 0.5.19（F19）：这段逻辑原先内联在 `if (!config.autoScan) return` 之后，于是「不想每次
 * 装包都静态扫描」被静默解释成「不要求任何人工审计」：开着 requireAudit 的人一关 autoScan，
 * 未审计的第三方插件直接加载，而面板的 `audit_gate` 仍显示 desired=true——想要却没生效，
 * 且没有任何告警解释这个差异。现在它排在早退之前，`autoScan` 只剩「要不要走包目录树」。
 *
 * 代价（诚实记账）：autoScan:false 下，**有**档案且档案写了 `subject_sha256` 的包仍会被
 * 哈希一次（`probeQualification` 按需调用）——否则「档案说 A、盘上是 B」验不出来，门槛
 * 就只剩存在性。没有档案的包不哈希。
 */
function auditGate(input: AuditGateInput): void {
  const { config, status, fiber, entryName, root, installedVersion } = input
  if (!config.requireAudit) return
  if (!isThirdPartyForAuditGate(entryName, root, config)) return
  const qualification = probeQualification({
    name: entryName,
    ...(installedVersion !== undefined ? { version: installedVersion } : {}),
    ...(root !== undefined ? { contentDigest: () => computePackageHash(root)?.hash } : {}),
  })
  if (canLoad(qualification.state)) return
  // 0.5.20：recheck_required 有两条来路——内容变了，或规则集变了且新规则集判得更差。
  // 以前只有前者，于是 hint 写死成「摘要不一致」；后者接上之后那句话就成了假话
  // （用户会去比对摘要，而摘要是对的）。按 reason 分流，别让一句解释去猜原因。
  const reasons = qualification.state.reasons
  const hint = reasons.includes('standard-changed')
    ? '档案是在更早的规则集下作出的，而当前规则集对这个包的判定更差——结论建立的那套标准已经不成立了，需要重新审查'
    : qualification.state.status === 'recheck_required'
      ? '档案存在，但记录的内容摘要与当前字节不一致（同版本不同内容），需要重新审查'
      : qualification.state.status === 'rejected'
        ? '上一次审计结论为不通过'
        : undefined
  const msg = auditRequiredMessage(entryName, hint)
  input.logger.warn(msg)
  // round-15 review（持久化忽略可恢复修复）：不前置短路——入列后由 VetStatus 折叠进
  // 「已忽略」区（可恢复；旧行为跨 session 静默消失）。
  // alarm-only：未审计插件只记录黄色告警（观测/警报），不拦截——除非用户显式选择 deny。
  emitAlarm(status, {
    id: `audit-required:${entryName}`,
    severity: 'yellow',
    source: 'scan',
    kind: 'audit-required',
    message: msg,
    target: entryName,
    pluginHint: entryName,
    at: Date.now(),
  }, { subject: npmSubject(entryName, installedVersion) }, config.domainProjection)
  if (config.mode === 'deny') {
    incrementBlocked()
    void fiber.dispose()
    throw new Error(msg)
  }
}

/**
 * round-5 review（A#14）：重复 apply 防叠——DSH 配置热重载对同一 ctx 重复 apply 时
 * 旧 ctx 的监听器不保证被自动清理（与 runtime-guard 的 prevGuardDisposer 同款认知），
 * 叠加会让每个插件触发 N 次扫描/审计判定。模块级记住上一个 off，重新装配前先卸。
 */
let prevPluginListenerOff: (() => void) | undefined

/**
 * internal/plugin 守卫：新装 npm 包自动静态扫描。
 * - dispose 发射（fiber.uid === null）与 entry-less（child/manual）直接忽略（B1）；
 * - report 模式：异步扫描 + 日志；deny 模式：同步扫描（scanSync），命中即同步抛错回滚挂载。
 */
export function installInternalPluginGuard(ctx: Context, config: VetConfig, status?: VetStatus): void {
  prevPluginListenerOff?.()
  // S9：档案目录不可读告警接线（一次性，注入即可）
  setArchiveIoWarn((msg) => {
    try {
      ctx.logger.warn(msg)
    } catch {
      // 日志失败不影响主流程
    }
  })
  prevPluginListenerOff = ctx.on('internal/plugin', (fiber: Fiber) => {
    const vetFiber = fiber as VetFiber
    if (fiber.uid === null) return
    const rawEntryName = vetFiber.entry?.options?.name
    if (typeof rawEntryName !== 'string') return
    // 0.3.7（DSH 0.1.5 同步）：本地文件条目（file: URL / link: / 裸路径）不走包名语义——
    // 官方分类与审计档案匹配对非包名恒不成立，此前产出永久伪黄牌 `audit-required:file:`。
    // profile 自置文件是用户/本机 agent 落的层（非 npm 拉取攻击面），降为蓝色聚合观察行；
    // 路径原样进消息，异常来源一眼可见。vet 本体 link: 挂载直接豁免。
    const localPath = classifyLocalEntry(rawEntryName)
    if (localPath !== null) {
      if (!isVetSelfPath(localPath)) {
        emitAlarm(status, {
          id: 'local-entry:' + localPath,
          severity: 'info',
          source: 'scan',
          kind: 'local-entry',
          mergeKey: 'scan:local-entry',
          message: `DSH 本地文件条目 ${localPath}（profile 自置/link 挂载，非 npm 包名）——已列观察，不参与包名审计门槛`,
          target: localPath,
          pluginHint: localPath,
          at: Date.now(),
        }, { subject: localSubject(localPath) }, config.domainProjection)
        // 0.3.9（审查修复）：deny 模式恢复 fail-closed——0.3.7 的早期 return 让本地文件条目
        // 绕过了下方 root===undefined 的 deny 拦截（SA2-6「声称名与实际安装位置分离」正是
        // 此类形态），deny 用户对自置文件条目的拦截语义被静默关停（0.3.6 及更早是拦截的）。
        // vet 本体 link: 挂载已在上方 isVetSelfPath 豁免，不影响引导承载方。
        if (config.mode === 'deny') {
          incrementBlocked()
          void fiber.dispose()
          throw new Error(`vet: 本地文件条目 ${localPath} 非 npm 包名形态，deny 模式拒绝加载（fail-closed）——如为 vet 自身挂载会由 isVetSelfPath 自动豁免`)
        }
      }
      return
    }
    // rc.8 起部分插件 entryName 带子模块路径（如 @deepseek-ai/dsh-tool-subagent-control/list-agents），
    // 提取包名用于解析/豁免/档案匹配，保留原始名用于日志
    const entryName = extractPackageName(rawEntryName)

    // DSH 把插件装进 profile 的 node_modules（vet 可能被符号链接，realpath 解析不到）→
    // 用 loader 的解析基准（ctx.baseUrl = profile 目录）定位第三方插件根目录。
    // P-1：提前解析——requireAudit 需要装机版本做档案精确匹配（升级后旧档案不放行），
    // 扫描复用同一 root，避免重复 resolve。
    // 0.5.19：这两步提到 `autoScan` 早退之前——它们只是 resolve + 读一个 package.json，
    // 不走包目录树，而审计门槛要用它们；门槛不该被「关掉自动扫描」连带关掉。
    const profileDir = (ctx as { baseUrl?: string }).baseUrl
    const root = resolvePackageRoot(entryName, profileDir)
    // round-5 review（B-A1）：vet 自身豁免按「身份」而非「名字」——同名冒名包
    // （恶意 tarball 把 name 写成 @jieai/dsh-plugin-vet）此前直接 return 跳过
    // autoScan/requireAudit/三方基线全部检查（与 scan-plugin 的 isSelfPackage realpath
    // 校验不对称）。root 解析失败（vet 为 bundle 形态，不在 profile node_modules）→
    // 按本体豁免（保守：bundle 是 vet 自身）；解析成功则必须 realpath 命中本体才豁免，
    // 冒名包继续走完整检查与扫描（verdict 判定）。
    // round-16（SA2-6）：root===undefined 不再豁免——「名字 + 无法解析的根」同样可以是
    // 冒名构造（损坏 package.json / 非常规安装位置），身份无法自证时名字匹配不作数；
    // 换为「root 可解析且 realpath 命中 vet 本体」唯一豁免形态。
    if (entryName === PACKAGE_NAME && root !== undefined && isVetSelfPath(root)) return
    const installedVersion = root === undefined ? undefined : readInstalledVersion(root)

    // D30 强制层：与扫描无关（只读一个档案目录），所以排在早退之前。
    auditGate({ logger: ctx.logger, config, status, fiber, entryName, root, installedVersion })

    // 下面一整段都在走包目录树：内容哈希基线、首见入锚、三方基线、静态扫描。
    // `autoScan: false` 关掉的是这一整段——不包括上面已经跑过的审计门槛。
    if (!config.autoScan) return

    // P-5：官方包内容哈希判定（0.1.21：report 模式 mismatch 异步对账 registry 定性）
    // round-16 review（决策 1）：first-seen/match 不再完全跳过——静态扫描是唯一能识别
    // 伪造官方名的确定性检查（自生哈希基线首见即记录，挡不住伪装 tarball）；只豁免
    // deny 升级。allowlist/cordis builtin/config-off（用户显式选择关闭）仍完全跳过。
    // 0.3.5（M2，官方全集判据）：目录成员判定——名字在官方全集（seed ∪ registry 覆盖层）里
    // 才算可信官方名候选；目录外多出来的 @deepseek-ai/* = 冒充官方，或官方新包尚未纳入目录。
    // 集外的一律不入内容信任锚（即使本地基线自证 match）；给出黄牌观察 + 有界 registry 核对。
    const inCatalog = entryName.startsWith('@deepseek-ai/') && isOfficialPackageName(entryName)
    const official = classifyOfficial(entryName, root, config, status, inCatalog)
    // 集外官方名：黄牌观察（不拦、不入锚、不静默）——「多出来的那个」。捕获时惰性触发一次
    // 有界 registry scope 核对（不在启动出网；deny 模式零网络 P2-7）；核对后确认真官方 →
    // 纳入目录覆盖层并补一次首见验证（锚定与 info 提示）。
    // allowlist/config-off（用户显式选择）不触发——用户已表态，不再叠加黄牌噪音。
    const optOutByUser = official.kind === 'exempt'
      && (official.reason === 'allowlist' || official.reason === 'config-off' || official.reason === 'cordis')
    if (entryName.startsWith('@deepseek-ai/') && !inCatalog && !optOutByUser) {
      // 0.3.5（审查修正）：deny 模式零网络（P2-7 同步路径）不触发 registry 核对——文案按
      // 模式分流，不再对 deny 用户声称「已触发核对」。
      const reconcileNote = config.mode === 'deny'
        ? 'deny 模式零网络不自动核对（可切 report 模式核对确认）'
        : '将自动核对并入目录'
      emitAlarm(status, {
        id: 'official-not-in-catalog:' + entryName,
        severity: 'yellow',
        source: 'scan',
        kind: 'official-not-in-catalog',
        message: `官方目录外的 @deepseek-ai 包名（${entryName}）——要么是官方新包尚未纳入目录（${reconcileNote}），要么是冒充官方名的包（不拦截，仅黄牌观察）`,
        target: entryName,
        pluginHint: entryName,
        at: Date.now(),
      }, { subject: npmSubject(entryName, installedVersion) }, config.domainProjection)
      if (config.mode !== 'deny') {
        void refreshOfficialCatalogFromRegistry().then((merged) => {
          if (!merged.has(entryName)) return
          // 0.5.28：核对确认 = 黄牌的前提被证伪（名字确实在官方全集里）。撤下它，别让用户
          // 手动点掉一个已经被自己否掉的结论——每次 DSH 升级都会新开一批这样的黄牌。
          const retracted = status?.retract('official-not-in-catalog:' + entryName) ?? false
          // 核对后已纳入目录：补首见验证（哈希一致 → 本进程入锚）或 info 提示
          if (official.kind === 'exempt' && (official.reason === 'first-seen' || official.reason === 'match')
            && official.hash !== undefined && official.version !== undefined) {
            void verifyFirstSeenOfficial(status, entryName, official.version, official.hash, config)
          } else {
            emitAlarm(status, {
              id: 'official-catalog-merged:' + entryName,
              severity: 'info',
              source: 'scan',
              kind: 'official-catalog-merged',
              message: `官方包 ${entryName} 已通过 registry 核对确认并在官方目录中登记（覆盖层）——此前 official-not-in-catalog 黄牌${retracted ? '已自动撤下' : '可忽略'}`,
              target: entryName,
              pluginHint: entryName,
              at: Date.now(),
            }, { subject: npmSubject(entryName, installedVersion) }, config.domainProjection)
          }
        }).catch(() => {
          // 核对网络异常：静默——维持黄牌观察（fail-open，不误伤）
        })
      }
    }
    // 首见入锚验证（M2）：目录内官方包 first-seen → report 模式异步对账 registry，字节一致
    // 即入锚——TOFU 窗口合上；离线/失败静默回退（Tier B info 地板兜噪）。mismatch 走下方既有
    // acknowledge/对账路径（已降黄）。
    // 0.5.38：deny 模式也跑首见对账——旧口径「仅 report 异步对账」使 deny 下 suspected 永不
    // 置位、伪造名靠自身基线 match 自证永远豁免。本函数纯异步后置（不阻塞加载决策），deny 下
    // 同样只影响后续加载的粘滞疑标与本进程信任锚（字节与 registry 一致才入锚，无害）。
    if (inCatalog && official.kind === 'exempt' && official.reason === 'first-seen'
      && official.hash !== undefined && official.version !== undefined && official.version !== 'unknown') {
      void verifyFirstSeenOfficial(status, entryName, official.version, official.hash, config).catch(() => {
        // 对账异常静默（不影响加载主流程）
      })
    }
    if (official.kind === 'exempt') {
      if (official.reason === 'cordis' || official.reason === 'allowlist' || official.reason === 'config-off') return
      // reason ∈ first-seen/match：继续走下方扫描路径（deny 升级豁免，扫失败也不拦截）
    }
    // 0.3.5（M2）注：集外官方名（冒充/未核对）不额外新增拦截——deny 升级豁免沿用 round-16
    // 语义（first-seen/match 豁免 deny 升级），用户口径「本来就不拦」：冒充由「不入内容信任锚
    // + 黄牌观察 + 静态扫描」暴露，不靠运行时拦截。
    // round-25（信任模型的方向性）：suspected = registry 已坐实「本机字节 ≠ 官方 tarball」。
    // 这种记录此前仍拿到 deny 豁免与产物降噪——「查出来不对，但照旧当官方」。豁免的前提
    // 是身份成立；suspected 正是身份**不成立**的证据，必须一票否决。
    const recordSuspected = inCatalog && installedVersion !== undefined && installedVersion !== 'unknown'
      && isRecordSuspected(entryName, installedVersion)
    // 0.5.38：deny 豁免只给 match（基线已建立且未被 registry 证伪确认）——first-seen 的基线
    // 是它自己的哈希（循环自证），旧口径 first-seen 即豁免 + 0.5.37 全包折档 = 伪造官方名包
    // 首见 clean 直通 deny。first-seen 仍走扫描并受 deny 门槛约束（源码严格、产物折档）。
    const officialDenyExempt = official.kind === 'exempt' && !recordSuspected && official.reason !== 'first-seen'
    // 官方家族（0.3.13）：官方目录成员 + 字节可信（first-seen/match）。两处共用同一判据——
    // 产物降噪位（request.officialFamily，见下方扫描请求）与扫描失败降噪（scan-fail 档位）。
    const officialTrustedFamily = inCatalog && official.kind === 'exempt' && !recordSuspected
      && (official.reason === 'first-seen' || official.reason === 'match')
    if (official.kind === 'mismatch') {
      if (official.acknowledged) {
        const alertId = `baseline-patch-ack:${entryName}`
        // round-15 review（持久化忽略跨 session 可恢复修复）：不再前置短路——
        // 照常 record，由 VetStatus 按 isDismissed 折叠进「已忽略」区（旧行为：
        // 被忽略后干脆不入列 → 跨 session 彻底消失且无恢复入口）
        // 0.3.13（用户决策「已声明补丁纳入降噪」）：yellow → info——登记是用户自己的声明
        // 动作，状态已知且不可行动（已登记 hash 精确匹配当前字节，字节再变即回到 mismatch
        // 黄牌 + 严格扫描）；面板 logged 区仍可见、可 dismiss，只是不再计 alarmCount/盾牌。
        emitAlarm(status, {
          id: alertId,
          severity: 'info',
          source: 'scan',
          kind: 'baseline-patch-ack',
          message: `官方包 ${entryName}@${official.version} 处于已声明的本机补丁状态（hash ${official.hash.slice(0, 12)}… 已在配置 acknowledged-package-hashes 登记）——豁免基线比对；请确保补丁来源可信`,
          target: entryName,
          pluginHint: entryName,
          at: Date.now(),
        }, { subject: npmSubject(entryName, official.version) }, config.domainProjection)
        return
      }
      if (config.mode === 'deny') {
        // deny：同步记黄（不做网络对账——同步路径零网络，P2-7 同款约束；0.3.5 降黄不红）
        recordMismatchAlarm(status, entryName, official.version, official.hash, 'deny 模式不做网络对账', config, { severity: 'yellow', official: true })
      } else {
        // report：异步对账官方 registry 再定性（红 / 基线刷新黄）；独立于扫描路径，
        // 即使后续 files 为空提前返回也不会丢警报
        void reconcileMismatch(status, entryName, official, config).catch((error: unknown) => {
          ctx.logger.error(`vet: registry 对账失败 ${entryName}: ${String(error)}`)
          recordMismatchAlarm(status, entryName, official.version, official.hash, 'registry 对账异常', config, { severity: 'yellow', official: true })
        })
      }
    }

    // round-13（Phase 4）：第三方安装后完整性基线（默认关）——非官方包也做内容哈希对账，
    // 但**不豁免扫描**（第三方包仍要静态 verdict；与官方 exempt 语义不同）
    if (official.kind === 'not-official' && config.thirdPartyBaseline === true && root !== undefined) {
      const baselineState = checkThirdPartyBaseline(entryName, root, installedVersion, config, status)
      if (baselineState === 'unverifiable') {
        status?.record({
          id: `p7-unverifiable:${entryName}`,
          severity: 'info',
          source: 't2',
          kind: 'baseline',
          message: `内容基线未验成（包过大/文件过多，超出哈希预算）：${entryName} — 本次加载没有拿到「字节与上次一致」的证据`,
          at: Date.now(),
        })
      }
    }

    // D30 审计门槛（requireAudit）已前移到 `autoScan` 早退之前（0.5.19，F19）——见 auditGate()。

    // P0-4：扫描与后处理拆分——deny 用同步 scanSync（observer 内需要同步抛错回滚挂载），
    // report 用异步 scan()（spawn 子进程不阻塞事件循环；旧实现 report 也走 scanSync，
    // async IIFE 包不住同步阻塞，大包扫描会冻结整个 DSH 最长 scannerTimeoutMs）。
    const finish = (res: ScanResponse): void => {
      // 步骤 4b：这次扫描到底覆盖了哪些面，随扫描一起落账。未知的面由 domain 补成 unknown，
      // 这里只报真的知道的那几个（不知道就说不知道，是这一层的全部职责）。
      // 0.5.3：C2 边界（ESM 具名导入）不再是独立黄牌，而是这个主体运行时面上的 partial——
      // 黄牌说的是「有个风险」，这一行说的是「我们看不见这一面」，后者才是事实。
      status?.setCoverage(coverageForScan({
        osvEnabled: config.osvCheck === true,
        // 0.5.4：OSV 相位的自述统计（问了/问到了）。deny 模式的同步扫描**故意**不发网络请求
        // （P2-7：spawnSync 冻住宿主期间做网络查询会成倍放大冻结），那是「明确没问」，
        // 与「问了没回报」不是一个事实——旧实现在这条路径上把两者混成了同一格。
        osv: res.report?.osv,
        ...(config.mode === 'deny' && config.osvCheck === true ? { osvSkipped: 'sync-mode' as const } : {}),
        transitiveDeps: config.transitiveDeps === true,
        runtimeGuard: config.runtimeGuard,
        scanFailed: !res.ok || res.report === undefined,
        sourceCount: res.report?.sourceCount ?? 0,
        skippedFiles: (res.report?.findings ?? []).filter((f) => f.rule === 'R8').length,
        esmNamedBuiltins: res.report?.capabilities?.esmNamedBuiltins,
        esmNamedModules: res.report?.capabilities?.esmNamedBuiltinModules,
        // 官方内容锚（first-seen/match）→ 已知架构边界；未验证的官方名/三方包 → 未承认。
        esmAcknowledged: officialTrustedFamily,
        networkEgress: config.networkEgress !== false,
        observedAt: Date.now(),
      }), entryName)
      if (!res.ok || res.report === undefined) {
        // M9：deny 模式扫描失败必须 fail-closed（拦截 + 告警），否则恶意包可借
        // 扫描超时/异常静默放行；report 模式记录告警（扫描器失活本身是异常信号）
        const msg = `vet: 扫描失败 ${entryName}：${res.error ?? 'unknown'}`
        ctx.logger.error(msg)
        emitAlarm(status, {
          id: `scan-fail:${entryName}`,
          // 0.3.14（用户实测：官方包 OSV 相位挂死 → scan-fail 黄牌压盾牌）：官方家族降为
          // info 观察——官方身份与完整性由内容哈希基线 + registry 对账负责，扫描器自身的
          // 超时/故障是工具侧事件，不该与「插件有风险」同档计价（面板可见、可 dismiss，
          // 不计 alarmCount/盾牌；ctx.logger.error 照旧）。第三方保持 yellow：扫描失败 =
          // 覆盖缺口，deny 模式仍 fail-closed 拦截（下方，不受档位影响）。
          severity: officialTrustedFamily ? 'info' : 'yellow',
          source: 'scan',
          kind: 'scan-fail',
          message: msg,
          target: entryName,
          pluginHint: entryName,
          at: Date.now(),
        }, { subject: npmSubject(entryName, installedVersion), official: officialTrustedFamily }, config.domainProjection)
        // round-16 review（决策 1）：官方包（first-seen/match）扫描失败只记告警不拦截——
        // 官方信任锚豁免 deny 升级；第三方仍 fail-closed（M9：恶意包可借扫描超时/异常静默放行）
        if (config.mode === 'deny' && !officialDenyExempt) {
          incrementBlocked()
          void fiber.dispose()
          throw new Error(`vet: 扫描失败，拒绝加载 ${entryName}（fail-closed）`)
        }
        return
      }
      // 放行前重算快照：判定过的字节必须还是即将加载的字节。
      const drift = detectDrift(snapshotAtScan, root)
      if (drift.drifted) {
        const driftMsg = `vet: 扫描后内容被替换 ${entryName}（${drift.detail ?? 'unknown'}）——扫描判定的是旧字节`
        ctx.logger.error(driftMsg)
        emitAlarm(status, {
          id: `snapshot-drift:${entryName}`,
          severity: 'red',
          source: 'scan',
          kind: 'snapshot-drift',
          message: `${entryName} 在扫描与加载之间内容发生变化（${drift.detail ?? 'unknown'}）——判定过的字节不是即将加载的字节，扫描结论对当前内容不成立；请移除该包或重新安装后再试`,
          target: entryName,
          pluginHint: entryName,
          at: Date.now(),
        }, { subject: npmSubject(entryName, installedVersion) }, config.domainProjection)
        if (config.mode === 'deny') {
          incrementBlocked()
          void fiber.dispose()
          throw new Error(`${driftMsg}（deny 模式拒绝加载，fail-closed）`)
        }
      }
      const { verdict, staticScore } = res.report
      ctx.logger.info(`vet: auto-scan ${entryName} → ${verdict} (${staticScore})`)
      const findingsAll = res.report.findings ?? []
      // 0.4.1：扫描结论落成**可忽略告警**（status.noteScan → scan-verdict），并带上证据：
      // 规则码 + OSV 坐标。命中直接依赖时 scanner 把 `dependency=zod@4.4.3` 写进 evidence，
      // 告警因此能直接说「依赖 zod 命中 GHSA-…」——用户看得懂，才谈得上判断要不要忽略。
      // 一个包可能同时命中多条公告（checkOsv 最多 10 条）：**全量** id 进指纹与聚合键，
      // 文案只点排序后的第一条、其余以「等 N 条」表示——只取第一条会让第二条在忽略后消失。
      const osvHits = findingsAll
        .filter(f => f.rule === 'OSV')
        .map(f => ({ finding: f, evidence: parseOsvEvidence(f.evidence) }))
      const osvIds = [...new Set(osvHits
        .map(h => h.evidence.id)
        .filter((id): id is string => id !== undefined && id !== ''))].sort()
      const osvPrimary = osvHits.find(h => h.evidence.id === osvIds[0]) ?? osvHits[0]
      // 依赖坐标只在**全部命中落在同一个依赖上**时才代表这一行。审查实测反例：两条公告分属
      // lodash@4.17.20 与 zod@4.4.3 时，取「字典序第一条公告的依赖」会把 zod 的公告说成
      // 「依赖 lodash 命中」——恰好答错用户唯一要问的问题（该升哪个依赖）。多依赖时宁可不点名。
      const osvDeps = [...new Set(osvHits
        .map(h => h.evidence.dependency)
        .filter((d): d is string => d !== undefined && d !== ''))]
      const osvDependency = osvDeps.length === 1 ? osvDeps[0] : undefined
      status?.noteScan({
        pluginName: entryName,
        verdict,
        staticScore,
        at: Date.now(),
        rules: [...new Set(findingsAll.map(f => f.rule))],
        ...(osvPrimary !== undefined ? { osv: osvPrimary.finding.message } : {}),
        ...(osvIds.length > 0 ? { osvIds } : {}),
        ...(osvDependency !== undefined ? { osvDependency } : {}),
        ...(osvPrimary?.evidence.id !== undefined ? { osvId: osvPrimary.evidence.id } : {}),
        ...(osvPrimary?.evidence.alias !== undefined ? { osvAlias: osvPrimary.evidence.alias } : {}),
        ...(officialTrustedFamily ? { official: true } : {}),
        // 官方包 + 依赖命中：同一条公告折叠成一行。实测 0.2.1 有 54 个官方包钉同一个
        // zod@4.4.3——逐包一行会一次刷满 20 槽缓冲，且每行都要单独忽略。第三方包不聚合。
        ...(officialTrustedFamily && osvDependency !== undefined ? { aggregate: true } : {}),
        // 0.5.8：这条派生告警同样过投影漏斗（主体=被扫的对象，来源=本地扫描）。
      }, config.domainProjection)
      // P2：扫描摘要留档（详情页规则墙/OSV 行 + 「最近插件」列表数据源）。
      // 变化才落盘（verdict/版本/规则码集合），同版同结论重扫不重写（防写放大）。
      recordScanSummary({
        name: entryName,
        ...(installedVersion !== undefined ? { version: installedVersion } : {}),
        at: Date.now(),
        verdict,
        staticScore,
        sourceCount: res.report.sourceCount,
        // 0.5.12（不变式 4）：记下产出这条结论的规则集，跨重启也能看出它是不是旧引擎给的。
        engine: res.report.engine,
        ruleCodes: [...new Set(findingsAll.map(f => f.rule))],
        // OSV 命中在报告里是 rule='OSV' 的 finding（scanner-bin checkOsv）
        ...(findingsAll.some(f => f.rule === 'OSV') ? { osv: findingsAll.find(f => f.rule === 'OSV')?.message } : {}),
      })
      // 0.3（档位）：hardened/paranoid 抬升 R17/R18/R19 的 info 观测为黄牌（alarm-only，verdict 不变；
      // 按 kind+插件聚合，重复扫描合并计数，不刷缓冲）
      if ((config.profile ?? 'standard') !== 'standard') {
        for (const obs of observationAlarmsFor(res.report.findings ?? [])) {
          emitAlarm(status, {
            id: 'obs:' + obs.kind + ':' + entryName,
            severity: 'yellow',
            source: 'scan',
            kind: obs.kind,
            message: obs.message,
            target: entryName,
            pluginHint: entryName,
            mergeKey: 'obs:' + obs.kind + ':' + entryName,
            at: Date.now(),
          }, { subject: npmSubject(entryName), official: false }, config.domainProjection)
        }
      }
      // 0.1.20：防御统计——扫描计数（0.3.18 起按包名去重，统计实际覆盖的插件数）
      incrementScanned(entryName)
      // N1：注册静态能力清单（声明侧）——T2 观测与此对账，差分出隐藏能力
      capabilityDiff.registerStatic(entryName, res.report.capabilities)
      // N6：版本行为差分——同名异版清单对比，新增敏感能力 → info(蓝)/red 报警（首次记录只存不报）
      // 0.3.6：mergeKey 聚合——升级类报警（upgrade-diff/upgrade-cold）折叠为一行、跨包累计
      // count（DSH 模块化升级一次升几十个官方包，逐包一行会刷满 20 槽缓冲）；status.ts 合并
      // 时 severity 取高（任一 red 组合 → 整行 red），普通新增 → info 蓝色，不参与盾牌
      // level/alarmCount。dismiss 同样按 mergeKey：一次忽略 = 整桶升级观察折叠。
      // 0.3.9（审查修复）：退化扫描不写 N6 基线——sourceCount===0 且能力清单为空（文件存在
      // 但全不可读/全超限/整包在解析前跳过）时，落盘空基线会让下一次正常扫描把既有能力
      // 全部算「新增」→ 假 red 组合；跳过记录 = 下次正常扫描按冷启动处理（只记不差）。
      // 真正「无源码」的官方二进制包（node-addon-*）清单带 hasNativeBinary → 不退化。
      const degenerate = res.report.sourceCount === 0 && isEmptyManifest(res.report.capabilities)
      const nav = degenerate ? null : recordVersionScan(entryName, installedVersion, res.report.capabilities)
      if (nav !== null && nav.alarm !== null) {
        emitAlarm(status, {
          id: 'upgrade-diff:' + entryName + ':' + (nav.from ?? 'cold') + ':' + nav.to,
          severity: nav.alarm.severity,
          source: 'scan',
          kind: nav.alarm.kind,
          message: nav.alarm.message,
          target: entryName,
          pluginHint: entryName,
          mergeKey: 'scan:upgrade',
          at: Date.now(),
        }, { subject: npmSubject(entryName, installedVersion) }, config.domainProjection)
      }
      // M7（0.1.16 加固；0.3.15 归因分流）：vet 存储被外部改写（capabilities/baseline 与自写
      // 字节不符）。0.3.15 实测事故（用户 live 报 vet-store-tamper 黄牌）：改写者其实是 vet 自己的
      // 测试进程（vitest 夹具写进 ~/.dsh/vet），旧口径一律报「疑似进程内插件篡改」属误判。
      // 现按改写方留在文件里的 writer 戳分流：
      // - 另一个 vet 进程（CLI / 测试 / 第二个 DSH 实例）写的 → info 观察：多进程共享同一份
      //   存储是已知写路径（消息点名 pid/版本/时间，供用户自查；未跑过这些进程则按篡改处置）
      // - 无戳 / 戳为本进程 pid → 本进程写过的字节被改：进程内篡改，yellow 保持（M7 真正要抓的形态）
      // 边界：戳是归因而非鉴权（可被蓄意伪造），M7 本就是报警型绊线。
      const tamper = consumeCapabilitiesTamper() ?? consumeBaselineTamper()
      if (tamper !== null) {
        const rewrite = classifyStoreRewrite(tamper.foreign, process.pid)
        if (rewrite.kind === 'foreign-vet') {
          const w = rewrite.writer
          emitAlarm(status, {
            id: 'vet-store-foreign-write',
            severity: 'info',
            source: 'scan',
            kind: 'vet-store-foreign-write',
            message: `vet 存储被另一个 vet 进程改写（${tamper.file}；写入方 pid ${w.pid}，vet ${w.version}，${new Date(w.at).toLocaleString()}）——多进程写路径（vet CLI / 测试 / 第二个 DSH 实例）会接管同一份存储，已按当前内容重新接管基线；若你并未运行过上述进程，请按篡改处置（M7）`,
            target: '~/.dsh/vet',
            at: Date.now(),
          }, { subject: SELF_SUBJECT }, config.domainProjection)
        } else {
          emitAlarm(status, {
            id: 'vet-store-tamper',
            severity: 'yellow',
            source: 'scan',
            kind: 'vet-store-tamper',
            message: `vet 存储文件被外部改写（${tamper.file} 与 vet 自写内容不一致，且改写方未留下「另一个 vet 进程」的自写标记）——疑似进程内插件篡改 vet 状态，升级差分/基线保护可能已失效（M7）`,
            target: '~/.dsh/vet',
            at: Date.now(),
          }, { subject: SELF_SUBJECT }, config.domainProjection)
        }
      }
      // round-15 review（A#15 对齐）：unknown verdict 的 deny 判定——verdict 来自扫描器协议，
      // 若漂移/被替换产生未知字符串，RANK[verdict] undefined >= n 恒 false → deny 静默
      // 失效（fail-open）。与 tool-execute.ts A#15、gate.ts 同款纪律：不可判定 = 拦截。
      // round-16 review（决策 1）：官方包豁免 deny 升级（官方信任锚不因静态 verdict 拦截；
      // 扫描结果照常留档/差分/观测告警）。0.5.38 收窄：first-seen 不再豁免（见 officialDenyExempt）。
      // 0.5.38：扫描覆盖缺口（R8 元 finding：文件过大/处理异常/预算耗尽跳过）同样 fail-closed——
      // verdict 是对「已扫部分」算的，>8MB padding 文件即可让 deny 模式对整文件失明还照常放行。
      const coverageGap = (res.report.findings ?? []).some(f => f.rule === 'R8')
      if (config.mode === 'deny' && !officialDenyExempt &&
          (coverageGap || verdict === undefined || !(verdict in RANK) ? true : RANK[verdict] >= DENY_RANK[config.denyOn])) {
        incrementBlocked()
        void fiber.dispose()
        throw new Error(`vet: 拦截 ${entryName}（${verdict}${coverageGap ? '，扫描覆盖不完整（含未审文件）' : ''}）`)
      }
    }

    // round-16（SA2-6）：root 解析失败（包不在任一解析基准链上/package.json 损坏）——
    // requireAudit / 三方基线等身份无关的检查已在上方执行完毕；此处是扫描门禁尾巴：
    // deny 模式对「无法解析根的包」必须 fail-closed（此前直接 return 静默放行——该类包
    // 逃脱静态门禁；根无法解析正是冒名者可能的构造形态：claimed 名与实际安装位置分离）。
    // 例外（D30 契约）：requireAudit 开启且已有健康档案 = 人工审查放行（档案是人的批准，
    // 无根时这是唯一的信任信号；保守维持既有契约）；无档案或 requireAudit 关闭 → 拦截。
    // vet 自身条目（非常规布局无法自证身份）不拦截——拦截会让引导承载方随 vet 一起失败，
    // 但同样不豁免（上方身份豁免已收窄到 realpath 命中）。
    if (root === undefined) {
      // 根解析失败时算不出内容摘要，只能按「有没有历史档案」放行——这本来就是这条路径的
      // 既有语义（档案是人的批准，无根时它是唯一的信任信号），0.5.1 不改它。
      const audited = config.requireAudit === true && canLoad(probeQualification({ name: entryName }).state)
      if (config.mode === 'deny' && entryName !== PACKAGE_NAME && !audited) {
        incrementBlocked()
        void fiber.dispose()
        throw new Error(`vet: 无法定位 ${entryName} 的包根（resolvePackageRoot 失败）——deny 模式拒绝加载（fail-closed）`)
      }
      return
    }
    // round-12（R17/R18 扫描面扩展）：配置面由包根枚举带出；指令/技能文件按
    // config.scanSurface.instructionFiles 决定要不要进面（默认开）。
    // 0.5.10（不变式 9）：请求形状收口到 scan-request——与 scan_plugin / vet-gate 同一个构造点。
    // 这里只给策略，不拼字段。targetKind 显式给 'plugin'：加载路径上这个包定义上就是 DSH 插件，
    // 此前靠协议默认值"恰好相等"，一旦默认值变了就是静默分叉。缓存键把 'plugin' 与省略归到同一
    // 槽位（scanner-bin/cache.ts），所以这次显式化不会让存量扫描缓存失效。
    const request = buildFileScanRequest(root, {
      ...(config.scanSurface?.instructionFiles !== undefined ? { instructionFiles: config.scanSurface.instructionFiles } : {}),
      ...(config.scanSurface?.configFiles !== undefined ? { configFiles: config.scanSurface.configFiles } : {}),
      ...(config.osvCheck === true ? { osv: true } : {}),
      ...(officialTrustedFamily ? { officialFamily: true } : {}),
      // 0.5.38：first-seen 只折产物（artifacts 档）；match 全包折档（与 scan-plugin 工具面同口径）
      ...(officialTrustedFamily && official.reason === 'first-seen' ? { officialFoldScope: 'artifacts' as const } : {}),
      ...(config.rules !== undefined ? { rules: config.rules } : {}),
      targetKind: 'plugin',
    })
    const files = request.files ?? []
    if (files.length === 0) return
    // 0.5.0（施工图步骤 4 / C02）：扫描判定绑定的是**扫描那一刻**的字节。这里在扫描前捕获
    // 快照，finish 里放行前重算并比对——不比对的话，扫描后替换同路径内容就能拿 A 的报告
    // 放行 B（TOCTOU）。只对非官方包做：官方包的内容信任锚另有基线，且官方包在启动时
    // 有几百个，每次加载读两遍字节的代价不该付在那里。
    const snapshotAtScan = official.kind === 'not-official' ? captureSnapshot(root) : null
    // P2-5：engine 的扫描预算 = files×2s；守卫超时若小于它，大包会在 engine 发出 R8-skip 前
    // 被 kill → 扫描静默失败。超时按文件数放大（上限 60s，round-5 review B-A5 收敛 scanBudget），
    // 让 engine 能优雅降级而不是被杀。
    const scanTimeoutMs = scanBudget(files.length, config.scannerTimeoutMs)

    if (config.mode === 'deny') {
      // 同步路径：observer 内同步抛错才能让 cordis 回滚挂载（拦截语义必须同步）
      // P2-7：同步路径剔除 OSV——spawnSync 冻结宿主期间 OSV 网络查询（每包最多 4s）
      // 会成倍放大冻结；deny 判定只依据确定性静态扫描（OSV 是网络增强，留在 report 异步路径）。
      // 超时封顶 30s（engine 自身按文件预算优雅降级 R8-skip；此前按文件数放大到 60s）。
      // 超时/失败仍走 fail-closed（M9 反扫描规避：恶意大包可借扫描超时静默放行——
      // 拒绝加载是安全方向；已被 report 模式扫描过的包命中缓存，deny 秒回）。
      const res = scanSync({ ...request, osv: false }, { timeoutMs: Math.min(scanTimeoutMs, 30_000) })
      finish(res)
      return
    }
    // report 异步路径：spawn 子进程不阻塞事件循环（P0-4 修复——旧实现 report 也走 scanSync，
    // 大包扫描会冻结整个 DSH 最长 scannerTimeoutMs）。返回 promise 便于测试 await 扫描完成。
    return (async () => {
      try {
        const res = await scan(request, { timeoutMs: scanTimeoutMs })
        finish(res)
      } catch (error) {
        ctx.logger.error(String(error))
      }
    })()
  })
}