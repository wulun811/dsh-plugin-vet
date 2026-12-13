/**
 * P-5 官方包内容哈希基线（v5 方案）：信任内容而非名字。
 * 对 @deepseek-ai/* 在"命名豁免"之外增加"内容哈希校验"层，
 * 防止恶意 tarball 伪造包名骗过豁免。
 */
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, lstatSync, renameSync, mkdirSync } from 'node:fs'
import { writeTmpExclusive } from '../guard/path-utils.js'

import { join, dirname, relative } from 'node:path'
import { withVetSelfIo } from '../guard/runtime-hooks.js'
import { vetStoreRoot } from '../guard/store-root.js'
import { currentWriter, readWriter, type StoreTamper, type StoreWriter } from '../guard/store-stamp.js'

/** M7（0.1.16 加固）：基线自写 hash 记录 + 篡改标志（进程内插件改写 baseline.json 的检测）。
 * 0.3.15：标志带证据（文件 + 改写方 writer 戳），归因分流见 internal-plugin。 */
const writtenBaselineHashes = new Map<string, string>()
let baselineTamper: StoreTamper | null = null

/** 基线记录。 */
export interface BaselineRecord {
  name: string
  version: string
  hash: string
  recordedAt: number
  /**
   * 0.3.5（M2 审查加固）：registry 首见校验不一致标记——verifyFirstSeenOfficial/reconcileMismatch
   * 曾发现「本机字节 ≠ 官方 registry」时置位并落盘。match 路径（本地基线自证）据此不授予内容
   * 信任锚并持续黄牌（黄不粘滞的修复：首见的一次性黄牌 + 二次加载 match 自证入锚 = 伪造包
   * 第二载即获运行时全域静默）。acknowledged-package-hashes 登记或字节更新为官方后清除/豁免。
   */
  suspected?: boolean
}

/** 基线存储：key = `${packageName}@${version}`，支持多版本共存。 */
export interface BaselineStore {
  records: Record<string, BaselineRecord>
  /** 0.3.15（M7 归因）：本次落盘的 writer 戳（见 store-stamp.ts）。 */
  writer?: StoreWriter
}

/** 哈希计算选项（v5 修订：防 DoS）。 */
export interface HashOptions {
  maxFiles?: number       // 默认 1000
  maxSizeBytes?: number   // 默认 50MB
  timeoutMs?: number      // 默认 10000
}

const DEFAULT_HASH_OPTIONS: Required<HashOptions> = {
  maxFiles: 1000,
  maxSizeBytes: 50 * 1024 * 1024,
  timeoutMs: 10_000,
}

/** 排除的文件模式（文档文件）。 */
const EXCLUDE_PATTERNS = [
  /\.md$/i,
  /\.txt$/i,
  /LICENSE/i,
  /README/i,
  /^\./,  // 隐藏文件
]

/** C3（0.1.16 加固）：模块加载时快照 env（vet 先于第三方插件加载，进程内改 env 无法重定向基线存储）。 */
const SNAPSHOT_BASELINE_DIR: string | undefined = (() => {
  const v = process.env.DSH_PLUGIN_VET_BASELINE_DIR
  return v !== undefined && v !== '' ? v : undefined
})()

let baselineDirOverride: string | undefined

/** C3（第二轮补漏）：默认基线目录同样在模块加载时定值——homedir() 在 POSIX 优先 $HOME，
 * 仅快照 env 不够：进程内插件改 process.env.HOME 后，未快照的默认回退仍会被重定向（与
 * confirm-block/archive 同款纪律，覆盖 memory 面而非存储面）。
 * 0.3.15：目录统一由 store-root 解析（测试运行时默认落进程私有临时目录）。 */
const SNAPSHOT_DEFAULT_BASELINE_DIR = vetStoreRoot()

/** 基线文件路径：~/.dsh/vet/baseline.json（快照 env + homedir；测试用 setBaselineDirForTest 覆盖）。 */
export function baselinePath(): string {
  const dir = baselineDirOverride ?? SNAPSHOT_BASELINE_DIR ?? SNAPSHOT_DEFAULT_BASELINE_DIR
  return join(dir, 'baseline.json')
}

/** 测试专用：覆盖快照目录（生产路径不调用）。
 * round-5 review（B-A21）：切换目录同时失效模块级缓存——旧实现换目录后 getBaseline()
 * 仍返回旧目录数据（与 stats.setStatsDirForTest / version-diff.setCapabilitiesDirForTest
 * 的缓存失效语义不一致），测试结果错位且难排查。 */
export function setBaselineDirForTest(dir?: string): void {
  baselineDirOverride = dir
  baselineCache = undefined
}

/**
 * 计算包内容哈希（v5 修订：不跟随符号链接，排除隐藏文件）。
 * @returns 哈希结果，超限/超时时返回 null。
 */
export function computePackageHash(
  packageRoot: string,
  options: HashOptions = {}
): { hash: string } | null {
  const opts = { ...DEFAULT_HASH_OPTIONS, ...options }
  const startTime = Date.now()
  
  return withVetSelfIo(() => {
    try {
      const files: { path: string; content: Buffer }[] = []
      let totalSize = 0
      
      const walk = (dir: string): boolean => {
        // 超时检查
        if (Date.now() - startTime > opts.timeoutMs) return false
        // 文件数检查
        if (files.length >= opts.maxFiles) return false
        
        let entries: string[]
        try {
          entries = readdirSync(dir)
        } catch {
          return true  // 跳过不可读目录
        }
        
        for (const name of entries) {
          // 超时/文件数检查
          if (Date.now() - startTime > opts.timeoutMs) return false
          if (files.length >= opts.maxFiles) return false
          
          // 排除隐藏文件/目录
          if (name.startsWith('.')) continue
          // 排除 node_modules
          if (name === 'node_modules') continue
          
          const fullPath = join(dir, name)
          let stat
          try {
            // v5 修订：使用 lstatSync 不跟随符号链接
            stat = lstatSync(fullPath)
          } catch {
            continue
          }
          
          // 跳过符号链接
          if (stat.isSymbolicLink()) continue
          
          if (stat.isDirectory()) {
            if (!walk(fullPath)) return false
          } else if (stat.isFile()) {
            // 排除文档文件
            if (EXCLUDE_PATTERNS.some(re => re.test(name))) continue
            
            // P1-4 修复：单文件大小预检（避免 readFileSync 加载超大文件后再拒绝）
            if (stat.size > opts.maxSizeBytes) return false
            
            // 使用 Buffer 读取（支持二进制文件）
            const contentBuffer = readFileSync(fullPath)
            totalSize += contentBuffer.length
            // 累计大小检查
            if (totalSize > opts.maxSizeBytes) return false
            
            // 使用相对路径（跨机器一致性）
            const relPath = relative(packageRoot, fullPath)
            // P2-8 修复：直接存 Buffer，hash.update(Buffer) 哈希原始字节
            // （此前 toString('binary') → hash.update(string) 对 bytes 128-255 产生 utf8 扩展，
            // 哈希结果与 sha256sum 不一致）
            files.push({ path: relPath, content: contentBuffer })
          }
        }
        return true
      }
      
      if (!walk(packageRoot)) return null
      
      // 按路径排序，确保跨平台一致（使用字节序而非 locale）
      files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0)
      
      // 计算哈希
      const hash = createHash('sha256')
      for (const f of files) {
        hash.update(f.path)
        hash.update('\0')
        hash.update(f.content)
        hash.update('\0')
      }
      
      return { hash: hash.digest('hex') }
    } catch {
      return null
    }
  })
}

/**
 * 比对基线。
 * @returns 'match' | 'mismatch' | 'first-seen'
 */
export function checkBaseline(
  name: string,
  version: string,
  hash: string,
  store: BaselineStore
): 'match' | 'mismatch' | 'first-seen' {
  const key = `${name}@${version}`
  const record = store.records[key]
  if (record === undefined) return 'first-seen'
  return record.hash === hash ? 'match' : 'mismatch'
}

/** 记录基线。 */
export function recordBaseline(
  name: string,
  version: string,
  hash: string,
  store: BaselineStore
): void {
  const key = `${name}@${version}`
  store.records[key] = { name, version, hash, recordedAt: Date.now() }
  baselineDirtyKeys.add(key)
}

/** 本进程自加载/缓存建立以来改动过的基线键（saveBaseline 合并时的归属判据：
 * 键在集内 = 本进程刚写入的新鲜状态，内存全胜，不被盘上旧快照覆盖/OR 复活；
 * 键不在集内 = 陈旧快照，盘上更新（suspected 置位）经 OR 合并保留粘滞）。 */
const baselineDirtyKeys = new Set<string>()

/**
 * 0.3.5（M2 审查加固）：设置/清除基线的 registry 疑标（suspected）。
 * 置位：首见 registry 校验不一致 / 对账坐实本机 ≠ 官方；清除：本机字节 == 官方 registry。
 * 返回是否成功落盘（fail-open：落盘失败仅本次会话生效，下次加载回退未标记——黄牌重来一次）。
 */
export function setRecordSuspected(name: string, version: string, suspected: boolean): boolean {
  const store = getBaseline()
  const key = `${name}@${version}`
  const record = store.records[key]
  if (record === undefined) return true // 记录不存在（并发窗口）：无可标记，视同成功
  record.suspected = suspected
  baselineDirtyKeys.add(key)
  const saved = saveBaseline(store)
  if (saved) refreshBaseline()
  return saved
}

/** 基线记录的 registry 疑标（不存在记录 = 未标记）。 */
export function isRecordSuspected(name: string, version: string): boolean {
  return getBaseline().records[`${name}@${version}`]?.suspected === true
}

/**
 * 加载基线文件（v5 修订：JSON 解析失败时返回空 store）。
 */
export function loadBaseline(): BaselineStore {
  return withVetSelfIo(() => {
    try {
      const path = baselinePath()
      const content = readFileSync(path, 'utf8')
      const recorded = writtenBaselineHashes.get(path)
      const parsed = JSON.parse(content) as { records?: Record<string, BaselineRecord>; writer?: unknown }
      if (recorded !== undefined && hashOf(content) !== recorded) {
        baselineTamper = { file: path, foreign: readWriter(parsed.writer) }
      }
      if (parsed.records !== undefined && typeof parsed.records === 'object') {
        return { records: parsed.records }
      }
      return { records: {} }
    } catch {
      if (writtenBaselineHashes.has(baselinePath())) baselineTamper = { file: baselinePath(), foreign: null }
      // 文件不存在或损坏：返回空 store，所有包视为首次见到
      return { records: {} }
    }
  })
}

/** 读取并复位篡改证据（一次消费；internal/plugin 完成时按归因分流上报 info/yellow）。 */
export function consumeBaselineTamper(): StoreTamper | null {
  const t = baselineTamper
  baselineTamper = null
  return t
}

function hashOf(content: string): string {
  return createHash('sha256').update(content).digest('hex')
}

/**
 * 保存基线文件（原子写：临时文件 + rename）。
 * round-16 review（S10）：返回是否成功——调用方（internal-plugin/scan-plugin）此前
 * 收到静默 false，磁盘满/权限问题完全不可见且无人知晓；现在由调用方决定告警方式
 * （黄色告警/日志）。失败时不做任何清理（tmp 残留无害，下次覆盖）。
 */
export function saveBaseline(store: BaselineStore): boolean {
  return withVetSelfIo(() => {
    try {
      const path = baselinePath()
      const dir = dirname(path)

      // 确保目录存在
      try {
        mkdirSync(dir, { recursive: true, mode: 0o700 })
      } catch {
        // 目录已存在
      }

      // 0.5.38（跨进程 lost-update）：模块级缓存 baselineCache 永不重读——长命进程拿陈旧
      // store 全量覆盖可冲掉别进程较新基线。写前重读盘上记录并集：盘上有而内存无的补回；
      // 同 key 内存优先，但 suspected 取 OR 粘滞（一进程已坐实的疑标不许另一进程的陈旧
      // 快照洗掉）。窗口收窄到「重读→rename」之间。
      try {
        const disk = JSON.parse(readFileSync(path, 'utf8')) as { records?: Record<string, BaselineRecord> }
        if (disk.records !== undefined && typeof disk.records === 'object' && disk.records !== null) {
          for (const [k, rec] of Object.entries(disk.records)) {
            const mem = store.records[k]
            if (mem === undefined) store.records[k] = rec
            // 本进程刚改过的键（脏键）内存全胜——否则「显式清疑标」会被盘上未落盘前的旧
            // 快照 OR 复活（reconcileMismatch 的清标路径会被此合并吞掉）。
            else if (!baselineDirtyKeys.has(k) && rec.suspected === true && mem.suspected !== true) mem.suspected = true
          }
        }
      } catch {
        // 无旧文件/坏文件：按内存侧现状写
      }

      // 原子写：临时文件 + rename（round-16 SEC-5：tmp 排他 'wx'，拒绝预置符号链接盲写）
      const tmpPath = path + '.tmp.' + process.pid
      // 0.3.15（M7 归因）：落盘前盖 writer 戳，读回时据此区分「另一个 vet 进程」与「进程内篡改」
      store.writer = currentWriter()
      const serialized = JSON.stringify(store, null, 2)
      writeTmpExclusive(tmpPath, serialized, 0o600)
      renameSync(tmpPath, path)
      writtenBaselineHashes.set(path, hashOf(serialized))
      // 落盘成功后脏键与盘面一致，清集（后续合并再读到的盘面已含本次写入）。
      baselineDirtyKeys.clear()
      return true
    } catch {
      // 保存失败：返回 false，由调用方告警（不再静默）
      return false
    }
  })
}

// 模块级缓存（避免每次加载官方包都读文件）
let baselineCache: BaselineStore | undefined

/** 获取基线缓存。 */
export function getBaseline(): BaselineStore {
  if (baselineCache === undefined) baselineCache = loadBaseline()
  return baselineCache
}

/** 刷新基线缓存。 */
export function refreshBaseline(): void {
  baselineCache = loadBaseline()
  baselineDirtyKeys.clear()
}
