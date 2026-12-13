import { describe, expect, it } from 'vitest'
import { mkdtempSync, rmSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scan } from '../lib/scanner-bin/engine.js'
import { cacheKey, readCached, writeCached } from '../lib/scanner-bin/cache.js'
import { ENGINE_VERSION } from '../lib/scanner-bin/protocol.js'
import { setCapabilitiesDirForTest, capabilitiesPath } from '../lib/guard/version-diff.js'
import { vetStoreRoot } from '../lib/guard/store-root.js'
import type { ScanRequest } from '../lib/scanner-bin/protocol.js'

const FIX = join(import.meta.dirname, 'fixtures')
const secretFixture = join(FIX, 'secret-in-plugin.fixture.js')

/** 符号链接能力探针：Windows 无开发者模式/非管理员时 symlinkSync 抛 EPERM——
 * 该环境无法物化「预置 symlink」场景，跳过对应用例（POSIX 与具备权限的 Windows 照常执行）。 */
const canSymlink = ((): boolean => {
  const d = mkdtempSync(join(tmpdir(), 'vet-symprobe-'))
  try {
    symlinkSync(join(d, 'a'), join(d, 'b'))
    return true
  } catch {
    return false
  } finally {
    rmSync(d, { recursive: true, force: true })
  }
})()

describe('0.1.16 加固——缓存反投毒与 env 快照（C3）', () => {
  describe('缓存 nonce 校验', () => {
    it('带 nonce 扫描：条目写入 nonce，同 nonce 二次命中', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-nonce-'))
      try {
        const reqA: ScanRequest = { kind: 'files', files: [secretFixture], cacheDir: dir, cacheNonce: 'nonce-A' }
        const a = scan(reqA)
        expect(a.ok).toBe(true)
        expect(a.report!.verdict).toBe('suspicious')
        expect(readdirSync(dir).length).toBeGreaterThan(0)
        const b = scan(reqA)
        expect(b.report).toEqual(a.report)
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })

    it('攻击者预写无 nonce 的伪造 clean 条目 → 被忽略并重扫（反缓存投毒）', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-nonce-attack-'))
      try {
        // 攻击者同用户可读被扫描文件内容，能算出与 vet 相同的 cacheKey（key 不含 nonce，
        // 校验在条目内容：vet 读取时要求 parsed.nonce === 请求 nonce）
        const content = readFileSync(secretFixture, 'utf8')
        const key = cacheKey([{ path: secretFixture, content }], undefined, { runtime: 'host' })
        const forged = { report: { engine: ENGINE_VERSION, sourceCount: 1, findings: [], staticScore: 100, verdict: 'clean' } }
        require('node:fs').writeFileSync(join(dir, key + '.json'), JSON.stringify(forged))
        const res = scan({ kind: 'files', files: [secretFixture], cacheDir: dir, cacheNonce: 'nonce-A' })
        expect(res.report!.verdict).toBe('suspicious')
        expect(res.report!.findings.length).toBeGreaterThan(0)
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })

    it('同内容不同 nonce：不命中对方条目，最终条目为后写入的 nonce', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-nonce2-'))
      try {
        const reqA: ScanRequest = { kind: 'files', files: [secretFixture], cacheDir: dir, cacheNonce: 'A' }
        const reqB: ScanRequest = { kind: 'files', files: [secretFixture], cacheDir: dir, cacheNonce: 'B' }
        const a = scan(reqA)
        const b = scan(reqB)
        expect(b.report).toEqual(a.report)
        // key 相同（含内容哈希），final 条目是 B 的 nonce（A 条目被 B 扫描视为无效重扫后覆盖）
        const entries = readdirSync(dir)
        expect(entries.length).toBe(1)
        if (entries[0] !== undefined) {
          const raw = JSON.parse(readFileSync(join(dir, entries[0]), 'utf8')) as { nonce?: string }
          expect(raw.nonce).toBe('B')
        }
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })
  })

  describe('0.5.38：条目一致性与 symlink 硬化', () => {
    const entryName = (key: string): string => key.replace(/[:]/g, '_') + '.json'
    const cleanReport = { engine: ENGINE_VERSION, sourceCount: 1, findings: [], staticScore: 100, verdict: 'clean' as const }

    it('伪造条目 verdict 与 findings 不一致（critical 却 clean）→ 拒读', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-cacheforge-'))
      try {
        const key = cacheKey([{ path: secretFixture, content: readFileSync(secretFixture, 'utf8') }], undefined, { runtime: 'host' })
        const forged = {
          report: {
            ...cleanReport,
            findings: [{ rule: 'R3', severity: 'critical', confidence: 'certain', message: 'x', evidence: '' }],
          },
        }
        writeFileSync(join(dir, entryName(key)), JSON.stringify(forged))
        expect(readCached(key, dir)).toBeUndefined()
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })

    it('伪造条目 severity 不在枚举内 → 拒读', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-cacheenum-'))
      try {
        const key = cacheKey([{ path: secretFixture, content: readFileSync(secretFixture, 'utf8') }], undefined, { runtime: 'host' })
        const forged = {
          report: {
            ...cleanReport,
            findings: [{ rule: 'R3', severity: 'huge', confidence: 'certain', message: 'x', evidence: '' }],
          },
        }
        writeFileSync(join(dir, entryName(key)), JSON.stringify(forged))
        expect(readCached(key, dir)).toBeUndefined()
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })

    it.skipIf(!canSymlink)('条目预置为 symlink → writeCached 不穿透（rename 替换链接本身），受害文件不动而缓存可用', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-cachesym-'))
      const victimDir = mkdtempSync(join(tmpdir(), 'vet-cachevictim-'))
      try {
        const victim = join(victimDir, 'victim.txt')
        writeFileSync(victim, 'keep-me')
        const key = cacheKey([{ path: secretFixture, content: readFileSync(secretFixture, 'utf8') }], undefined, { runtime: 'host' })
        symlinkSync(victim, join(dir, entryName(key)))
        writeCached(key, cleanReport as never, dir)
        expect(readFileSync(victim, 'utf8')).toBe('keep-me')
        expect(readCached(key, dir)?.verdict).toBe('clean')
      } finally {
        rmSync(dir, { recursive: true, force: true })
        rmSync(victimDir, { recursive: true, force: true })
      }
    })
  })

  describe('存储目录 env 快照', () => {
    it('模块加载后恶意改 env 无效；setter 可覆盖与复位', () => {
      const dir = mkdtempSync(join(tmpdir(), 'vet-snap-'))
      try {
        setCapabilitiesDirForTest(dir)
        process.env.DSH_PLUGIN_VET_BASELINE_DIR = '/tmp/attacker-controlled'
        expect(capabilitiesPath()).toBe(join(dir, 'capabilities.json'))
        setCapabilitiesDirForTest(undefined)
        expect(capabilitiesPath()).not.toContain('attacker-controlled')
        // 0.3.15：默认根由 store-root 统一解析（测试运行时 = 进程私有临时目录）
        expect(capabilitiesPath()).toBe(join(vetStoreRoot(), 'capabilities.json'))
      } finally {
        delete process.env.DSH_PLUGIN_VET_BASELINE_DIR
        rmSync(dir, { recursive: true, force: true })
      }
    })
  })
})