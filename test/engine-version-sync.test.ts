/**
 * 引擎标识在两个 tsconfig 里各存一份，必须一致。
 *
 * 为什么会重复：`src` 与 `scanner-bin` 是两个编译单元（各自的 `rootDir`），跨边界 import
 * 会把产物落到 `rootDir` 之外。所以 `src/scanner/protocol.ts` 有 `CURRENT_ENGINE`，
 * `scanner-bin/protocol.ts` 有 `ENGINE_VERSION`。生产代码不该为了消重去动构建布局，
 * 那就让测试来钉。
 *
 * 漂移的具体后果（不是理论）：审计档案的 `rule_set_version` 与 `CURRENT_ENGINE` 比较，
 * 用来判断「这份档案是不是当前规则集产出的」。若 `CURRENT_ENGINE` 是旧值，这条短路永远
 * 不成立——每一条有档案的插件都会掉进影响函数里。那边是 fail-open 的（判不了就放行），
 * 所以不会误拒载，只会**静默失效**：一条本该「没变就是没变」的判断，变成每条记录都要
 * 去翻扫描摘要、还多半判不了。
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CURRENT_ENGINE } from '../lib/scanner/protocol.js'
import { ENGINE_VERSION } from '../lib/scanner-bin/protocol.js'

const root = join(import.meta.dirname, '..')

/** 从 TS 源码里抠一个 interface 的字段名集合（协议两侧必须逐字段一致——
 * 0.5.38：officialFoldScope 只加进 scanner-bin 一侧时不会有编译错误，只会静默丢失）。 */
function interfaceFields(file: string, name: string): string[] {
  const src = readFileSync(join(root, file), 'utf8')
  const m = src.match(new RegExp(`interface ${name} \\{([\\s\\S]*?)\\n\\}`))
  if (m === null) throw new Error(`未找到 ${name}（${file}）`)
  return [...m[1].matchAll(/^\s{2}(\w+)\??:/gm)].map(x => x[1]).sort()
}

function stringSetOf(file: string, constName: string): string[] {
  const src = readFileSync(join(root, file), 'utf8')
  const m = src.match(new RegExp(`${constName} = new Set\\(\\[([^\\]]*)\\]\\)`))
  if (m === null) throw new Error(`未找到 ${constName}（${file}）`)
  return [...m[1].matchAll(/'([^']+)'/g)].map(x => x[1].replace(/^\./, '')).sort()
}

describe('引擎标识的两个副本', () => {
  it('src 与 scanner-bin 的常量一致', () => {
    expect(CURRENT_ENGINE).toBe(ENGINE_VERSION)
  })

  it('形如 static-v<数字>（引擎标识是可比较的，不是自由文本）', () => {
    expect(CURRENT_ENGINE).toMatch(/^static-v\d+$/)
  })

  it('0.5.38：ScanRequest 字段集合两侧一致（新增字段只改一侧 → 红）', () => {
    expect(interfaceFields('src/scanner/protocol.ts', 'ScanRequest'))
      .toEqual(interfaceFields('scanner-bin/protocol.ts', 'ScanRequest'))
  })

  it('0.5.38：Finding 字段集合两侧一致', () => {
    expect(interfaceFields('src/scanner/protocol.ts', 'Finding'))
      .toEqual(interfaceFields('scanner-bin/protocol.ts', 'Finding'))
  })

  it('0.5.38：NATIVE_BINARY_EXT 两侧同值（忽略点号写法差异）', () => {
    expect(stringSetOf('src/scanner/package-sources.ts', 'NATIVE_BINARY_EXT'))
      .toEqual(stringSetOf('scanner-bin/engine.ts', 'NATIVE_BINARY_EXT'))
  })
})
