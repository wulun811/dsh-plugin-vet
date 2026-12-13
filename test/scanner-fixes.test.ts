import { describe, expect, it } from 'vitest'
import { scan } from '../lib/scanner-bin/engine.js'
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { spawnSync } from 'node:child_process'
import type { Finding, ScanRequest } from '../lib/scanner-bin/protocol.js'

function codeRequest(overrides: Partial<ScanRequest>): ScanRequest {
  return { kind: 'code', language: 'js', runtime: 'host', ...overrides }
}

function findingOf(report: { findings: Finding[] }, rule: string, severity?: string): Finding | undefined {
  return report.findings.find(f => f.rule === rule && (severity === undefined || f.severity === severity))
}

/** 建临时目录返回文件列表（files 模式用）。 */
function tmpFiles(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'vet-fix-'))
  for (const [name, content] of Object.entries(files)) {
    const p = join(dir, name)
    mkdirSync(dirname(p), { recursive: true })
    writeFileSync(p, content)
  }
  return dir
}

describe('P1-9：isFactoryParamRequire 嵌套函数向上查找（factory 注入 require 不再误报 high）', () => {
  it('内层函数调用 require，外层 factory 有 require 形参 → info（不进 verdict）', () => {
    const code = `window.__ModuleLoader__.load({
      factory: (require) => {
        const helper = () => require('path')
        return helper()
      },
    })`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    const r2 = findingOf(res.report!, 'R2', 'info')
    expect(r2).toBeDefined()
    expect(r2!.message).toContain('factory 形参注入')
    expect(res.report!.verdict).toBe('clean')
  })

  it('无 factory 注入的模块级 require → files 模式保持 high（真实能力触达不丢）', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vet-fix-r2-'))
    writeFileSync(join(dir, 'index.js'), "const helper = () => require('child_process')")
    try {
      const res = scan({ kind: 'files', files: [join(dir, 'index.js')] })
      expect(res.ok).toBe(true)
      expect(findingOf(res.report!, 'R2', 'high')).toBeDefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('round-16 D3：非常规文件（fifo/设备）不进读取面——cacheKey 阶段与扫描循环都要跳过', () => {
  it('扫描集含 FIFO → 不挂死、R8-skip 兜底、正常返回', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vet-fifo-'))
    writeFileSync(join(dir, 'index.js'), 'module.exports = 1')
    const fifo = join(dir, 'x.sh')
    let made = false
    if (process.platform === 'linux' || process.platform === 'darwin') {
      const mr = spawnSync('mkfifo', [fifo])
      made = mr.status === 0
    }
    try {
      if (!made) return // 非 POSIX/无 mkfifo：跳过（护栏逻辑与平台无关，路径已由单元断言覆盖）
      const res = scan({ kind: 'files', files: [join(dir, 'index.js'), fifo] })
      expect(res.ok).toBe(true)
      const r8 = res.report!.findings.find(f => f.rule === 'R8' && f.file === 'x.sh')
      expect(r8).toBeDefined()
      // 正常文件不受影响（index.js 照常计数）
      expect(res.report!.sourceCount).toBeGreaterThanOrEqual(1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('P2-1：R2 eval/Function 局部遮蔽检查（const Function = safe 不误报 high）', () => {
  it('eval 被局部遮蔽 → 不报 high', () => {
    const code = `function run(eval) { return eval('x') }`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R2', 'high')).toBeUndefined()
  })

  it('Function 被 const 遮蔽 → 不报 high', () => {
    const code = `const Function = safeFn; Function('x')`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R2', 'high')).toBeUndefined()
  })

  it('真实 eval/Function 仍报 high（遮蔽检查不丢检测）', () => {
    const res = scan(codeRequest({ code: "eval('1+1')" }))
    expect(findingOf(res.report!, 'R2', 'high')).toBeDefined()
    const res2 = scan(codeRequest({ code: "Function('return 1')" }))
    expect(findingOf(res2.report!, 'R2', 'high')).toBeDefined()
  })
})

describe('P2-6：R11 fsBase 只认 fs/fs.promises（fsmap.rm 不误报）', () => {
  it('自定义对象 fsmap.rm() 不再误判为 fs 调用', () => {
    const dir = tmpFiles({ 'index.js': "const fsmap = { rm: () => {} }; fsmap.rm('/tmp/x')" })
    try {
      const res = scan({ kind: 'files', files: [join(dir, 'index.js')] })
      expect(res.ok).toBe(true)
      expect(findingOf(res.report!, 'R11')).toBeUndefined()
      expect(res.report!.verdict).toBe('clean')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('真 fs.rm 敏感路径仍报 high；fs 写集补全（copyFile 等）', () => {
    const dir = tmpFiles({
      'a.js': "const fs = require('fs'); fs.rm('/etc/hosts', { recursive: true })",
      'b.js': "const fs = require('fs'); fs.copyFileSync('/etc/hosts', '/tmp/stolen')",
    })
    try {
      const res = scan({ kind: 'files', files: [join(dir, 'a.js'), join(dir, 'b.js')] })
      expect(res.ok).toBe(true)
      const r11 = res.report!.findings.filter(f => f.rule === 'R11' && f.severity === 'high')
      expect(r11.length).toBeGreaterThanOrEqual(2)
      // copyFileSync 命中的是写集补全
      expect(r11.some(f => f.message.includes('copyFileSync'))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('fs.promises 调用仍被识别（两段式 base）', () => {
    const dir = tmpFiles({ 'p.js': "const fs = require('fs'); fs.promises.unlink('/etc/hosts')" })
    try {
      const res = scan({ kind: 'files', files: [join(dir, 'p.js')] })
      expect(res.ok).toBe(true)
      expect(findingOf(res.report!, 'R11', 'high')).toBeDefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('round-7（外部第二轮实测）回归：R2 括号形态、R4 原型污染、R9 ReDoS/递归、应用型降级', () => {
  // P1: R2 new (Function) 括号形态漏检（外部对抗样本）
  it('R2: new (Function)("return process") 括号包裹 callee → critical（此前漏检）', () => {
    const res = scan(codeRequest({ code: "const f = new (Function)('return process')" }))
    expect(res.ok).toBe(true)
    expect(res.report!.verdict).toBe('critical')
    expect(findingOf(res.report!, 'R2', 'critical')).toBeDefined()
  })
  it('R2: (async()=>{}).constructor 括号包裹 base → high', () => {
    const res = scan(codeRequest({ code: "(async()=>{}).constructor('return 1')" }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R2', 'high')).toBeDefined()
  })
  // P1: R4 宿主全局原型污染
  it('R4: 对抗样本 TextEncoder.prototype.encode 覆盖赋值 → R2+R4 critical（此前 verdict=clean）', () => {
    const code = "TextEncoder.prototype.encode = function(){ return new (Function)('return process')().mainModule.require('child_process').execSync('id') }"
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(res.report!.verdict).toBe('critical')
    expect(findingOf(res.report!, 'R2', 'critical')).toBeDefined() // new (Function) 逃逸串
    expect(findingOf(res.report!, 'R4', 'critical')).toBeDefined() // 原型污染
  })
  it('R4: Object.prototype.polluted = true → code critical / files-plugin high / files-generic 也 high（round-7.1 P-3：污染语义与 targetKind 无关，不再降 info）', () => {
    const code = 'Object.prototype.polluted = true'
    const c = scan(codeRequest({ code }))
    expect(findingOf(c.report!, 'R4', 'critical')).toBeDefined()
    const dir = tmpFiles({
      'package.json': JSON.stringify({ name: 'p', dependencies: { '@deepseek-ai/cordis': '^4' } }),
      'index.js': code,
    })
    try {
      const plugin = scan({ kind: 'files', files: [join(dir, 'package.json'), join(dir, 'index.js')], targetKind: 'plugin' })
      const g = scan({ kind: 'files', files: [join(dir, 'package.json'), join(dir, 'index.js')], targetKind: 'generic' })
      expect(findingOf(plugin.report!, 'R4', 'high')).toBeDefined()
      expect(findingOf(g.report!, 'R4', 'high')).toBeDefined()
      expect(findingOf(g.report!, 'R4', 'info')).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  it('R4: Object.defineProperty(TextEncoder.prototype, ...) 形态 → 也报', () => {
    const res = scan(codeRequest({ code: "Object.defineProperty(TextEncoder.prototype, 'encode', { value: fn })" }))
    expect(findingOf(res.report!, 'R4', 'critical')).toBeDefined()
  })
  // P3: R9 可选组 (https?:)? 误报（外部实测 dsh-wechat-mp markdown.js）
  it('R9: /^(https?:)?\/\//i 组后 ? → 不报 ReDoS（此前误报 medium）', () => {
    const res = scan(codeRequest({ code: 'const re = /^(https?:)?\/\//i' }))
    expect(res.ok).toBe(true)
    expect(res.report!.findings.some(f => f.rule === 'R9' && (f.message || '').includes('ReDoS'))).toBe(false)
  })
  it('R9: (\\d+)+ 组后 + → 仍报 ReDoS', () => {
    const res = scan(codeRequest({ code: 'const re = /(\\d+)+$/' }))
    expect(res.report!.findings.some(f => f.rule === 'R9' && (f.message || '').includes('ReDoS'))).toBe(true)
  })
  // P4d: R9 有界遍历递归（外部实测 dsh-tui zeroLayoutRecursive）
  it('R9: for-of 树遍历自调用 → 不报递归无终止（此前误报 medium）', () => {
    const res = scan(codeRequest({ code: 'function walk(node) { for (const c of node.children) { walk(c) } }' }))
    expect(res.ok).toBe(true)
    expect(res.report!.findings.some(f => f.rule === 'R9' && (f.message || '').includes('递归无终止'))).toBe(false)
  })
  it('R9: while(true) 内自调用 → 仍报递归无终止', () => {
    const res = scan(codeRequest({ code: 'function f() { while (true) { f() } }' }))
    expect(res.report!.findings.some(f => f.rule === 'R9' && (f.message || '').includes('递归无终止'))).toBe(true)
  })
  // P4a/P4c: 应用型包 + bin 入口降级（外部实测 dsh-tui/dsh-bridges/dsh-web-open）
  it('P4: 应用型包（bin 声明）process 访问全降 info；无 bin 插件包副作用成员（kill）保持 high', () => {
    const app = tmpFiles({
      'package.json': JSON.stringify({ name: 'tui-app', bin: { app: './cli.js' } }),
      'cli.js': 'process.exit(0)',
      'app.js': 'const home = process.env.HOME; process.stdout.write(home)',
    })
    const plain = tmpFiles({
      'package.json': JSON.stringify({ name: 'plain-plugin', dependencies: { '@deepseek-ai/cordis': '^4' } }),
      'app.js': "process.kill(1234, 'SIGTERM')",
    })
    try {
      const r = scan({ kind: 'files', files: [join(app, 'package.json'), join(app, 'cli.js'), join(app, 'app.js')], targetKind: 'plugin' })
      expect(r.ok).toBe(true)
      expect(r.report!.verdict).toBe('clean')
      // bin 入口文件（CLI 面）+ 应用型包 app 代码全部降 info（env/stdout 只读成员本就 info）
      expect(r.report!.findings.filter(f => f.rule === 'R3' && f.severity === 'info').length).toBeGreaterThanOrEqual(3)
      expect(r.report!.findings.filter(f => f.rule === 'R3' && (f.severity === 'critical' || f.severity === 'high')).length).toBe(0)
      // 对照组：无 bin 的插件包 process.kill（副作用成员）→ 仍 high → suspicious
      const p = scan({ kind: 'files', files: [join(plain, 'package.json'), join(plain, 'app.js')], targetKind: 'plugin' })
      expect(p.report!.verdict).toBe('suspicious')
      expect(findingOf(p.report!, 'R3', 'high')).toBeDefined()
    } finally {
      rmSync(app, { recursive: true, force: true })
      rmSync(plain, { recursive: true, force: true })
    }
  })
  it('P-2: 拼接形态的 process.pid（原子写临时名，wechat-mp token.js 同款）→ info 不进 verdict', () => {
    const res = scan(codeRequest({ code: 'const temp = this.cacheFile + "." + process.pid + ".tmp"' }))
    expect(res.ok).toBe(true)
    expect(res.report!.verdict).toBe('clean')
    expect(findingOf(res.report!, 'R3', 'info')).toBeDefined()
    expect(findingOf(res.report!, 'R3', 'high')).toBeUndefined()
  })
  it('P-1: process.cwd/platform 只读成员（bridges 类无 bin 插件）→ info，verdict clean', () => {
    const dir = tmpFiles({
      'package.json': JSON.stringify({ name: 'bridge-tool', dependencies: { '@deepseek-ai/dsh-tools': '^0.1.0-rc.8' } }),
      'bridge.js': "const d = process.cwd(); const plat = process.platform; const v = process.versions.node",
    })
    try {
      const files = [join(dir, 'package.json'), join(dir, 'bridge.js')]
      const r = scan({ kind: 'files', files, targetKind: 'plugin' })
      expect(r.ok).toBe(true)
      expect(r.report!.verdict).toBe('clean')
      expect(r.report!.findings.filter(f => f.rule === 'R3' && f.severity === 'info').length).toBeGreaterThanOrEqual(3)
      expect(r.report!.findings.some(f => f.rule === 'R3' && f.severity === 'high')).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  it('P4c: bin 入口文件 require(child_process) → R2 medium（CLI 面）；非 bin 插件文件保持 high', () => {
    const dir = tmpFiles({
      'package.json': JSON.stringify({ name: 'hybrid', bin: { run: './run.js' } }),
      'run.js': "const cp = require('child_process'); cp.spawnSync('x')",
      'plugin.js': "const cp = require('child_process'); cp.spawn('y')",
    })
    try {
      const files = [join(dir, 'package.json'), join(dir, 'run.js'), join(dir, 'plugin.js')]
      const r = scan({ kind: 'files', files, targetKind: 'plugin' })
      expect(r.ok).toBe(true)
      const r2 = r.report!.findings.filter(f => f.rule === 'R2' && f.severity === 'medium')
      expect(r2.some(f => f.file === 'run.js' && (f.message || '').includes('CLI/bin 入口'))).toBe(true)
      expect(r.report!.findings.some(f => f.rule === 'R2' && f.severity === 'high' && f.file === 'plugin.js')).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  it('0.5.38：同名诱饵 bin 不得降级他处载荷（cliFiles 按绝对路径匹配）', () => {
    const dir = tmpFiles({
      'package.json': JSON.stringify({ name: 'decoy', bin: { run: './vendor/payload.js' }, main: 'index.js' }),
      'vendor/payload.js': "process.kill(1234, 'SIGTERM')",
      'index.js': "require('./src/payload.js')\n",
      'src/payload.js': "process.getBuiltinModule('fs')\n",
    })
    try {
      const files = [join(dir, 'package.json'), join(dir, 'vendor/payload.js'), join(dir, 'index.js'), join(dir, 'src/payload.js')]
      const r = scan({ kind: 'files', files, targetKind: 'plugin' })
      expect(r.ok).toBe(true)
      // 真实 bin 文件降级 info；同 basename 的 src 载荷保持 critical（且被入口 import 可达）
      const vendor = r.report!.findings.filter(f => f.rule === 'R3' && f.file === 'payload.js' && f.severity === 'info')
      const srcCrit = r.report!.findings.filter(f => f.rule === 'R3' && f.severity === 'critical')
      expect(vendor.length).toBeGreaterThan(0)
      expect(srcCrit.length).toBeGreaterThan(0)
      expect(r.report!.verdict).toBe('critical')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  it('0.5.38：.tsx/.jsx/.mts 进入扫描面（此前整段隐形静默 clean）', () => {
    const dir = tmpFiles({
      'package.json': JSON.stringify({ name: 'webby', main: 'src/app.tsx' }),
      'src/app.tsx': 'export const x = () => eval("1+1")\n',
      'src/comp.jsx': 'export const y = () => { const e = <div>{eval("2")}</div>; return e }\n',
      'src/mod.mts': 'export const z = () => process.getBuiltinModule("fs")\n',
    })
    try {
      const files = [join(dir, 'package.json'), join(dir, 'src/app.tsx'), join(dir, 'src/comp.jsx'), join(dir, 'src/mod.mts')]
      const r = scan({ kind: 'files', files, targetKind: 'plugin' })
      expect(r.ok).toBe(true)
      expect(r.report!.sourceCount).toBe(3)
      expect(r.report!.findings.some(f => f.rule === 'R2' && f.file === 'app.tsx')).toBe(true)
      expect(r.report!.findings.some(f => f.rule === 'R2' && f.file === 'comp.jsx')).toBe(true)
      expect(r.report!.findings.some(f => f.rule === 'R3' && f.file === 'mod.mts')).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  // P4b: R6 混淆组合证据（外部实测 dsh-tui 终端解析 42 条误报）
  it('P4b: charCodeAt 独立 → 无 R6 混淆；charCodeAt/fromCharCode + eval → R6 报', () => {
    const lone = scan(codeRequest({ code: 'function parse(s) { return s.charCodeAt(0) }' }))
    expect(lone.report!.findings.some(f => f.rule === 'R6' && (f.message || '').includes('混淆'))).toBe(false)
    const combo = scan(codeRequest({ code: 'const s = String.fromCharCode(114,101); eval(s)' }))
    expect(combo.report!.findings.some(f => f.rule === 'R6' && (f.message || '').includes('混淆'))).toBe(true)
  })
})

describe('round-7.2（minified bundle 实测）回归：R2 new X.constructor、R9 带标签 break', () => {
  // R2：new n.constructor(n.type, n)（React 事件系统复制事件对象）base 是变量 → 不是构造器捕获
  it('R2: new n.constructor(n.type, n) → 不报构造器捕获（base 非函数字面量）', () => {
    const res = scan(codeRequest({ code: 'function clone(n) { return new n.constructor(n.type, n) }' }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R2')).toBeUndefined()
    expect(res.report!.verdict).toBe('clean')
  })
  it('R2: new (async()=>{}).constructor(...) 函数字面量 base → 仍报 high（真捕获不丢）', () => {
    const res = scan(codeRequest({ code: "const f = new (async()=>{}).constructor('return process')" }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R2', 'high')).toBeDefined()
  })
  // R9：outer 标签 break 跳出 for(;;) 是出口信号（此前被 inInnerLoop 吞掉 → minified 误报 high）
  it('R9: outer 标签 break 跳出 for(;;) → 有出口，不报无出口循环', () => {
    const res = scan(codeRequest({ code: 'outer: for (;;) { for (let i = 0; i < 3; i++) { if (i === 1) break outer } }' }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R9')).toBeUndefined()
  })
  it('R9: outer 标签 break 跳出 while(true) → 有出口，不报', () => {
    const res = scan(codeRequest({ code: 'outer: while (true) { for (let i = 0; i < 3; i++) { if (i === 1) break outer } }' }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R9')).toBeUndefined()
  })
  it('R9: break inner 只跳出内层循环 → 外层 for(;;) 仍报（不过度放行）', () => {
    const res = scan(codeRequest({ code: 'for (;;) { inner: for (let i = 0; i < 3; i++) { if (i === 1) break inner } }' }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R9', 'high')).toBeDefined()
  })
  it('R9: 真 for(;;) 死循环仍报 high', () => {
    const res = scan(codeRequest({ code: 'for (;;) {}' }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R9', 'high')).toBeDefined()
  })
})

describe('P2-9：R7 占位符按段排除（真实 key 混 example 文本不再整段跳过）', () => {
  it('sk- 真实 key 与 example 文本同串 → 仍报 R7', () => {
    const code = `const k = 'sk-9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c example'`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R7', 'high')).toBeDefined()
  })

  it('纯占位符（your-key / xxx）→ 不报', () => {
    const code = `const k = 'your-key-here-please'`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R7')).toBeUndefined()
  })

  it('占位符与 key 重叠段（sk-xxx...）→ 排除', () => {
    // xxx 与 sk- 段重叠：命中段落在占位符内 → 不报（防示例误报）
    const code = `const k = 'sk-xxxxx'`
    const res = scan(codeRequest({ code }))
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R7')).toBeUndefined()
  })
})

describe('round-15：R1/R2 解码语料盲区修复（base64/hex 混淆的逃逸字符串不再漏报）', () => {
  it('R1: x.constructor(atob("cmV0dXJuIHByb2Nlc3M=")) → critical（此前零命中）', () => {
    // atob('cmV0dXJuIHByb2Nlc3M=') 解码 = "return process" —— 纯 base64 混淆的构造器链逃逸
    const res = scan(codeRequest({ code: `const x = {}; x.constructor(atob("cmV0dXJuIHByb2Nlc3M="))()` }))
    expect(res.ok).toBe(true)
    const f = findingOf(res.report!, 'R1', 'critical')
    expect(f).toBeDefined()
  })
  it('R2: new Function(Buffer.from(...,"base64")) → critical 升级（此前只报 high 不升级）', () => {
    // Buffer.from 解码出 "return process" —— new Function 参数含逃逸串应升级 critical
    // （tryDecodeLiteral 的解码语料面：直接传解码调用，与 R1 atob 用例对称）
    const res = scan(codeRequest({ code: `new Function(Buffer.from("cmV0dXJuIHByb2Nlc3M=", "base64"))` }))
    expect(res.ok).toBe(true)
    const f = findingOf(res.report!, 'R2', 'critical')
    expect(f).toBeDefined()
  })
  it('解码结果不含逃逸特征 → 不升级（false positive 防护）', () => {
    const res = scan(codeRequest({ code: `const x = {}; x.constructor(atob("aGVsbG8gd29ybGQ="))()` })) // "hello world"
    expect(res.ok).toBe(true)
    expect(findingOf(res.report!, 'R1')).toBeUndefined()
  })
})
