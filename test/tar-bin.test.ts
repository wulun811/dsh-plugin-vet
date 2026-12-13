import { describe, expect, it } from 'vitest'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { tarBin } from '../lib/guards/tar-bin.js'

describe('tar 可执行文件选择（Git Bash GNU tar 盘符坑）', () => {
  it('win32 有系统 bsdtar 时优先；其他情况走 PATH', () => {
    if (process.platform === 'win32') {
      const root = process.env.SystemRoot ?? process.env.windir ?? 'C:\\Windows'
      const systemTar = join(root, 'System32', 'tar.exe')
      if (existsSync(systemTar)) expect(tarBin().toLowerCase()).toBe(systemTar.toLowerCase())
      else expect(tarBin()).toBe('tar')
    } else {
      expect(tarBin()).toBe('tar')
    }
  })
})
