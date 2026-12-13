import { existsSync } from 'node:fs'
import { join } from 'node:path'

let cached: string | undefined

/**
 * tar 可执行文件：win32 优先系统 bsdtar（System32\tar.exe）。
 *
 * Git Bash 的 GNU tar 会把 `C:\...` 当成远程主机（`Cannot connect to C: resolve failed`），
 * registry 对账的 `-tvzf` / `-xzf` 参数都是盘符绝对路径，走 PATH 会整体失败。Windows 10
 * 1803+ 自带 bsdtar，语义与 `windows-latest` CI 一致；缺失时才退回 PATH 的 `tar`。
 */
export function tarBin(): string {
  if (cached !== undefined) return cached
  if (process.platform === 'win32') {
    const root = process.env.SystemRoot ?? process.env.windir ?? 'C:\\Windows'
    const systemTar = join(root, 'System32', 'tar.exe')
    if (existsSync(systemTar)) {
      cached = systemTar
      return cached
    }
  }
  cached = 'tar'
  return cached
}
