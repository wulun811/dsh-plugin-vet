/**
 * T2 进程内钩子包装器
 * P0-4 结构债拆分自 runtime-hooks.ts（patchModule：fs/child_process；patchNetworkModule：http/https/net/http2/tls。包装器：classify → 报警（栈归因）→ 原函数原样调用（alarm-only）；N7 确认破坏类操作在调用前抛错拦截，fail-open）
 */
import { DESTROY_OPS, WRITE_OPS, READ_OPS, PROBE_OPS, PROC_OPS, FS_LEDGER_OPS } from './runtime-ops.js'
import type { HookModule, HookConfig, HookAlarm } from './runtime-ops.js'
import type { LedgerFsEvent, LedgerNetEvent } from './exfil-ledger.js'
import { confirmBlock, BLOCK_FS_OPS, type BlockDecision } from './confirm-block.js'
import { incrementBlocked } from './stats.js'
import { buildReceipt, describeReceiptResult, supportsBlockedClaim } from '../domain/receipt.js'
import { nextOperationId, noteAttempt, noteForwarded, rememberReceipt, type AttemptToken } from './receipt-oracle.js'
import { isRootIndexing, isVetSelfIo, isStackTraceTampered, firstString, allStrings, isSensitivePath, isDshWebTempArtifact, isDshAtomicStagingPath, isDshRuntimeTempPath, isDshLockSiblingProbe, isSessionLogFile } from './runtime-denoise.js'
import { classifyOp } from './runtime-classify.js'
import { classifyNetworkOp, extractNetworkTarget, isTrackedNetHost, isLoopbackHost, isControlPlanePath, NET_OPS } from './runtime-net.js'
import { fsOpBytes, attachWriteCounter, attachCanaryScanner, attachReadCounter } from './runtime-count.js'
import { isOfficial, isOfficialTrusted, pluginFromStack } from './runtime-attrib.js'
import { brandVetHook, registerHookTarget } from './runtime-heartbeat.js'

/**
 * 包装一个模块对象上的操作（可对真实内置模块或测试假模块使用）。
 * 包装器：classify → 报警（栈归因）→ 原函数原样调用（alarm-only，不阻断）。
 * @returns 恢复原函数的 disposer。
 */
export function patchModule(
  mod: Record<string, unknown>,
  moduleName: HookModule,
  cfg: HookConfig,
  sink: (alarm: HookAlarm) => void,
  rootIndex: () => Map<string, string>,
  /** N3 台账观测通道（可选）：每个删/写/读/spawn 事件发一份 LedgerFsEvent；不传则零开销。 */
  observe?: (evt: LedgerFsEvent) => void,
): () => void {
  const original = new Map<string, unknown>()
  const allOps = [...DESTROY_OPS, ...WRITE_OPS, ...READ_OPS, ...PROC_OPS, ...PROBE_OPS]
  try {
    for (const opName of allOps) {
      const fn = mod[opName]
      if (typeof fn !== 'function') continue
      original.set(opName, fn)
      const wrapped = function (this: unknown, ...args: unknown[]): unknown {
      // R31：rootIndex 归因阶段自身的 fs 探测直通（断开敏感包名 alarm→归因→fs→alarm 无限递归）
      // P2-6：vet 自身已知 IO（patch 配置读写）同样直通，不产生自报警
      if (isRootIndexing() || isVetSelfIo()) {
        return (fn as (...a: unknown[]) => unknown).apply(this, args)
      }
      let alarm = classifyOp({ module: moduleName, op: opName, args }, cfg)
      const ledgerRelevant = observe !== undefined && FS_LEDGER_OPS.has(opName)
      // round-22：open/openSync 必须进入判定面——decideBlock 内按写标志判断是否破坏
      // （read 不拦）；此前不含 open → 族 2 SA2-5 分支（fd 面凭据破坏拦截）生产不可达。
      const blockRelevant = moduleName === 'fs'
        && (BLOCK_FS_OPS.has(opName) || opName === 'open' || opName === 'openSync')
        && confirmBlock.mode() === 'block'
      // C4（0.1.16 加固）：归因链被篡改（prepareStackTrace 替换 / stackTraceLimit<2）时栈文本不可信
      const stackTampered = isStackTraceTampered()
      let hint: string | undefined
      if (alarm !== null || ledgerRelevant || blockRelevant) {
        try {
          if (stackTampered) {
            hint = undefined // 归因不可信：不取栈，操作按归因污染处理
          } else {
            // P1-3：归因失败不能反噬原始调用——报警保留无主，操作照常执行
            hint = pluginFromStack(new Error().stack ?? undefined, rootIndex())
          }
        } catch {
          hint = undefined
        }
      }
      // C4：归因被篡改 + 敏感操作 → 独立 red 报警（主动隐藏归因本身就是攻击信号）
      if (stackTampered && (alarm !== null || blockRelevant)) {
        const t = firstString(args) ?? ''
        // round-16 review（S5）：拦截降级必须显式记录——stackTampered 时族 1（已确认插件
        // 的后续破坏）无法按插件身份判定（哨兵身份不匹配任何 f1Blocked 条目）→ 拦截静默
        // 降级。家族 2（凭据本体破坏）与 3/4 路径不受影响（凭据精确匹配不依赖归因）；
        // 在既有 C4 红警文案里点明降级面，用户不会误以为拦截仍全覆盖。
        sink({
          severity: 'red',
          kind: 'attribution-tampered',
          message: '栈归因被篡改（Error.prepareStackTrace/stackTraceLimit 被修改）——敏感操作无法归属，主动隐藏归因疑为攻击（C4）'
            + (blockRelevant && confirmBlock.mode() === 'block' ? '；N7 族 1 拦截（已确认插件的后续破坏）因归因不可用而降级（族 2 凭据本体破坏仍拦截）' : ''),
          target: t.slice(0, 120),
        })
      }
      // 五轮用户反馈降噪：DSH web 状态临时产物（UI 原子写 `.x.json.<pid>.<uuid>.tmpdir` 的
      // lstat/rmdir 清理）——宿主自身高频家务操作，栈里只有宿主帧 → 无归因 → 每次保存刷
      // red fs-destroy / yellow fs-probe。六轮扩展：fs-local writeFileAtomic 暂存目录
      // (`.<name>.<pid>.<uuid>.tmpdir`，~/.dsh 任意深度，settings.yaml 保存实测路径)同判。
      // 仅在「无归因 + 归因链未被篡改」时按宿主自身豁免；插件归因的同类操作照报
      // （碰宿主状态=信号），蜜罐/完整性金丝雀类不受此豁免。
      // 0.3.3（P7）：~/.dsh/sessions/** 下宿主会话存储的临时产物（*.tmp 随用随清）——
      // 只对侦察类（fs-probe）降噪：lstat/stat 探针无害；写/删同类路径（会话日志轮换
      // 等）不走此豁免，维持既有 fs-write/fs-destroy 语义（isSessionLogFile 已独立
      // 处理无主会话日志删除）。
      const opTarget = firstString(args) ?? '';
      // 0.3.5（P8，用户警报疲劳第七轮反馈）：无归因宿主家务再扩充两处——
      // ① ~/.dsh 下原子写协议锁兄弟（<file>.lock，withFileLock 陈旧锁 lstat，实测
      //    lstat(~/.dsh/.credentials.yaml.lock) 每次保存凭据刷一条无主 yellow）；
      // ② ~/.dsh/sessions 会话日志形状本体（0.1.19 只静默了无主删除侧，侦察侧补上——
      //    isSessionLogFile 形状 = 宿主会话存储自己的轮换探针；读内容仍是 fs-read 照报）。
      // 均仅限侦察类（fs-probe）：lstat/stat 探针无害；写/删同类路径不走此豁免。
      if (
        alarm !== null && hint === undefined && !stackTampered &&
        alarm.kind !== 'honeypot' && alarm.kind !== 'integrity' &&
        (isDshWebTempArtifact(opTarget) || isDshAtomicStagingPath(opTarget)
          || (alarm.kind === 'fs-probe' && (isDshRuntimeTempPath(opTarget) || isDshLockSiblingProbe(opTarget) || isSessionLogFile(opTarget))))
      ) {
        alarm = null
      }
      // 0.3.5（P8）：官方名归因的协议形状家务探针（Tier B，不再静默而是降级标记）。
      // 会话存储本尊（@deepseek-ai/dsh-session-persistence-jsonl）轮换时 lstat 自己的
      // session.jsonl.zstd.xxx 分片、@deepseek-ai/dsh-atomic-write 的 withFileLock 在写入方帧内
      // 探测自己的 <file>.lock 兄弟文件（0.2.0-rc.1 的写入方：dsh-credentials-local 存凭据、
      // dsh-config-editor 改写 profile package.json、dsh-app-boot 写 profile 兼容豁免；0.1.x 时代
      // 举例的 dsh-settings-file 已随该家族退场——设置持久化改为 dsh-storage-json 的 <uuid>.tmp，
      // 不走锁协议，dsh-atomic-write 本尊仍在）——栈里有插件帧，上方「无归因」豁免结构上够不到；
      // 而 sink 的官方全域抑制要求内容信任锚（SEC-1 isOfficialTrusted），首见验证/离线期锚内
      // 无名字 → 刷 yellow。
      // 此处按 SEC-1 保留的「名称级去噪」走廊处理：仅 fs-probe 一类（侦察）+ 仅两个协议形状
      // （~/.dsh 下 <file>.lock 锁兄弟 / ~/.dsh/sessions 会话日志形状）打标降级——由 sink
      // 降为 info 聚合观察（可见、可忽略、不计 alarmCount），不静默、不黄警；伪名 tarball
      // 最多让这两个形状的存在性探针降级为 info（内容仅 PID/元数据），触碰凭据本体、
      // 会话内容（fs-read）、写入/删除、蜜罐/金丝雀全部照报（不触及那些判定面）。
      let officialHousekeeping = false
      if (
        alarm !== null && hint !== undefined && !stackTampered &&
        alarm.kind === 'fs-probe' && isOfficial(hint) &&
        (isDshLockSiblingProbe(opTarget) || isSessionLogFile(opTarget))
      ) {
        officialHousekeeping = true
      }
      // N7 确认拦截：判定（族 1/2）在调用原函数之前执行——拦截 = 抛错（fail-open：异常 → 放行）
      // C4：归因被篡改时用哨兵身份（不匹配任何已知插件）参与族 2 凭据本体判定——
      // 故意隐藏归因的凭据破坏照样拦截；族 1（已确认插件的后续破坏）在归因不可用下降级（记录边界）
      // round-16（SEC-1）：官方豁免改内容信任锚——名称级 isOfficial 会让伪名 tarball
      // 的破坏类操作整个跳过 N7 拦截（身份判定被名字欺骗）。
      let block: BlockDecision | null = null
      const blockIdentity: string | undefined = stackTampered ? '__vet_attribution_tampered__' : hint
      // 0.5.2：进判定点先记一次 attempt，并拿回**这次判定专属**的 token。
      // 计数在这里起、在真正调原函数之前由 noteForwarded 置位——两者分开才叫 oracle
      // （见 receipt-oracle.ts；0.5.5 起因并发窗口改为 per-attempt）。
      let attempt: AttemptToken | undefined
      if (blockRelevant && blockIdentity !== undefined && (stackTampered || !isOfficialTrusted(blockIdentity))) {
        try {
          attempt = noteAttempt('fs_write')
          block = confirmBlock.decideBlock(blockIdentity, opName, args)
          // 族 3/4 覆写：用户显式 'block' 才拦（默认 alarm 只报警，零误拦护栏不变——
          // 仅破坏类操作面、仅该插件归因；appendFile 等可逆写即使升级也不拦）
          if (block === null && alarm !== null && (alarm.kind === 'persistence-write' || alarm.kind === 'install-write')) {
            const family = alarm.kind === 'persistence-write' ? 3 : 4
            if (confirmBlock.familyMode(family) === 'block') {
              block = { family, reason: alarm.message }
            }
          }
        } catch {
          block = null
        }
      }
      if (block !== null) {
        const target = firstString(args) ?? ''
        // 0.5.2：拦截话术只由回执支撑。applied 要求三条同时成立——决策是 deny、拦截点在真实
        // 边界之前、原调用计数未增加；缺一条就换说法，不许继续宣称「已拦截」。
        const receipt = buildReceipt({
          id: `n7-block:${blockIdentity ?? 'unknown'}:${target.slice(0, 60)}`,
          boundary: 'fs_write',
          attemptedAt: Date.now(),
          action: 'deny',
          beforeBoundary: true,
          // 该次判定的原调用计数（0 → 0 才是「没进来」）。没有 token 说明判定点没走到，
          // 那种情况下 operationId 一并缺席，buildReceipt 会落 unknown 而不是替我们猜。
          forwardedBefore: 0,
          forwardedAfter: attempt?.forwarded === true ? 1 : 0,
          ...(attempt !== undefined ? { operationId: nextOperationId(attempt) } : {}),
        })
        rememberReceipt(receipt)
        const claim = supportsBlockedClaim(receipt) ? '' : `（回执：${describeReceiptResult(receipt.result)}）`
        sink({
          severity: 'red',
          kind: 'n7-block',
          message: `vet 拦截（N7 族 ${block.family}）：${block.reason}${claim}`,
          target: target.slice(0, 120),
          pluginHint: hint,
        })
        // round-15 review：N7 钩子侧拦截此前不计入 stats.blockedCount（只由静态 deny 门禁
        // 的 internal-plugin 路径递增）——面板「拦截次数」对运行时拦截长期显示 0。
        incrementBlocked()
        throw new Error('vet 拦截（N7）：' + block.reason + '；如系误判请将 confirmBlock 降为 alarm 后重试')
      }
      // 0.3.9（审查修复）：报警先于原函数调用——sink 此前在 apply **之后**，破坏类命令带非零
      // 退出（execSync 必抛）时 ledger/sink/M1/N1 整段观测被跳过：实测
      // execSync('bash -c "payload; exit 3"') 命令真实执行却零报警。本文件头注释与
      // runtime-guard 的 dgram/fetch 侧都是「先报后调」，此处对齐。
      if (alarm !== null) sink({ ...alarm, pluginHint: hint, ...(officialHousekeeping ? { officialHousekeeping: true } : {}) })
      const target = firstString(args) ?? ''
      let result: unknown
      try {
        // 0.5.2：原调用真的要进来了——先置位，回执据此把「已拦截」判成 failed。
        if (attempt !== undefined) noteForwarded(attempt)
        result = (fn as (...a: unknown[]) => unknown).apply(this, args)
      } catch (error) {
        // 台账留痕：调用失败同样是观测事实（此前整段跳过）；无 result → 字节计 0
        if (observe !== undefined && !isRootIndexing() && !isVetSelfIo() && ledgerRelevant) {
          try {
            observe({
              plugin: hint,
              module: moduleName,
              op: opName,
              target,
              paths: allStrings(args),
              sensitive: isSensitivePath(target, cfg, 'read'),
              bytes: 0,
            })
          } catch {
            // 台账失败绝不改变原调用语义（异常原样上抛）
          }
        }
        throw error
      }
      if (observe !== undefined && !isRootIndexing() && !isVetSelfIo() && ledgerRelevant) {
        const evt: LedgerFsEvent = {
          plugin: hint,
          module: moduleName,
          op: opName,
          target,
          paths: allStrings(args),
          sensitive: isSensitivePath(target, cfg, 'read'),
          bytes: fsOpBytes(opName, args, result),
        }
        // 流操作：字节走流计数器（同一流对象上挂 chunk 计数，身份不变）
        if (typeof result === 'object' && result !== null) {
          if (opName === 'createReadStream') {
            attachReadCounter(result as { on?: unknown }, (bytes) => observe({ ...evt, bytes }))
          } else if (opName === 'createWriteStream') {
            attachWriteCounter(result as { write?: unknown; end?: unknown }, (bytes) => observe({ ...evt, bytes }))
          } else {
            observe(evt)
          }
        } else {
          observe(evt)
        }
      }
      return result
    }
      mod[opName] = wrapped
      brandVetHook(wrapped)
      registerHookTarget(moduleName, mod, [opName])
    }
  } catch (error) {
    // round-16 review（S3）：mid-loop 抛错（冻结模块/只读属性/Proxy 拒绝等）→ 已包装的
    // 操作必须回滚再抛——否则部分包装残留且调用方拿不到 disposer（installT2 装配失败
    // 路径无法清理，热重载后旧包装永久叠加）。
    for (const [opName, fn] of original) {
      try {
        mod[opName] = fn
      } catch {
        // 回滚失败（原属性本身不可写）——无害：该属性从未被改成功
      }
    }
    throw error
  }
  return () => {
    for (const [opName, fn] of original) mod[opName] = fn
  }
}
/**
 * 包装网络模块（独立于 patchModule，因为网络模块的操作名和参数形态与 fs 完全不同）。
 */

/**
 * 直接调用方是不是 Node 自己的 http/https/tls 内部（round-26）。
 *
 * 为什么要问：`http.request` 内部会调用模块导出的 `net.createConnection`，两层包装各报
 * 一次 —— 一次 4096B 的 POST 在台账里记成 8286B（body + 整条 wire），面板上出现两条
 * target 不同的 net-egress（`host/path` 与 `host/`）。判定只看**最靠近的几帧**：
 * 插件在 http 回调里再开 socket 时，最近的是插件自己的帧，不会被误吞。
 * 认不出来（栈缺失/形态变化）就照旧观测——宁可重复，不可漏。
 */
function isInternalHttpTlsFrame(stack: string | undefined): boolean {
  if (stack === undefined) return false
  const frames = stack.split('\n').slice(1, 4)
  return frames.some(f => /node:internal\/(?:_http_agent|_http_client|_http_server|http2|tls)/.test(f))
}

export function patchNetworkModule(
  mod: Record<string, unknown>,
  moduleName: string,
  cfg: HookConfig,
  sink: (alarm: HookAlarm) => void,
  rootIndex: () => Map<string, string>,
  /** N3 台账观测通道（可选）：对非白名单主机包装 write/end 按 chunk 上报字节；不传则零开销。 */
  observe?: (evt: LedgerNetEvent) => void,
  /** N4 金丝雀扫描（可选）：出站 URL（一次/请求）与 body 文本（按 chunk）回调；不传则零开销。 */
  canaryScan?: (hint: string | undefined, text: string, where: 'url' | 'body') => void,
): () => void {
  const original = new Map<string, unknown>()
  try {
    for (const opName of NET_OPS) {
      const fn = mod[opName]
      if (typeof fn !== 'function') continue
      original.set(opName, fn)
      const wrapped = function (this: unknown, ...args: unknown[]): unknown {
      if (isRootIndexing() || isVetSelfIo()) {
        return (fn as (...a: unknown[]) => unknown).apply(this, args)
      }
      const alarm = classifyNetworkOp(moduleName, opName, args, cfg)
      // C4：归因链被篡改 → 网络归因同样不可信（置空归因，操作照报）
      const stackTampered = isStackTraceTampered()
      let hint: string | undefined
      let stackText: string | undefined
      if (alarm !== null || observe !== undefined || canaryScan !== undefined || cfg.observeLoopback === true) {
        try { if (!stackTampered) { stackText = new Error().stack ?? undefined; hint = pluginFromStack(stackText, rootIndex()) } } catch {}
      }
      // round-26（双重计量）：http/https/tls 内部的 net 调用交给外层包装——同一请求只观测一次
      if (moduleName === 'net' && isInternalHttpTlsFrame(stackText)) {
        return (fn as (...a: unknown[]) => unknown).apply(this, args)
      }
      if (stackTampered && alarm !== null) {
        sink({
          severity: 'red',
          kind: 'attribution-tampered',
          message: '栈归因被篡改（Error.prepareStackTrace/stackTraceLimit 被修改）——网络操作无法归属，主动隐藏归因疑为攻击（C4）',
          target: (firstString(args) ?? '').slice(0, 120),
        })
      }
      // 0.3.9（审查修复）：网络报警与回环观测先于原函数调用——连接失败（ECONNREFUSED/
      // DNS 失败）是常见形态，此前 apply 抛错即整段跳过（与 fs 面同源缺陷；dgram/fetch 侧
      // 本就先报后调）。下面需要 result 的台账/金丝雀挂载仍留在调用之后。
      if (alarm !== null) {
        // round-16（SEC-1）：内容信任锚（同 fs 面抑制判据）；回环观测走廊
        // 保留名称级 isOfficial——纯展示观测，不构成防线盲区。
        if (hint === undefined || !isOfficialTrusted(hint)) {
          sink({ ...alarm, pluginHint: hint })
        }
      }
      // round-13（Phase 3）：本地 API 回环观测——observeLoopback=true、命中 DSH 控制面路径、
      // 归因第三方插件（非官方/非无主）→ yellow 观测（alarm-only；观测不是修复，RPC 认证需 dsh 侧）
      // round-16（SEC-1）：本条保留名称级 isOfficial（纯展示走廊，不构成防线盲区）。
      if (cfg.observeLoopback === true && hint !== undefined && !isOfficial(hint)) {
        const lp = extractNetworkTarget(args)
        if (lp !== null && isLoopbackHost(lp.hostname) && isControlPlanePath(lp.path)) {
          const lpTarget = lp.hostname + (lp.port !== undefined ? ':' + lp.port : '') + lp.path
          sink({
            severity: 'yellow',
            kind: 'loopback-control',
            message: '插件访问本地 DSH 控制面：' + lpTarget + '（回环观测，observeLoopback——无认证 RPC 面，P15/P17 形态）',
            target: lpTarget.slice(0, 120),
            pluginHint: hint,
          })
        }
      }
      // 0.5.38：工厂 connect/createConnection 内部会调 Socket.prototype.connect——深度计数
      // 让原型层挂钩（new net.Socket 直连形态）在这期间静默（工厂已按模块口径报过，不双报）。
      const isFactoryConnect = opName === 'connect' || opName === 'createConnection'
      let result: unknown
      if (isFactoryConnect) netFactoryCallDepth++
      try {
        result = (fn as (...a: unknown[]) => unknown).apply(this, args)
      } finally {
        if (isFactoryConnect) netFactoryCallDepth--
      }
      if (observe !== undefined && !isRootIndexing() && !isVetSelfIo()) {
        const target = extractNetworkTarget(args)
        if (target !== null && isTrackedNetHost(target.hostname, cfg)) {
          const base: LedgerNetEvent = { plugin: hint, module: moduleName, op: opName, hostname: target.hostname, bytes: 0 }
          const res = result as { write?: unknown } | null | undefined
          if (typeof res === 'object' && res !== null && typeof res.write === 'function') {
            // 请求对象上的 write/end 是全量可见的（TLS 加密前，应用层数据）；按 chunk 上报
            attachWriteCounter(res, (bytes) => observe({ ...base, bytes }))
          } else {
            observe(base)
          }
        }
      }
      if (canaryScan !== undefined && !isRootIndexing() && !isVetSelfIo()) {
        const t = extractNetworkTarget(args)
        if (t !== null) {
          const urlText = typeof args[0] === 'string' ? args[0] : t.hostname + t.path
          canaryScan(hint, urlText, 'url')
          if (isTrackedNetHost(t.hostname, cfg)) {
            const res = result as { write?: unknown } | null | undefined
            if (typeof res === 'object' && res !== null && typeof res.write === 'function') {
              attachCanaryScanner(res, (text) => canaryScan(hint, text, 'body'))
            }
          }
        }
      }
      return result
    }
    mod[opName] = wrapped
    brandVetHook(wrapped)
    registerHookTarget(moduleName, mod, [opName])
  }
  } catch (error) {
    // round-16 review（S3）：mid-loop 抛错（冻结模块等）→ 已包装操作回滚再抛
    // （与 patchModule 同纪律：装配失败不允许残留半包装状态）。
    for (const [opName, fn] of original) {
      try {
        mod[opName] = fn
      } catch {
        // 回滚失败（原属性本身不可写）——无害：该属性从未被改成功
      }
    }
    throw error
  }
  return () => {
    for (const [opName, fn] of original) mod[opName] = fn
  }
}

/**
 * `new net.Socket()` 旁路（round-26）：`new Socket(); s.connect(port, host); s.write(secret)`
 * 完全不经过 `net.connect/createConnection`，此前零报警、N3 零字节、N4 金丝雀零命中。
 * 在 `net.Socket.prototype.write` 上挂一次：第一次写时按 `remoteAddress/remotePort`
 * 补一条 net-egress 观测，并把字节/内容接进台账与金丝雀。
 *
 * 不重复计量：http 请求的 socket 带 `_httpMessage`（外层 http 包装已在计数），
 * 走 `net.connect()` 的 socket 已被模块包装挂上自有 write（自有属性遮蔽本原型方法）。
 */
const SOCKET_WRITE_HOOKED = Symbol('vet.net.socket.write')
const SOCKET_SEEN = Symbol('vet.net.socket.seen')
const SOCKET_TARGET = Symbol('vet.net.socket.target')
/** 工厂 connect/createConnection 调用中（netFactoryCallDepth>0）的 Socket.prototype.connect
 * 不重复报警——工厂包装已按模块口径报过一次（0.5.38）。 */
let netFactoryCallDepth = 0
export function patchNetSocketPrototype(
  mod: Record<string, unknown>,
  cfg: HookConfig,
  sink: (alarm: HookAlarm) => void,
  rootIndex: () => Map<string, string>,
  observe?: (evt: LedgerNetEvent) => void,
  canaryScan?: (hint: string | undefined, text: string, where: 'url' | 'body') => void,
): () => void {
  type SymRecord = Record<symbol, unknown>
  const proto = (mod.Socket as { prototype?: SymRecord & { write?: unknown; connect?: unknown; end?: unknown } } | undefined)?.prototype
  if (proto === undefined || typeof proto.write !== 'function') return () => {}
  if (proto[SOCKET_WRITE_HOOKED] === true) return () => {}
  proto[SOCKET_WRITE_HOOKED] = true
  const originalWrite = proto.write as (...a: unknown[]) => unknown
  const originalConnect = typeof proto.connect === 'function' ? proto.connect as (...a: unknown[]) => unknown : undefined
  const originalEnd = typeof proto.end === 'function' ? proto.end as (...a: unknown[]) => unknown : undefined
  type SocketLike = { _httpMessage?: unknown; remoteAddress?: unknown; remotePort?: unknown } & SymRecord
  const reportOnce = (socket: SocketLike, host: string, port: number | undefined): string | undefined => {
    socket[SOCKET_SEEN] = true
    const hint = pluginFromStack(new Error().stack ?? undefined, rootIndex())
    const target = port !== undefined ? `${host}:${port}` : host
    const alarm = classifyNetworkOp('net', 'connect', [{ host, port }], cfg)
    if (alarm !== null && (hint === undefined || !isOfficialTrusted(hint))) {
      sink({ ...alarm, message: alarm.message + '（new net.Socket 形态）', pluginHint: hint })
    }
    if (observe !== undefined && isTrackedNetHost(host, cfg)) observe({ plugin: hint, module: 'net', op: 'write', hostname: host, bytes: 0 })
    if (canaryScan !== undefined) canaryScan(hint, target, 'url')
    return hint
  }
  // 0.5.38：主机解析——remoteAddress（连接就绪后）优先，connect 实参存档兜底（未就绪首写）。
  const resolveSocketHost = (socket: SocketLike): { host: string; port: number | undefined } => {
    const ra = typeof socket.remoteAddress === 'string' ? socket.remoteAddress : ''
    const rp = typeof socket.remotePort === 'number' ? socket.remotePort : undefined
    const t = socket[SOCKET_TARGET] as { hostname: string; port?: number } | undefined
    return { host: ra !== '' ? ra : (t?.hostname ?? ''), port: rp ?? t?.port }
  }
  const bodyCanary = (hint: string | undefined, chunk: unknown): void => {
    if (canaryScan === undefined) return
    let text = ''
    if (typeof chunk === 'string') text = chunk
    else if (chunk instanceof Uint8Array) text = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('utf8')
    if (text !== '') canaryScan(hint, text.slice(0, 65536), 'body')
  }
  proto.write = function (this: unknown, chunk: unknown, ...rest: unknown[]): unknown {
    const socket = this as SocketLike
    try {
      if (!isRootIndexing() && !isVetSelfIo() && socket !== null && typeof socket === 'object'
        && socket._httpMessage === undefined && socket[SOCKET_SEEN] !== true) {
        // 0.5.38：主机取不到（connect 未就绪、remoteAddress 未填充）时**不烧 one-shot**——
        // 旧实现先置 SOCKET_SEEN 再判空首写，常见 write-before-callback 形态把整条观测关掉。
        const { host, port } = resolveSocketHost(socket)
        if (host !== '') {
          const hint = reportOnce(socket, host, port)
          bodyCanary(hint, chunk)
        }
      }
    } catch {
      // 观测失败绝不影响真实写入
    }
    return originalWrite.apply(this, [chunk, ...rest])
  }
  // 0.5.38：connect 本身挂钩——只连不写（含仅 end 收尾）此前完全静默（round-26 只修了 write 面）。
  if (originalConnect !== undefined) {
    proto.connect = function (this: unknown, ...args: unknown[]): unknown {
      const socket = this as SocketLike
      try {
        if (socket !== null && typeof socket === 'object') {
          const t = extractNetworkTarget(args)
          if (t !== null) socket[SOCKET_TARGET] = { hostname: t.hostname, port: t.port }
          if (!isRootIndexing() && !isVetSelfIo() && socket._httpMessage === undefined && socket[SOCKET_SEEN] !== true) {
            if (netFactoryCallDepth > 0) {
              socket[SOCKET_SEEN] = true // 工厂路径已报，原型层只存档目标
            } else if (t !== null) {
              reportOnce(socket, t.hostname, t.port)
            }
          }
        }
      } catch {
        // 观测失败绝不影响真实连接
      }
      return originalConnect.apply(this, args)
    }
  }
  // 0.5.38：end(chunk) 发送形态——未见过的 socket 用 end 直发数据同样补报一次（body 进金丝雀）。
  if (originalEnd !== undefined) {
    proto.end = function (this: unknown, chunk: unknown, ...rest: unknown[]): unknown {
      const socket = this as SocketLike
      try {
        if (!isRootIndexing() && !isVetSelfIo() && socket !== null && typeof socket === 'object'
          && socket._httpMessage === undefined && socket[SOCKET_SEEN] !== true) {
          const { host, port } = resolveSocketHost(socket)
          if (host !== '') {
            const hint = reportOnce(socket, host, port)
            bodyCanary(hint, chunk)
          }
        }
      } catch {
        // 观测失败绝不影响真实发送
      }
      return originalEnd.apply(this, [chunk, ...rest])
    }
  }
  return () => {
    proto.write = originalWrite
    if (originalConnect !== undefined) proto.connect = originalConnect
    if (originalEnd !== undefined) proto.end = originalEnd
    delete proto[SOCKET_WRITE_HOOKED]
  }
}
