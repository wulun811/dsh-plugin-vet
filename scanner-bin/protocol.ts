/**
 * Scanner wire protocol (shared by client and scanner-bin).
 * @module dsh-plugin-vet/scanner-protocol
 */

export type Language = 'js' | 'ts'
export type Runtime = 'host' | 'sandbox'
export type Severity = 'critical' | 'high' | 'medium' | 'info'
export type Confidence = 'certain' | 'likely' | 'heuristic'
export type Verdict = 'critical' | 'suspicious' | 'clean'

export interface ScanRequest {
  kind: 'code' | 'files'
  language?: Language
  runtime?: Runtime
  code?: string
  files?: string[]
  rules?: Record<string, boolean>
  /** 扫描目标身份：'plugin'（DSH 插件包，严格逃逸判定，默认）| 'generic'（通用代码审计，R3 降级为能力触达面 info）。 */
  targetKind?: 'plugin' | 'generic'
  /** 官方目录成员包（宿主按官方全集判定，0.3.13/static-v26；0.5.37/static-v36 起不看文件类别）：
   * 全包 critical/high 折为 info（加「…（官方包降噪）」前缀，位置说明为产物类别或「官方包」）；
   * 缺省 false = 第三方语义（只给产物加类别标注，不动 severity/verdict）。身份核验仍由哈希
   * 基线 + registry 对账负责——本字段只做规则面降噪，不参与信任判定。 */
  officialFamily?: boolean
  /** 官方降噪范围（0.5.38/static-v37；0.5.40/static-v38 起与身份解耦：官方包 match 仍是 plugin，
   * 信任只由本字段与 officialFamily 表达）：'full'（缺省）= 全包折档；
   * 'artifacts' = 只折产物文件（artifactKind 命中）的 critical/high，随包源码维持严格判定——
   * 宿主对 first-seen（只有自身哈希、尚无注册表背书）用此档：官方升级噪音仍消，但源码里的
   * 逃逸形态仍是唯一能在首见窗口暴露伪造官方名包的确定性信号（round-16 决策 1）。 */
  officialFoldScope?: 'full' | 'artifacts'
  /** 扫描基础（接入 dsh.so 静态注册站）：'npm' = registry tarball 真实发布物（入口/patch 声明对照发布物有效）；
   * 'git' = 仅源码仓（通常不提交 lib/ 等构建产物），此时 R12 入口/patch 缺失降 info 不误报。缺省按 npm 语义。 */
  scanBasis?: 'git' | 'npm'
  /** 宿主正在运行的 DSH 版本（0.5.24）：R12 用它判「engines.dsh / dsh peer 会不会拒绝这个包」。
   * 缺省 = 宿主没探到版本 → 只做形态检查，不做版本对照（fail-open，不谎报会被拒绝）。 */
  dshVersion?: string
  /** 扫描面扩展（undefined = 全开；dsh.so 等消费方可按需关闭）：
   * configFiles: 包根 cordis.yml、cordis.patch.yml、*.patch.yml 纳入扫描面 → R17 !!js 配置检测；
   * instructionFiles: AGENTS.md/CLAUDE.md 与 skills 目录、*.skill 目录下的 SKILL.md 纳入扫描面 → R18 指令/技能注入检测。
   * 两档默认开启但产出以 info 观测为主（见 R17/R18 severity 设计），要绝对静默可用 rules 开关逐规则关。 */
  surface?: { configFiles?: boolean; instructionFiles?: boolean }
  /** OSV 已知漏洞核对（npm 生态）：仅 files 模式且存在 package.json 时生效；严格 opt-in（=== true）。 */
  osv?: boolean
  /** 宿主侧计划超时（P2-1 对齐）：engine 以此收敛扫描预算（budget=min(files×2s, timeout-余量)），
   * 保证 R8-skip 先于宿主 kill 触发（否则 15+/31+ 文件包被 kill 报 scan-fail，优雅降级不可达）。 */
  timeoutMs?: number
  /** P1：传递依赖 OSV 核对（opt-in，默认 false）：调用 upstream-radar CLI 扫描传递依赖树。 */
  transitiveDeps?: boolean
  /** C3（0.1.16 加固）：缓存目录由宿主 vet 决定并注入（宿主侧模块加载时快照 env，进程内插件改 env 无效）；
   * 缺省走 scanner-bin 本地回退（测试直调引擎场景）。 */
  cacheDir?: string
  /** C3（0.1.16 加固）：缓存 key 混淆随机数——宿主进程内生成、仅经 stdin 传给 scanner 子进程，
   * 同进程插件无法预写伪造缓存条目（deny 门禁反缓存投毒）。 */
  cacheNonce?: string
}

export interface Finding {
  rule: string
  severity: Severity
  message: string
  evidence: string
  file?: string
  line?: number
  confidence: Confidence
  /** N2（round-9.1）：经解码还原的命中——原表达式在 AST 的位置保留在 message/evidence，此字段记解码方式。 */
  decodedFrom?: 'base64' | 'hex' | 'charCode' | 'concat' | 'template'
}

/** N2：静态可求值的解码字面量（解码结果喂回 R13/R7/R11 匹配语料）。 */
export interface DecodedLiteral {
  text: string
  method: 'base64' | 'hex' | 'charCode' | 'concat' | 'template'
  /** 原表达式所在行（审计溯源）。 */
  line: number
  file?: string
}

/** N1 静态能力清单（声明侧）：不是判定，只是"代码引用了什么"的结构化事实；
 * scanner-bin 产出 findings 的同时产出能力清单；T2 运行时观测与它做差分——
 * "观测到但清单没声明"即隐藏能力。提取策略：宁可多列（宽松），不误报。 */
export interface CapabilityManifest {
  /** 代码中出现的网络主机（字符串字面量里解析出的 http/https/ws 目标）。 */
  hosts: string[]
  /** 代码中出现的文件路径/敏感段（fs 调用实参 + 形似路径的字面量）。 */
  fsPaths: string[]
  /** 代码中出现的子进程命令名（child_process 实参 + shell/下载命令词）。 */
  spawnCmds: string[]
  /** 第三方 require/import 的包名（能力未知 → 保守声明：imports 非空即视为可能具备任何能力）。 */
  imports: string[]
  /** 是否引用 http/https/net/fetch/dgram 等网络能力。 */
  hasNetwork: boolean
  /** 是否引用 eval/Function/child_process 等动态执行能力。 */
  hasExec: boolean
  /** C2（0.1.16 加固）：是否含内建危险模块的 ESM 具名/命名空间导入（Node 互操作快照，T2 钩子盲区）。 */
  esmNamedBuiltins?: boolean
  /** 0.5.3（static-v27）：上面那个布尔命中的**具体内建模块**（去重，上限 16）。
   * 布尔只说「有盲区」，说不出「哪个面有盲区」——覆盖面归因需要模块名，才能把
   * `child_process` 的具名导入算到 runtime_spawn，而不是三个面一律标 partial。
   * 旧缓存/旧扫描器没有此字段 → 消费方按「知道有盲区、不知道是哪几个」降级处置。 */
  esmNamedBuiltinModules?: string[]
  /** P0-2（round-11，0.1.21）：代码引用但 package.json 未声明的"幽灵依赖"（靠传递依赖提升侥幸可解析，
   * 升级即可能断供/换源）。仅 files 模式 + 存在可读 package.json 时产出（R16 门控）；
   * @deepseek-ai/* 宿主信任边界不列。 */
  ghostDeps?: string[]
  /** P0-2（round-11，0.1.21）：package.json 声明但 node_modules 缺失的"僵尸依赖"（陈旧/伪造声明）；
   * 仅本地能定位到 node_modules 时才能判定（无 node_modules 则不设此字段）。 */
  zombieDeps?: string[]
  /** C4（0.3.8，DSH 0.1.5 同步——官方首发平台二进制包 node-addon-system）：包内含预编译原生/
   * 二进制模块（.node/.dll/.dylib/.so/.exe/.wasm/.ocx 扩展名，或已入面文件的 ELF/PE/Mach-O 魔数）。
   * 判定纪律：纯**文件面证据**（扩展名 + 头部魔数），不静态可审——第三方插件夹带预编译二进制
   * 是经典恶意手法（native 代码绕过一切 JS 规则面），故进能力清单/营养标签/升级差分。 */
  hasNativeBinary: boolean
  /** C4：命中的原生二进制文件名（basename，去重，上限 10）——标签/差分展示用。 */
  nativeBinaries?: string[]
}

export interface ScanReport {
  /** 随 ENGINE_VERSION 递增（round-15，0.3.2 起 static-v17——R20 新增 + capability 提取行为变化；
   * round-16，0.3.3 起 static-v18——R20/R11/R9 绑定与语料门控、N2 解码扩容、大小写/扩展名面；
   * round-17 起 static-v19——R16 幽灵依赖改子路径前缀解析（父包已声明的子路径导入不再误报）；
   * round-22 起 static-v20——R1/R2 逃逸正则扩形态（括号/前缀元素访问）+ R1 别名遮蔽修复（误判
   * critical 面收窄）、R3 前缀元素访问与解构成员形态补漏（critical 面扩大）、R7 sk-proj-/github_pat_
   * 补漏、R2 顶级 require 判定收紧到真·模块顶层、capability require() 空参崩溃修复 + node: 前缀
   * 能力归一（hasNetwork/hasExec 不再漏记）；
   * 0.3.8 起 static-v21——C4 原生二进制感知：能力清单新增 hasNativeBinary/nativeBinaries
   * （.node/.dll/.dylib/.so/.exe/.wasm/.ocx/.sys 扩展名 + ELF/PE/Mach-O/wasm 魔数复核；
   * 计数不解析不入 sourceCount）——输出形状变化，引擎版本递增使旧缓存失效。
   * 0.3.9 起 static-v22（审查修复批次）——① 预算耗尽的部分结果不再写缓存（此前 deadline
   * 跳过的尾部文件会把假 clean 永久固化）；② 单文件异常不再丢整包（元 finding R8-rule-error）；
   * ③ stringyValue/numberyValue 环检测 + 深度帽（自引用初始化器此前 RangeError → 整包 ok:false）；
   * ④ isExtensionlessJs 补 stat 守卫（无扩展名 FIFO 永久挂起）与 extOf 基名化（带点目录段下
   * 无扩展名入口判定的死代码）；⑤ R9 isRedosPattern 改线性配对 + 工作预算；⑥ 循环外
   * package.json 读取改限量（大 manifest 不再绕开 8MB 预检）。规则行为与扫描面均变化。
   * 0.3.10 起 static-v23（R13 误报治理，OSS 注册表 64 例反馈）——① 端点形状：整字面量
   * 必须整体形如 host/IP/URL，散文/标签/说明串不再命中；② Tor 只认合法 label（v2 16 /
   * v3 56 base32），action.onion 类垃圾不再命中；③ 守卫/拒绝名单语境（=== 比较操作数、
   * new Set().has 消费、Object.freeze 表、容器绑定名守卫语义）与测试/CI 文件降 info；
   * 0.3.11 起 static-v24（R3 dev/ops 脚本中间态，OSS 注册站 329 样本反馈）——根级
   * dev/ops 脚本（check-*、dev-*、docker-*、*-install 等明确动词名）里的 process.exit/reallyExit
   * 从 critical 降为 high（仍在 verdict/评分内，不再推最高档）+ message 前缀标记 dev-script；
   * getBuiltinModule/mainModule/module 与运行时文件名（transport/cli/desktop/start-*）、
   * scripts/ 目录（0.3.9 立场）均不参与。R3 判定语义变化，旧缓存作废。
   * 0.3.12 起 static-v25（审查修正）：根级判定改为**相对包根**（package.json 所在目录平铺、
   * 深度 1）——首发版深度无关 basename 匹配会把 scripts/、lib/ 等嵌套运行时文件一并降档，
   * 与「scripts/ 是产品代码、运行时文件名不参与」的立场矛盾；现仅包根平铺的明确 dev/ops
   * 动词脚本降档，无 package.json 上下文保守不降。R3 判定语义变化，旧缓存作废。
   * 0.3.13 起 static-v26（DSH 0.1.7-rc.1 同步）：① R12 支持 dsh.bundle.patch 的有序数组形态
   * （rc.2 只支持字符串）并对非法形态报 high；② 新增 request.officialFamily——官方目录成员包
   * 的**非授权源码产物**（构建输出 lib/dist/build/out 等路径、压缩/打包文件、.d.ts 声明）里的
   * critical/high 折为 info 并加「构建产物/压缩产物/类型声明」前缀，第三方包只标注不降档
   * （身份核验仍由哈希基线 + registry 对账负责，本降噪不改判定权属）。输出形状变化，旧缓存作废。
   * 0.5.3 起 static-v27：capabilities 增 esmNamedBuiltinModules（C2 盲区精确到模块）——只加字段、
   * 不改任何规则判定；旧缓存因缺该字段会被降级消费（覆盖面标「不知哪几个面」而非静默当无盲区），
   * 故仍递增引擎版本，让已缓存报告重扫一次拿到精确值。
   * 0.5.24 起 static-v28（DSH 0.2.2 适配）：① R12 新增 DSH 需求闸门——`engines.dsh` / dsh peer
   * 的形态非法（DSH 直接抛错或判为不满足）与「不接纳本机 DSH 版本」（宿主经 request.dshVersion
   * 传入，判定按 DSH 自己的 includePrerelease 语义）都报 high；② 「测试/CI 文件」的路径降级
   * 让位给包声明的入口（main/module/exports/bin 落在 test/ 里的就是产品代码）。判定变化，
   * 旧缓存作废。
   * 0.5.25（同一次适配的补充）：需求闸门支持部分版本范围（`>=0.2` / `<0.3` / `0.3`）——真实第三方
   * 插件就写这种形式，此前"判不了 → 不报"，现在按 semver 的 includePrerelease 编译结果判定。
   * 判定范围扩大，旧缓存作废。
   * 0.5.26（发布前自查修正）：① 部分版本 caret（`^1.2`）按 major 锁边界（此前误用 x-range 的
   * minor 边界，`1.9.3` 被谎报为「不接纳」）；② `engines.dsh` 存在时不再检查 peerDependencies
   * （DSH 的实现里它根本不读 peer）；③ `engines`/`peerDependencies` 非对象、peer 范围为空/
   * dist-tag/逗号分隔等「能确证非法」的形态补报 high。判定变化，旧缓存作废。
   * 0.5.27（再压一轮）：① x-range（`0.2.x`/`1.2.x`）与 `~>` 进入求值——此前对「按上一版
   * 发布」的常见写法静默；② 任一 OR 组能确证非法时整段判为不满足（DSH 解析整个 range，
   * `>=0.2 || workspace:^` 是 false，此前在第一组 true 时提前放行）。判定变化，旧缓存作废。
   * 0.5.29：R3 认 `process.kill(target, 0)` 为存活探测（info）——0 号信号不投递，此前与
   * SIGKILL 同判 high，DSH 的 plugin-manager / atomic-write / subprocess-local 都这么写。
   * 0.5.40（issue #6）：R3 把 process.on/once('disconnect', ...) 与信号回调同判优雅退出；
   * 注册了 disconnect 处理器的文件里 process.send/disconnect 降为子进程 IPC 能力面。
   * 判定变化，旧缓存作废。 */
  engine: 'static-v38'
  sourceCount: number
  findings: Finding[]
  staticScore: number
  verdict: Verdict
  /** N1：文件模式扫描的静态能力清单（code 模式无插件身份，不产出）。 */
  capabilities?: CapabilityManifest
  /** 0.5.4：OSV 相位的自述统计（仅 scanWithOsv 的异步路径产出，不进缓存，故不涉及引擎版本）。 */
  osv?: OsvOutcome
}

/**
 * 0.5.4：OSV 相位的自述统计。
 *
 * 以前宿主只能从「请求里 osv=true」推出 intel_osv，而那条推理只能到「问了」为止——引擎对
 * 网络失败静默降级，报告里没有「发出去几条、回来几条」，于是覆盖面只能写 partial。这里补上
 * 的只有事实，没有判断：宿主拿它算 `answered === attempted`。
 *
 * 计数**可推导的不重复存**：失败条数 = attempted - answered，未发出条数 = targets - attempted。
 * 存两份就会有不一致的一天，而不一致时哪个是真的没人知道。
 *
 * 不进缓存：缓存只存静态报告（`scan()` 的产物），本字段只由 `scanWithOsv()` 在异步路径追加，
 * 所以加它不需要递增 ENGINE_VERSION（旧缓存里本来就没有、也不该有这一格）。
 */
export interface OsvOutcome {
  /**
   * ran：查完了（targets 可以是 0——那时是「没有可查的」，不是「没查」）；
   * overran：相位被总预算掐断——下面的计数是**断点前**的事实，不是结论；
   * skipped：宿主余量不足，整段没跑——此时三个计数为 0 没有含义，别读成「没东西可查」。
   */
  phase: 'ran' | 'overran' | 'skipped'
  /** 有资格查询的目标数（插件自身 + 精确版本的直接依赖；直接依赖受 8 个上限约束）。 */
  targets: number
  /** 真正发起的查询数（连接失败也算发起过——问没问与答没答是两件事）。 */
  attempted: number
  /** 拿到应答的查询数（「应答是 0 条漏洞」也算应答）。 */
  answered: number
}

export interface ScanResponse {
  ok: boolean
  error?: string
  report?: ScanReport
}

/** 规则/引擎实现变更必须递增此版本——cache key 与缓存有效性校验都依赖它（round-6：R1 new 形态、R9 ReDoS 判定变更后未递增导致旧缓存中毒；round-7：R2 括号形态/R4 原型污染/R6 组合证据/R9 判定/R3 形态降级；round-7.1：R3 只读成员分类/R4 generic 不再降 info；round-7.2：R2 new X.constructor 复用 isConstructorCapture base 校验/R9 带标签 break 出口语义；round-8：新增 R13 网络外泄端点/R14 非 JS 脚本下载即执行；round-8.1：R14 大小写不敏感（PowerShell/cmd 命令不分大小写）、curl -o 落盘降 medium、flags 传播修复；round-9（0.1.15）：新增 R15 动态网络目标（N5，信息级观测）；round-10（0.1.16 加固批次）：R2 间接/前缀 eval·Function（globalThis.eval/(0,eval)）与 require 拼接折叠、R3 global.*process* 前缀形态（此前漏检为 info）、R4 Reflect.defineProperty、R9 sync 子进程变体与转义括号深度计数、R10 prepare 钩子、R14 python/ruby/perl 下载即执行模式、R15 undici sink。
 * round-11（0.1.21，P0-2 #9）：新增 R16 幽灵/僵尸依赖健康审计（声明 vs 代码引用 vs 实际安装的确定性观测；
 * info 级不扣分不改 verdict；capabilities 增 ghostDeps/zombieDeps）。
 * round-12（R17/R18 扫描面扩展）：新增 R17 !!js 配置注入检测（cordis.yml/cordis.patch.yml 等根级配置文件
 * 中的 !!js 表达式文本，仅提取不执行，单动词 info、动词+外联/凭据组合 high）与 R18 指令/技能注入观测
 * （AGENTS.md/CLAUDE.md 与 skills、*.skill 目录下 SKILL.md 的组合式文本特征，首版全 info）。
 * 均受 request.surface 门控；surface 并入缓存 key。
 * round-13（R19）：新增 R19 typosquat 观测（包名/依赖 vs 官方核心名编辑距离 ≤1 或同形，info 永不进 verdict）。
 * round-14（异常流对抗回归）：R18 匹配前剥离不可见字符（ZWSP 等打断规避）、R19 比较前 NFKC 归一
 * （全角同形规避）——规则行为变化，引擎版本递增使旧缓存失效。
 * round-15（0.3.2）：新增 R20 exec/spawn 族实参下载即执行（JS 内嵌 curl|sh 等形态，组合证据
 * high/medium，N2 解码并入；generic/测试文件降 info）——新增规则 + capability 提取行为变化，
 * 引擎版本递增使旧缓存失效。
 * round-16（0.3.3）：R20 绑定口径升级（解构别名/promisify/对象内嵌/属性链）+ N2 增 Array.join
 * 与 Buffer.from 拼接递归 + curl/wget/|sh 大小写不敏感 + 动态片段占位；R11 补 require('fs')
 * 直调与解构绑定 + N2 语料加 fs 足迹门控；R9 fork-bomb 加 child_process/worker_threads 绑定
 * 门控；stringyValue/numberyValue 补词法遮蔽防护；AST 面新增无扩展名/大写扩展名入口
 * （extOf 统一小写 + package.json bin/scripts 引用 + node shebang）——规则行为大改，
 * 引擎版本递增使旧缓存失效。
 * round-17（0.3.3）：R16 幽灵依赖改子路径前缀解析（declared.some(d => i === d || i.startsWith(d + '/'))）
 * ——父包已声明的 react/jsx-runtime 类子路径导入不再误报；父包未声明的子路径（ghost-pkg/sub）
 * 照旧判幽灵。规则行为变化，引擎版本递增使旧缓存失效。
 * round-22（0.3.4）：① capability require() 无实参崩溃修复（整扫描 ok:false）+ node: 前缀
 * 能力归一（hasNetwork/hasExec 此前漏记 → N1 误报隐藏能力）；② R1/R2 逃逸正则扩形态
 * （return (process) 括号包裹、globalThis['process'] 前缀元素访问——此前零命中）且 R1/R2
 * 从双副本改为单源导入；③ R1 别名解析补遮蔽（形参遮蔽 const c = x.constructor 的 critical
 * 误判）；④ R3 补 globalThis['process'].exit 元素访问形态（此前零命中）与解构成员形态
 * （const { exit } = process; exit(1) 此前只报 info）；⑤ R7 补 sk-proj- 与 github_pat_
 * 现行密钥格式（'-' 打散旧字符类整族漏报）；⑥ R2 顶级 require 判定收紧到真·模块顶层
 * （函数体 const require 此前被误当顶级降噪漏报）。规则行为变化，引擎版本递增使旧缓存失效。
 * 0.3.8（C4）：原生二进制感知——能力清单新增 hasNativeBinary/nativeBinaries（文件面证据：
 * 原生扩展名命中或 ELF/PE/Mach-O/wasm 魔数命中；命中文件不解析、不入 sourceCount）。
 * 输出形状变化（且扫描面自 0.3.8 起含原生扩展文件，cacheKey 随之漂移），引擎版本递增失效旧缓存。
 * 0.3.9（审查修复）：缓存写入门控（预算耗尽不缓存）、单文件容错元 finding、ast 环检测/深度帽、
 * FIFO 守卫与 extOf 基名化、R9 线性化、循环外 package.json 限量读——规则行为与形状均有变化。
 * 0.3.10（R13 误报治理）：R13 判定收紧——端点形状（① 散文/标签不再命中）、Tor label 校验
 * （② action.onion 不再命中）、守卫/拒绝名单与测试/CI 语境降 info（③⑤）、脱敏占位降 info
 * （④）——规则行为变化，旧缓存作废。
 * 0.3.11（R3 dev/ops 中间态）：根级明确开发/运维动词脚本（check-pr-title.mjs /
 * dev-install.mjs / uninstall.mjs / docker-init.mjs 等）内的 process.exit/reallyExit 从
 * critical 降为 high + message 标记 dev-script；getBuiltinModule/mainModule/module、
 * 运行时文件名（transport/cli/desktop/start-*）与 scripts/ 目录保持 critical——规则行为
 * 变化，旧缓存作废。
 * 0.3.12（审查修正）：上述「根级」改按 package.json 所在目录界定（仅深度 1 平铺）——
 * 首发版按 basename 深度无关匹配把 scripts/、lib/ 等嵌套文件也降档，与「scripts/ 是产品
 * 代码、运行时文件名不参与」立场矛盾；修正后嵌套文件一律不降，无 package.json 保守不降——
 * 规则行为变化，旧缓存作废。
 * 0.5.3（C2 盲区精确化）：capabilities 增 esmNamedBuiltinModules——规则判定一字未改，
 * 只把「有 ESM 具名导入盲区」这个布尔补上具体模块名（覆盖面归因要用）。输出形状变化，
 * 旧缓存作废（否则已缓存的报告永远拿不到模块名，只能降级成「不知哪几个面」）。
 * 0.5.24（DSH 0.2.2 适配）：R12 新增 DSH 需求闸门（engines.dsh / dsh peer 的形态与版本对照，
 * 版本经 request.dshVersion 传入）；R3/R13/R17/R20 的测试/CI 路径降级让位给包声明的入口。
 * 0.5.25：需求闸门补上部分版本范围（>=0.2 / <0.3）——真实插件写法，此前判不了即不报。
 * 0.5.26：发布前自查修正——`^1.2` 的 caret 边界（曾按 x-range 展开，谎报不接纳）、
 * `engines.dsh` 存在时不再看 peer、非法形态（非对象 / 空范围 / dist-tag / 逗号）补报。
 * 0.5.27：x-range 与 `~>` 进入求值；任一 OR 组确证非法 → 整段不满足。
 * 0.5.29：R3 把 `process.kill(pid, 0)` 认成存活探测（info，不投递信号）。
 * 0.5.37：官方家族降噪不再看文件类别——随包发布的 src/*.ts 与子进程入口文件同样折
 * critical/high→info（Dsh 0.3.0 的 dsh-exec-host 实测：process.exit 收尾被判能力逃逸）。
 * 判定变化，旧缓存作废。
 * 0.5.38（全面审计修复批）：① request.officialFoldScope='artifacts' 时官方降噪只折产物文件
 * （宿主对 first-seen 用此档，关上「伪造官方名首见即全包 clean」面）；② cliFiles 改包根相对
 * 绝对路径匹配（同 basename 的诱饵 bin 不再降级真实载荷）；③ .tsx/.jsx/.mts/.cts 进入扫描面；
 * ④ package.json 不可解析补 R12 high——判定变化，旧缓存作废。 */
export const ENGINE_VERSION = 'static-v38' as const

/** The rules of static-v38（相对 v37：R3 认 IPC disconnect 回调里的优雅退出，并识别子进程 IPC 语境（disconnect 注册文件里的 process.send/disconnect 降 info）；官方包身份不再随 match 翻 generic（由 scan-plugin 侧身份判定变化配套）。第三方包判定不变。
 * 前序 v37 相对 v36：officialFoldScope 支持 artifacts-only 折档；cliFiles 按绝对路径匹配；tsx/jsx/mts/cts 入扫描面；坏 package.json 补 R12 high。
 * 前序 v35（相对 v34：R3 解构成员改为单次遍历（199KB/8000 成员 42s→毫秒）；R9 的 alternation 两两比较按次数计入工作预算（40000 分支 14.4s→毫秒，超预算按不互斥保守报）。
 * 前序 v34（相对 v33：自报元数据不能自我降级——插件包的 bin/scripts 指向模块入口不再降级，入口可达的 test/ 文件不再降级（round-24）。
 * 前序 v33（相对 v32：R11 认 `require('fs').promises.<op>`；R12 认 exports 数组与顶层条件糖；R13 端点形状改线性判定、R14/R20 量词有界化（ReDoS）；预算跳过时逐个文件留 R8。
 * 前序 v32（相对 v31：R3 信号 0 存活探测降 info。前序 v31 相对 v30：补 x-range/`~>`、OR 组整体失效语义。前序 v30 相对 v29：修 `^1.2` 的 caret 边界与 engines.dsh/peer 的判定顺序，补非法范围形态。前序 v29 支持部分版本范围 >=0.2 / <0.3。前序 v28 相对 v27：R12 增 DSH 需求闸门；测试/CI 路径降级让位给包声明的入口。前序 v27 只给 capabilities 补了 esmNamedBuiltinModules，不改任何判定。前序 v26（相对 v25）变化：0.3.13 新增 request.officialFamily——官方目录成员包的
 * 非授权源码产物（构建输出路径/压缩内容/.d.ts）里 critical/high 折 info 并加类别前缀（第三方只加
 * 前缀）；R12 支持 dsh.bundle.patch 有序数组并对非法形态报 high。前序 v25（相对 v24）变化：R3 dev/ops 中间态改**相对包根**的根级判定——
 * 0.3.11 首发的深度无关 basename 匹配会把 scripts/、lib/ 等嵌套的运行时文件一并降档（与
 * 「scripts/ 是产品代码、运行时文件名不参与」的立场矛盾），审查修正为：仅包根平铺
 * （相对 package.json 所在目录深度 1）的明确 dev/ops 动词脚本才降 critical→high+dev-script
 * 标记，无 package.json 上下文保守不降；getBuiltinModule/mainModule/module 与运行时文件名
 * 仍保持 critical）。 R8 is a meta finding emitted by the engine (scan timeout skip / per-file error skip);
 * R17/R18/R19 are surface-gated text/config rules (emitted by the engine, not per-file AST rules);
 * R20 is a per-file AST rule (exec/spawn-family argument download-and-exec, registry-driven);
 * OSV / OSV-T are engine-emitted data-source findings (OSV advisory board / transitive upstream-radar)
 * — 列入 RULE_IDS 供白名单式消费方完整枚举（round-16：此前只枚举 AST 规则，OSV 两码会静默丢失；
 * 0.3.9 review：R8 元 finding 同样由 engine 产出却漏列，白名单消费方会静默丢跳过提示）。 */
export const RULE_IDS = ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8', 'R9', 'R10', 'R11', 'R12', 'R13', 'R14', 'R15', 'R16', 'R17', 'R18', 'R19', 'R20', 'OSV', 'OSV-T'] as const

/** Shared context handed to every rule. */
export interface RuleContext {
  request: ScanRequest
  runtime: Runtime
  /** 包内 bin 入口文件的绝对路径集合（engine 从 package.json bin/scripts 字段按包根解析，
   * 0.5.38 起不再用 basename——同名诱饵 bin 不能降级他处载荷文件）——
   * bin 脚本永远独立运行（CLI），按通用代码判定：R2/R3 降级能力触达面、R9 死循环降 medium。 */
  cliFiles?: Set<string>
  /** 应用型包（package.json 声明非空 bin，round-7）：process 访问是产品功能（CLI/TUI/server），
   * R3 降级能力触达面 info——与 generic 降级同构的「应用型」降级（外部实测：dsh-tui/dsh-bridges）。 */
  appShape?: boolean
  /** 触发规则的文件完整路径（engine 从 files 列表注入，round-10.x 接入 dsh.so）：供规则做目录级上下文判定
   * （如 test/ scripts/ 目录识别，将 process 访问降为能力触达面 info）。code 模式为 undefined。 */
  filePath?: string
  /** N2：本文件静态可求值的解码字面量（base64/hex/charCode/常量拼接/模板串），
   * 引擎在规则执行前产出，R13/R7/R11/R20 并入匹配语料（规则判定逻辑不变，只是"看得更清楚"）。 */
  decodedLiterals?: DecodedLiteral[]
  /** 包根目录（files 模式：文件列表中 package.json 所在目录，round-24/0.3.11 审查修正）——
   * 供规则做**相对包根**的位置判定（如 R3 dev/ops 中间态只认根级平铺的 dev 脚本）。
   * 无 package.json（code 模式 / 消费方未传清单）为 undefined → 规则保守不降。 */
  pkgRoot?: string
  /** 包声明过的入口文件绝对路径（0.5.24，engine 从 main/module/exports/bin 解析）——
   * 测试/CI 路径降级必须让位给声明：入口在 test/ 里的包，那一片就是产品代码。 */
  entryFiles?: Set<string>
}
