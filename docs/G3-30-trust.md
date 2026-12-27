# G3-30 · 真实密码封装及信任状态（隔离实验）

**仅 G3 test-lab 研究候选，真实签名／认证解密不等于生产签发、可信运行或安全认证。正式签发、真实采集、生产信任安装、外部分发、零域接入全部关闭。** 原 r1/r2/r3 固定语义、夹具、G2 复审证据不改。本模块使用 G3-31 提供的经锁定成熟库；不实现密码原语、不自制加密格式、不使用网络或设备采集。所有测试键仅由实验库临时产生并销毁，无密钥存放在工程、分发件、报告或仓库内。

## 实现与裁定

- `arl6/g3/trust.py`：ART1、外部预置根/主体命名空间、严格 JCS/numeric/schema/长度/身份约束；公钥长度、用途、kid 重算、根和发布/接收身份分离、时效、离线年龄、永久撤销、撤回与发行线 floor。
- `arl6/g3/trust_store.py`：完整签名快照持久化、相同 epoch 同正文摘要幂等、epoch 严增、永久项目不减少、floor 不下降；独立实验见证、单调观测时钟、最高接受时间、发行线已用最高版本和内容锁、实验管理员显式一次回退。
- `arl6/g3/package.py`：ARP1/ARE1、准确完整签名消息及 ASCII context（无 NUL）；严格接收模式，无扩展名回退；外签先于接收者授权，接收者授权先于 CMS 严格结构和认证解密，再验独立内签；内外 signer/recipient/保护类型必须相符；不解析压缩包、不解析文件路径、不加载任意脚本。
- TR-01 用 `J(manifest.project)==J(META.project)` 而非清单整体比较；manifest artifact 大小与实际 SHA-256 独立核对。签名有效的坏 ARLB 仍由冻结 G2 独立 B4 拒绝，不提供执行能力或消耗版本回退许可。
- **未指定首码的窄幅补充裁定，非原文已有条款**（经 G3 负责人明确确认）：同 publisher/release/version 已锁内容 `H(J([project,artifact]))` 与新合法签名内容冲突为 **M_LOCK**；真实产物与清单的 size/digest 不符为 **P_DIGEST**；低于最高已用版本或 floor 为 **P_ROLLBACK**；低 epoch/根签/其它无效信任状态 **P_TRUST**。原 P1/P4 夹具不变。新增正交用例为真正签入不同合法编译物的同版本锁冲突、另一个真正签入错误 artifact 摘要，互相不替代。
- 输入容器畸形/截断/多余字节 P_FORMAT、签名失败 P_SIGNATURE、私有认证/接收绑定问题 P_AUTH、撤销或撤回 P_REVOKED。根签失效 P_TRUST。未知签名主体不从包内自举。严格校验 P1 版本/数据域和 P4 全量快照域，不接受旧 schema 伪装新版本。G2 独立验证首码与六字段保留。

### 真实签名上下文

公开为 `ARP1 || signer32 || u32le(J长度) || J(manifest) || u32le(arlb长度) || arlb || sig3309`，签名上下文 `ARL.release.1`。私有为 `ARE1 || signer32 || recipient32 || u32le(CMS长度) || cms || sig3309`，上下文 `ARL.envelope.1`；CMS 明文恰为完整内层 ARP1。信任为 `ART1 || root32 || u32le(J长度) || J(T) || sig3309`，上下文 `ARL.trust.1`。最大完整帧 12MiB、清单和信任正文 2MiB、编译物 8MiB，按余量检查再切片。私有加密使用 G3-31 RFC 配置实现，不自行组合原语；标签篡改保持外签有效的负例仍失败。

`create_plain/create_private/create_art1/sign_envelope` 只允许字面布尔 test_lab=True；专门允许构造错误签名材料的实验产生器并非签发策略实现。消费入口仍逐层验证严格域、版本、授权和 B4；不会因测试签名自带权限而放行。

## P4 实验防回滚与故障边界

首次安装由受信本机实验控制者显式提供 `TrustConfig(root_public,publishers,max_offline_age_ms,max_key_lifetime_ms,test_lab=True,recipients=...)`、路径以及独立 `LabWitness`；打开已有状态必须复用对应见证。签名键不能充当根，无法从入包更新根。密钥期限左闭右开，签发与当前时点同时验证，信任离线年龄的等于上限允许、超过上限拒绝。见证同时记录已观察时钟，即观察到过期后不允许回拨到更早有效时刻；历史当前状态注记只读，不改变它。

每次持久更改使用同一个见证事务锁。见证单调 revision + 原始状态 SHA（不只 epoch），先记录 exact old/new pending，再同目录临时文件写入/flush/fsync、原子 replace、Linux 目录 fsync，再确认见证新代次。旧文件、不同配置、不同见证、文件损坏/丢失均拒绝。未 replace 的失败保留旧字节并不确认更新；replace 后、确认前的异常不能告诉调用者成功，保留 pending，重新打开只允许 exact old/new 之一并完成同步恢复；任意不匹配材料拒绝。不清除旧永久约束以便通过容量。锁账及已消耗回退 ID 有上限，达到限额必须停止新的接纳，不能丢弃旧记录。

一次回退由独立本机实验管理员见证授权，绑定 publisher/release、原最高版、目标版、目标内容摘要、用途、期限及一次 ID，不能借签名权衍生。完整校验前仅预检、不消费。在通过独立 B4 后原子记账；低于 floor、撤回/撤销仍不接受。消费回退不降低最高已用版本，也不许可重复加载或超过授权期限提交，预检与最终 claim 共锁；如之后其他合法版本提高最高水位，旧句柄需重新授权。不同接收者各自签清单和封装，正文身份/传输身份均独立；相同版本内容锁可以一致，不覆盖原传输记录。

**边界不可误报**：LabWitness 是与 JSON 文件分开、显式保持的实验模拟单调见证，不是 TPM、HSM、真实防回滚硬件或可跨全系统故障的可信存储；仅有本机文件无法证明恶意全盘回退后的可信新鲜度。真实断电/内核与存储设备的持久性未测验，测试注入失败以及实际 rename 后的控制流程能验证实验协议，并非拔电认证。Windows 实验允许 file fsync + os.replace 的功能路径，目录耐久性没有经过该平台验证；Linux 真实执行目录 fsync。无独立可信安装/时钟/外部防回滚介质、密钥托管和分离职能、持久恢复及权限治理的生产批准，不能开放正式通道。状态的外部见证不能和文件一起备份回退；若见证缺失，应拒绝打开，不自行重建或采用包内状态。

## P5 同轮句柄、提交复查与历史隔离

`load_release(raw,store,now_ms,mode=...,test_lab=True,...)` 返回由进程私有 registry 注册的冻结 `VerifiedRelease`，包含独立验证对象、manifest/transport 身份、采用的信任正文身份/epoch/更新时间、路线。普通替造或 dataclass clone 不获执行权限。该能力约束正常受信 Python API 组合，**不是对任意恶意同进程 Python 的安全沙箱**。公开 G2 B4 不等于 M3 授权；G3-25 集成控制者随后单独 M3，再读合成快照。

`recheck(handle,store,now_ms,phase=...)` 仅接受原 store 和同一密封句柄，重新获得当前签名快照，检查时间、受信键/授权、撤销/撤回/floor/版本账本，当前信任代次变化时重新验证相关绑定。私有路径还检查原接收者许可有效期与当前公钥绑定；回退须原授予期限仍有效。`commit_checked(handle,store,now_ms,action)` 在同一见证锁内最终复查、一次调用受信本机控制者内存封装动作；该动作不是数据中的 callback，也不得用于非受信加载或无界外部 I/O。源码／字节码处理步由 G2 supervisor 实际使用，G3 帧/认证前后/JCS/持久状态读取也标记处理步，不用逻辑 W/M 代替硬墙钟及RSS。

归档是独立 `load_historical`：外置归档根、锁定已签 ART1 的正文摘要、原时点、原完整传输及独立历史许可有效期；仍验证原签名、保护、B4。私有历史需另给目的限定的当前解密访问许可，不能借公开路径取明文。当前撤销、撤回、过期或未知作为单独注记；`historical_recheck/commit_historical_checked` 提交时再检查原历史许可并重新取得只读当前注记，不写当前代次、最高接受时间或发行线回退水位，也不能把 historical 封装为 current。此处仅证明给定外部归档材料及其原时点可信策略的一致性，未独立证明历史宿主曾实际采纳这一旧 epoch；生产历史审计还需真实外部归档来源、原采用回执与实际接收授权。

TR-02 的 M3 授权撤回、最小失败记录、最终受监管发布和 commit_in_doubt 回执由 G3-25 集成提供；此处返回准确失败诊断、拒绝调用提交动作。孤立产物可见、签名正确、结构自洽或摘要记录均不能冒充确认成功或生产认证。

## 实际独立测试

全部是真实 test-only 密码调用及合成 fixture，不以 mock 真伪替代密码。Mock 仅用于故障位置及证明越界调用 0 次。固定语义/夹具不改。

|测试模块|OpenSSL 4.1.1 实际调用|liboqs 0.17.0 实际调用|
|---|---:|---:|
|tests/test_g3_trust.py · TrustLab|7/7|7/7|
|tests/test_g3_package.py · PackageLab|11/11|9/9（仅公开）|
|合计|18/18（含2实际CMS方法）|16/16（明确公开范围）|

OpenSSL 初版实际第二轮 2.884s+8.471s；随后同版本 M_LOCK 补充裁定实施，liboqs 初次完整公开 16/16，2.147s。CROSS-11 后续整改及扩展计数另见文末。无跳过。另两 CMS 方法 `test_private_outer_signature_and_authorization_first`、`test_valid_outer_wrong_recipient_and_bad_gcm_and_inner_signature` 不在 liboqs 公开运行范围内，因为它不提供 CMS；已在 OpenSSL 真认证解密测试中执行。最终集成总复跑另提供 native/跨端证据。成熟库版本与 SHA 配置见 G3-31 锁定记录；OpenSSL 和 liboqs 以不同显式 backend 配置调用，不做 fallback。

- ART1 真实根签上下文、正文随机签名同 epoch 幂等、完全严格长度/非规范正文、坏根、签名翻转、unsigned 全零占位、字段类型/公钥用途/kid 审查、重复/乱序/超限与根键混用拒绝。
- 永久撤销、撤回、floor 单调；未来/过期、低 epoch、时钟回拨、离线年龄恰足/超1与已观察 expiry 后回拨拒绝；独立见证拒绝错配置/错见证/整文件旧版/畸形/删除；实际 pre-replace OSError 保留旧字节，实际 replace 后模拟 KeyboardInterrupt 留待确认并恢复 exact new，原旧文件重放拒绝；临时文件无残留。
- ARP1 完整真实签名/context/头和原始字节、错误签名先于 B4、截断/尾随/魔数/尺寸错误、已签坏摘要、已签非法 opcode（B_OPCODE f0 pc3）、项目嵌入绑定不等。错发布者/根试图签包/签发时及当前窗口不匹配；错误入口不重试。
- ARE1 的错误外签、空/错误/过期接收许可、错 transport 均在 CMS 检验/解密前拒绝（两函数均 0 次），有效外签的错 recipient/改 GCM tag 失败，内签错误/不同内外键失败；真正正常公开和私有可用，同版本相同内容锁且身份分开；剥出私有内层不能当公开。
- 单次回退绑定、错目标摘要/错管理员/伪造 grant/重复使用拒绝，坏 ARLB 不消费 grant、不写版本账本；同版本另一合法编译物 M_LOCK，与另一份实际摘要错误 P_DIGEST 独立；最终信任代次更新/回撤/过期、旧句柄水位重新检查，历史许可和回撤注记不改当前状态字节。
- `P1-missing/P1-wrong` 原结构夹具也在隔离结构绑定入口实际检查；P4-expired/P4-down 的时间/epoch 语义在实际签名体执行。没有使用原无权的全零标识获得信任。

G3-30 的测试结论仅为实验接口上的 P1/P2/P4/P5；G3-31 密码独立互操作、T2 实测性能与宿主硬边界、G3-25 完整 R2/R3 包裹、第三方独立审查须分别验收。正式签发、生产根/密钥安装、实际物理防回滚介质、未来密钥轮换及恢复责任仍未获准。

## 后续独立交叉审核 CROSS-11 · 历史只读边界整改

原交叉审核真实构造 epoch2 更新，在文件 atomic replace 后、目录持久确认前注入 KeyboardInterrupt。磁盘已是新字节，LabWitness 仍旧 committed / 新 pending。旧版调用历史装载时，其 current_status 共用会恢复事务的 _read，竟将见证推进并清 pending，即便报表路径不修改文件字节。这违反 P5.4 的历史不得推进当前水位；原失败及交叉审计保留。

整改仅在 TrustStore 明确拆出 _read_only。持同一见证锁，发现任何待确认 pending，直接返回不确定（P_TRUST→unknown 注记），不进行文件同步、见证恢复、提交或时钟接受。无 pending 时仅核对原始状态字节对应的 exact committed revision/digest，随后按现有方法验证签名和只读注记；不调用 _recover。真正当前的显式 open/view/accept 恢复路径仍有效。

新增公开真实签名回归 PackageLab.test_cross11_historical_never_recovers_pending_replacement：使用实际 replace 后中断、合法原归档信任/原时点/单独历史许可，依次历史 load、recheck、commit、直接 current_status 均为 unknown；独立断言 recover、fsync、目录同步调用各0，committed/pending/seen_time 与持久文件字节完全不变。显式 current TrustStore.open 完成待确认恢复，见证切换到 epoch2，此后合法历史注记为 withdrawn；再次只读阶段仍不触发 recovery。原 TrustLab.test_atomic_failure_and_pending_crash_recovery 正向恢复同轮复测保留。

整改代理实测：锁定 liboqs 的新增+原恢复两定向方法 **2/2**（0.127s）；完整公开作用域 **17/17**（0.995s，TrustLab 7 + PackageLab 10），无跳过。另一独立交叉审计代理使用实际 native backend 重跑 **5/5**：正常 trusted、实际 replace 后 pending→unknown、显式恢复新 revision→withdrawn、replace 前 pending→unknown、显式恢复原 revision→trusted；每组历史 load/recheck/commit/current_status 四入口均保持正确，recover/observe/write/目录 fsync/文件 fsync 各0，精确见证和文件字节保持不变。故原 CROSS-11 反证已经独立关闭，不能将先前失败抹去。

按最终 F07 覆盖复核，原私有方法追加真实 ARE1 截断→P_FORMAT，及真实根签新 epoch3 撤销发布签名键→P_REVOKED；后者 CMS profile 和 authentication 解密均0调用。真实锁定 OpenSSL 定向方法 **1/1**（1.882s）通过，未增测试方法 ID。两个 CMS 方法不在 liboqs 公开作用域；集成最终全套候选方法已增至19（7+12），以其独立总门禁机器证据为准。整改不放宽任何签名、授权、未知状态或版本水位规则，不触及原固定夹具。

