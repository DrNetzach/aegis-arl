# G3-32/34　发行实验室整合与独立验收入口

**审计冻结候选，不是正式发行。** G3 继承 G0-r3 / G1-r3 / G2-r3-fix1 的冻结语义、原夹具、错误顺序与预算；原目录、旧结果和 6.3 已完成的定向复审保持不变。这里可实测签名/私有封装及 P5 加载、授权、执行、提交等技术链，仅以独立的临时验收根、验收键、合成快照和本机实验权限运行。生产启用、真实采集、处罚、对外传输和正式密钥治理均未授权。

## P5 控制器边界

- `arl6/g3/loader.py` 的 `LabAuthority` 必须显式 `test_lab=True`。一次实验授权绑定准确 transport 摘要、策略字节摘要、route、失效时间和当前授权注册对象；不同轮、不同策略、伪造/复制或用过的许可拒绝。包的内容和签名不能授予实验许可。
- 先使用已预置的**隔离验收根**验证 ART1 信任，再验 ARP1/ARE1、接收者、签名、清单、内容/版本锁、独立 B4。M3 实际 grants、预算及原决策时点全部接受后才打开固定合成快照；没有任意外部适配器、动态快照文件名、现场采集或执行未经验证的字节码。
- G2 VM 及 R2 同轮 receipt 仍是原有封印入口。成功逻辑先完成，最终提交持有当前实验许可的锁及信任 witness 的同一事务锁，**重新核验**许可、已采用/当前 trust epoch、时间、撤销、撤回、版本账及必要接收者权限，再提交本地实验记录。撤销授权 P_DENIED、信任失效 P_TRUST、撤回 P_REVOKED，原轮曾消耗的 W/M 可独立保留，清空身份、as_of、rules、evidence，整体 unknown，无成功。已核准的新 epoch 另列初始采用与最终复核的正文摘要。
- historical 独立绑定原信任 ART1、archive root、原时点、历史权限有效期及确切发行文件。只复核合成快照原值、记录当下可信/撤销/撤回/过期/unknown；不改当前发行水位或恢复 pending witness。遇到尚未明确恢复的当前账本，历史查询只读并标 unknown，不能触发当前状态恢复。原签名、解密许可和 B4 均不可省略。
- 正式 R2 schema 未开通，G3 实验层使用单独 `arl.g3.lab-envelope/1`，`mode=test-lab`，`route=current|historical` 仅标注实验路径，`formal_success=false`、`production_approved=false` 不变；内层 R2 仍是 G2 经过真实同轮 receipt 的 `mode=test`。外层绑定实际 manifest、transport、artifact、project、snapshot、发布方、版本、保护方式、接收者摘要与实际信任正文。脱离轮次只校验自洽，不声称证据真实性或正式签发。
- 实验记录本身只提交在隔离控制器中；CLI 的向外传输由原硬监管 deadline 覆盖。Linux 使用受限 worker/PublicationGuard，Windows 原生 Job 及第二受监管 stdout Job。返回 rc=0 还需有 `lab_transport_confirmed` 独立回执；晚到或不明的实际 stdout 发送是 rc=2 + `commit_in_doubt`，不向已经尝试写出的 stdout 附加第二份 JSON。物理峰值/墙钟由监管器在独立传输回执中提供，不篡改已封印的逻辑报告。正式安全治理仍关闭。

## 可审计入口

只允许固定最小合成 T1a 通过实际签名包。没有生产签发命令、真设备接口、上传或签发用私钥保留。

```sh
python -B -m arl6.g3 version
# 下面必须明确 test-lab；生产命令始终拒绝。
python -B -m arl6.g3 production
python -B -m arl6.g3 generate-public-bundle --test-lab > /tmp/test-public.json
python -B -m arl6.g3 run-public-bundle --test-lab --bundle /tmp/test-public.json
python -B -m arl6.g3 run-public-bundle --test-lab --route historical --bundle /tmp/test-public.json
python -B -m arl6.g3 run-private-minimal --test-lab
```

最后一条只适用于已经锁定、真实同进程的 native P3 backend。它在受限 worker 内部创建临时测试根、发布键及独立接收键，生成真实双签 CMS 包并接收、验签、验证、授权、执行、提交，销毁测试键；从不保存受保护包的私钥或从备份恢复。OQS 只实现公开链，不能自动降级私包。BC/OpenSSL 外部适配器只能作为受控的直接独立互操作实验；受限 CLI 如果不能获得同进程库则失败关闭，不把普通子进程当完整物理进程树监管。

已锁定的成熟库及原始互操作、官方算法测试、CMS DER strict profile、Windows Job 证据、实际依赖构建、物理资源与性能说明分别见 G3-30/31/32/33 各独立文档，不在本页宣称不存在的支持。开发环境中 native OpenSSL 4.1.1 与 liboqs 0.17.0 的精确库摘要通过显式环境配置提供；Windows 仅以实际构建与独立实跑证据宣布支持。

## T1、F07-F10 与 T2

`scripts/accept_g3.py suite` 逐固定 ID 执行平台适用套件，不使用“发现了多少就通过多少”。原 432 G2 综合 ID 及 114 单元 ID、G1 110 单元 ID 仍保留；本候选没有历史 Windows Rust 分发物，按既有独立报告的固定 101/9 划分重新执行适用 101，9 明确 not_run，不替代老运行时。Windows 原 Linux-only SIGALRM/父进程注入 7 项不当 Win64 通过，另用真实 Windows 原生 Job 的 8 项实际测试。G3 新原始固定测试 ID 为 66，精确选择与平台不适用项单独记录。skip、预期失败、缺少/重复/空发现、未运行均不通过。

F07/F08 由实际成熟密钥、外层/内层真实签名和 P3 DER 对照执行，坏摘要、已签非法码、坏接收者、坏 GCM 标签不进入任何规则。F09 复用真实 T1a W57/M7511，提交前授权回收、信任过期、版本撤回和版本水位变化有精确失败/最小记录断言；合法新 epoch 则重新复核。历史当前注记与旧时点分别检查，连待恢复账本也不能被历史查询改写。F10 以固定源、快照、清单、报告及独立签署结构变体执行空、截断、上限加一、重复成员、深度 33；源码非 JSON，JSON 重复成员/深度变体不适用，删去合法尾 LF 正例要重新锁源码身份并验证逻辑/费用不变。四条 P1/P4 原来从 G2 deferred 的合同由真正测试签发与流水账上下文复核，不将无权全零占位当信任。

T2 固定公共签字输入 `reports/g3-t2-public-bundle.json`，SHA-256 `1428fb5f7233c7b15b13815c5917537737e450f14f1a07e777f9b8f6633abf53`。一次 native 生成所有公开正负签署材料，包括 2 MiB+1 故意超长清单、不含任何私钥。两平台必须使用同一字节。每个平台实际 UTC/Asia-Shanghai × en/zh 4 组，每组 3 个独立 Python 进程；locale 必须真 `setlocale` 成功，UTC 偏移验证为 0 或 28800 秒。Windows CI 必须真实设定并恢复系统时区，不以修改无效环境变量冒充。T2 每次 468 固定项（432 原G2、5固定公开签包、6 P1/P4/撤销/非法码、6 F09、19 F10），严格记录输入/向量摘要、第一次差异、原样独立预期、实际逻辑投影、编译物摘要、完整诊断、费用、平台、实际区域和重启编号。每轮独立原 G1/G2 验收仍执行。随机产生的私有封装/签名不比较新密文字节，私有 CMS 独立成熟库互操作和实际受监管执行另有证据；未提供可跨平台复用的固定接收者秘密，不把该范围冒充 T2 private fixed-byte 跨平台验证。

```sh
python -B scripts/accept_g3.py suite --out reports/platform-gate.json
python -B scripts/accept_g3.py determinism --bundle reports/g3-t2-public-bundle.json --zone UTC --language en --repeat 1 --out reports/t2-utc-en-1.json
# 四环境各 1/2/3；所有输出文件独立不可覆盖。单平台比较不代表跨平台。
python -B scripts/accept_g3.py compare --one-platform Linux reports/t2-*.json --out reports/t2-linux-compare.json
# 两平台收齐 24 个真实报告后，不带 --one-platform 才是 T2 矩阵总对照。
python -B scripts/accept_g3.py compare <24真实报告> --out reports/t2-full-compare.json
python -B scripts/accept_g3.py mutations
```

受控变异包括 U→F、短路丢 refs、第一真即停、舍入结果误判、有符号越域回绕、头长度反字节序、遗漏 MERGE 费用、真假改整数、覆盖 done=0 改 bool；使用完整逻辑/冻结费用对照及真实验证器/报告入口，明确哪些属于输出层变异对照而非向生产源码植入缺陷。缺失环境、用例、失败/跳过、非确定首差均阻断对应矩阵。性能 T3 有独立原始计量，绝不以逻辑 W/M、虚拟时长或样本数量冒充硬件目标通过；目标负责人阈值另行批准，正式密钥及治理另行审核。

## 已取得的本机最终证据（Linux x86-64）

本次冻结 executable/source build：`sha256:9e5644016a6b62010c17ad17937172e2f31633feec1c632d07f6c8c9109944b0`。Linux 用三组显式锁定且真实运行的成熟依赖：同进程 native OpenSSL 4.1.1（含 pure ML-DSA context 与严格 CMS P3）、liboqs 0.17.0 独立签验、BC 1.87 独立对照。全套功能 gate 串行且与其它性能任务 CPU 核隔离，实际耗时 158.611 秒。

|真正执行的分组|通过/执行|失败/阻断/跳过|
|---|---:|---:|
|继承 G1 Linux 适用固定方法|101/101|0/0/0|
|继承 G2 单元方法|114/114|0/0/0|
|继承 G2 固定综合组|432/432|0/0/0|
|G3 Linux 适用方法|58/58|0/0/0|
|其中 integration、crypto、CMS、package、trust、benchmark|21+8+6+12+7+4|0/0/0|
|原 G2 defer 的 P1-missing / P1-wrong / P4-expired / P4-down 四合同|4/4（含在真实 G3 方法内，并非重复累加单测）|0/0/0|
|Windows Job 专属方法|0/8（Linux 不适用，待 Windows 独立证据）|not_run|
|历史 Windows Rust 专属方法|0/9（此次源码不含旧分发物；继承旧已封存结果）|not_run|

实际正向公签/历史 CLI 运行 W57/M7511，私包同进程 native CLI 通过 W57/M7511；native 真实私包首次本机监督记录峰值 30,302,208 B、wall 2091 ms，为单次技术观察，不是性能目标或跨设备保证。最后 58 方法完整门禁包含实际 public/historical/private CLI、明确拒绝无 test-lab 及 1 ms 硬限停后正常恢复。P5 前置拒绝不打开快照路径，提交前撤权/撤回/过期后逻辑费用可保留但不发布成功；CROSS-11 历史查询不得恢复 pending witness 的回归已包括在 12 项 package 中。

- 联合实际结果 `reports/g3-linux-suite.json` SHA-256 `49d66fa3f4f287369aa09827d7fb387e7ac87a6ea97f6084d85ccf5244303072`。

T2 Linux 12 个独立新 Python 进程均真实成功，固定 468 项 × 12 = **5,616/5,616**，同平台完整投影、费用、诊断定位、规范输入与编译物摘要对照 **0 差异、0 阻断、0 跳过**：

|实际环境|实际 UTC 偏移|语言区域|独立复跑|通过观察数|
|---|---:|---|---:|---:|
|UTC / en|0|en_US.UTF-8|3/3|1404|
|UTC / zh|0|zh_CN.UTF-8|3/3|1404|
|Asia/Shanghai / en|+28800 s|en_US.UTF-8|3/3|1404|
|Asia/Shanghai / zh|+28800 s|zh_CN.UTF-8|3/3|1404|

- 12 份完整原始结果在 `reports/g3-t2-linux/`，约 14 MiB；逐文件散列见 `reports/g3-t2-linux-compare.json`（SHA-256 `4342dd4bc4b4339a7b19a29ec302df916b6d545221e7d4ca9d75c1af303cfdd7`）。只宣称 Linux 单平台完整矩阵，Windows 尚待独立相同输入实测。
- 门禁自身使用实际结果的独立临时副本：少一轮、空矩阵、伪造 skip 均被阻断；把 `S3-TandU` 的真实 U 修改为 F，完整比较 fail，定位 `/actual/trace/0/actual/logical/rules/0/tests/0/truth`。9 种针对已知语义或字节/报告的输出层及入口受控变异均被检出，原始结果不改。自检报告 `reports/g3-t2-gate-selfcheck.json` SHA-256 `64ab8420de74249635c61b573261a1c5061e1ac8ebb57d9a0ee35d7bb0b6b8d5`。
- 初次未合并的监督公开链曾出现 I_HOST（验证器 guard 接口 `step` 与适配器 `checkpoint` 不一致），私包 CLI 初次试跑 I_HOST（收件键生成调用错误模块）；分别修正并用上述完整真实门禁复核。另有历史 pending witness 的 6.2 独立 CROSS-11 检出、窄修复及真实五项独立回归证据，未弱化预期或旧报告。

**第三方复审及全阶段门槛仍未宣告完成：** Windows 实际 native + Job + 12 个区域轮次的复验、两平台 24 份报告总对照以待取得结果填入；私包固定秘密材料的跨平台逐字节复核未提供（不得导出隐私密钥绕过），T3 独立性能门槛及 6.3 外部整体验收必须单列。正式生产根、存储保护、电源中断后的真实恢复、安全角色和撤回响应治理仍未批准。即便实验技术项通过也不能发布正式 current/historical 判决。
