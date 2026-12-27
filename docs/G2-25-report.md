# G2-25｜R2 报告与 R3 离线重放（仅合成研究）

## 对外范围

本模块只接受 ARL 0.6-r3 / ISA 1 的已验证字节、显式 test 策略和绑定的合成快照。不会采集真实设备、申请真实授权、联网、签名、执行本机外部代码，也不生成 current/historical 信任报告。R2 结构满足现行 `arl.report/2`，其 mode 永远 test，trust 为 test/null；并非正式处罚依据或证据真实性认证。G3 必须独立实现发行验证、授权治理和跨平台复审。

- `arl6.g2.report.validate_report`：严格 JCS/≤8MiB、固定 Schema 及跨字段不变量；离线读取报告只可判断自洽，不能证明采集者身份。带同轮 bound 时核验产物/工程/快照/字段证据/有效预算、RULE静态引用与完成分支、规则版本和说明常量；指令位置必须落在验证器确认的真实指令（覆盖为 FOR）。
- `run_bound` 消费宿主封印对象，运行独立 VM 并生成正式结构的 test 报告。前置拒绝无 identity/evidence/rules，逻辑费用为零；partial 保留已验投影和时间但无规则；不能确认完整前缀、输出超限或提交条件失效时发最小失败（不得回报先前成功）。已可信逻辑费用保留。资源消费和元数据不插入证据值、真实密钥或源诊断。
- `render_markdown` 是固定文本视图，显示 test/status/scope；动态字符串在固定 fence 内只输出经过转义的文本，无原始HTML/外链或动态执行。原始规范 JSON 是唯一报告身份。
- `arl6.g2.replay`：另设显式合成 local-review permit（purpose=offline-replay、锁定原 index SHA、期限、快照读取许可），与归档的 M3 policy.test 严格区别。先确认索引/原 report/项目/产物/策略摘要，独立 verify + authorize，然后才可读取指定快照原件；DB 非空而材料缺失，或快照/权限缺失，输出 materials_insufficient，绝不声称完成重放。不把摘要解释为文件路径；同一目录布局不是授权来源。
- 重放固定原 as_of_ms、原证据摘要、语义、ISA、库、成本和有效逻辑上限，不用当前时钟刷新证据。跨后端逻辑投影严格类型比较；最早差异给 JSON 路径、两个 identity、预算、backend ID，不把最终 overall 相同作一致。只有原实际 VM 构建字节身份一致、完整材料齐且投影一致才返回 replayed_equivalent。冻结参考 oracle 与实际 VM 只能算 compared_equivalent；不同不可提供的构建及不可靠宿主停止为 not_comparable。
- CLI `arl6.g2`：实际走受限 Linux 子进程，输入/输出有界、产物独立验证、显式原始路径、授权前不打开快照。输出原 JCS 字节（无尾换行，stdout 不加日志），`--output` 采用同目录临时文件及不覆盖原件的原子发布。硬限取消/超时不保留未确认产物。物理 watchdog、RLIMIT_AS 与 B5 逻辑配额不是同一计量。VM 每原子事件和编译/验证处理 guard 在子进程运行；源前端底层 Python 操作没有每一微指令的精确合作计数保证，靠独立物理限额兜底。Linux 真实测得 wall_ms/peak_bytes 由监管器返回并重新验证。项目内逻辑墙钟在 VM 启动至最终提交检查独立执行。当前不声称 Windows 硬监管、全平台同数据或工业级安全认证。

## 复跑入口

在 G2 的独立工作副本（Python 3.12 或环境实际支持版本，jsonschema 已安装）：

~~~sh
python -B -m arl6.g2 version
python -B -m arl6.g2 compile --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --output minimal.arlb
python -B -m arl6.g2 verify --artifact minimal.arlb
python -B -m arl6.g2 run --artifact minimal.arlb --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json --output run.report.json
python -B scripts/accept_g2.py
~~~

编译输出到尚不存在的目标，试跑请使用专用临时工作目录。源模式也支持 `run --project ... --source ... --policy ... --snapshot ...`；不允许将源码入口与现有产物混传。具体 R3 同构建完整重放、异构建对照和坏 permit/摘要/缺材料测试见 `tests/test_g2_report.py`、`tests/test_g2_end_to_end.py`，不会覆盖原件，所有测试临时文件结束自动清理。

CLI 可指定外部硬限 `--hard-wall-ms`、`--hard-memory-bytes`、`--hard-steps`，不改变项目授权内的抽象 W/M 费用。输出使用真实 Linux 子进程监管结果；unsupported host fail-closed。正常/未知完成退出0，拒绝、不完整与不可比重放退出2，CLI 本地输入/输出错误退出3。

## 适用验收与非本阶段

`scripts/accept_g2.py` 固定必测 ID，直接复跑独立 G1 全部冻结源码投影并对实际 VM 规则、证据、覆盖计数和实际有效诊断作严格差分（AST 字节位置与 VM pc 不混同；VM pc 由独立验证程序确认）。162 旧+20新增裸 ARLB 只做 B4 验证，拒绝则精确六字段；不虚构快照运行全部正例。T1a 要求实际编译逐字节相同、整体逻辑报告等价 W57/M7511；9预算与4冲突合并锚点精确费用；15合同与7合成配方分别执行。4条P1/P4正式发行、真实信任链与跨平台、真实设备、AOT 不在 G2。G1历史 Windows Rust 兼容/原审计仍保留，G2 Linux 没有把这些旧测试标为新实跑。

G2 门禁固定所有 G2 单元测试 ID 和上述夹具集合，空发现、未发现、skip、expected failure、额外/缺失夹具均不允许通过。实际机读记录 `reports/g2-acceptance.json`；不同组存在覆盖交集，统计通过组数不是独立设备数量。

## 最终实际验收记录

Linux 串行总门禁：81/81 固定单元方法、432/432 综合验收组，失败/跳过/阻塞均 0。分组 213 源/参考差分、182 独立验证（62接受、120拒绝六字段匹配）、1 T1a、9 B5预算、15 G1/G2合同、1 R3冻结 oracle 对照、4冲突合并确切收据、7配方。实际 CLI 4项及 R2/R3 14项单测包含真实独立子进程、读授权顺序、限额故障与恢复、精确产物字节、同 VM 构建重放、原始快照绑定、缺材、坏摘要、最小报告及文字转义。

初轮综合记录保留为 `reports/g2-acceptance-initial-failed.json`：432/432 适用综合组通过，80/81 单元方法，F05恢复测试失败，独立再次运行未重现，根因未证实。按 G2-23 文档，仅将畸形输入诊断与健康恢复的外部截止隔离为6000ms（原硬停故障1200ms、96MiB内存、步骤/输出和抽象W/M不变），补获失败上下文，再串行完整复跑得到上述全绿。测试机是 Dot Linux 云环境，不能由此声称速度目标或Windows通过。四条G3正式信任合同未执行，独立6.3复审与跨平台CI仍待后续。

## fix1｜6.3 第二次抽审整改（报告与重放）

保留 `review-g2-63/AUDIT.md`、原 probe 与 evidence，以及原 G2-r3 验收（含历史 F05 初轮失败），不修改冻结夹具。抽审指出两个公开 Python 组合边界：一个是真值轮的普通投影可以配到假值轮的快照身份上仍显示 normal；另一个是 completed W=M=0、无条件必读字段丢失时结构校验不足。

- **同轮绑定**：VM 结果是注册的只读 `VMOutcome`（所有公开读取返回脱离副本），最终提交检查使用同轮 `CommitCheck`。R2 的 `report.build` 唯一消费入口是 VM 的 `claim_report(bound,outcome,commit=...)`，核验真实注册对象、四种身份与同一轮对象指针，成功只能消费一次。失败拼接不消耗合法发行权。错配、同字节异轮、普通 dict、clone、虚构提交函数、重复发布均为 P_DENIED/report/report，identity=null、规则/证据为空，不泄露错误轮的逻辑费用。真实正确轮仍得到预期结果，包括真实故障前缀和已知计量。构建和实际同轮 finalizer 严格绑定；额外提交钩只能阻断，不能代替真实检查。可信 supervisor 收到实际项目开始时的单调绝对 deadline，供最终发布点再核；不把内部时钟凭据混入 R2 Schema。
- **B5 独立下界**：completed 永不容许 W/M 为零；已付开始事件的完整 bound 可复算 A=真实产物字节、S=原快照字节、R/F/E 的最低累积 W/M。进一步加已进入规则、已完成条件进帧和至少 RET、已完成合并与正常任务汇总的最低费用。无 bound 的独立报告只做保守下界（不可知的字节不会臆造）；不把开始付费失败的合法 0/0 或 partial 预停错判成功。
- **静态 refs 与实际 reads**：对已实际完成的 guard/test，在独立验证器锁定的无环条件指令上反向求所有结构路径必然出现的 READ/MISS 位集，短路的可跳右区用交集，不误要求未执行的条件或短路右边。只在可证明时要求报告 reads 覆盖必要键。例如 minimal 的 env.flag 无条件读，删掉 flag 必拒；`false and env.flag` 的 refs 包含 flag 但 reads=[] 合法，`env.flag and false` 左侧必读。结构控制流的保守下界不会替代完整动态语义；同轮真实结果封印确保实际 reads 未被替换，独立 R3 重放再计算动态事实。
- **独立材料复核**：索引生成先验证显式归档策略，再处理绑定快照字节；拒绝策略不哈希/解析快照。R3 的另授 permit/材料名称表在开始时固定，允许读取快照的标志不能在取件时悄悄改变。索引及 detached report 校验（即使有真实 bound）最多证明结构自洽、身份与必要约束，不证明历史 report 的发行者或动态真假。人为拼出结构自洽的“假快照 normal”旧报告可以作为待对照材料，但不能走真实 build；独立 R3 实跑为 abnormal、明确 different，不宣称已复现。仍只支持 test 场景，正式信任签发继续关闭。

对应 `tests/test_g2_report.py` 新增及加强反例/对照当前 22/22 单测通过。原 213 源/参考、182 二进制验证、T1a、9预算、15合同、1 R3、4合并、7配方的固定432组已独立复跑通过。其他模块的最终监管/前端步数整改和完整 G2 门禁另见统一 fix1 结果；以下范围仍不变：G3 四条正式信任合同、生产签发、真实数据和 Windows 硬监管均未完成。


### fix1 最终串行总门禁结果（Dot Linux）

**114/114 个固定单元方法 + 432/432 综合冻结组全通过，失败、跳过、阻塞均为0。** 原81个G2单测ID全部保留；新增7前端实际步限、8监管发布、10 VM同轮凭据、8报告/重放补充方法（有覆盖交集），无删除。固定综合用例构成未变：213 源/参考差分、182 B4 独立验证（62接收/120完整六字段拒绝）、T1a 1、B5 9、15项适用合同、1 R3独立对照、4条冲突合并收据及7项G0配方。原33个 r3 fixture 文件和1278条源来源摘要仍全部匹配。

本次 fix1 第一轮总门禁文件 **另行保留** 为 `reports/g2-fix1-acceptance-initial-failed.json`：432/432 固定组，113/114 单测，唯一失败为 HostFaults。计量作者随后原样独立复跑，具体定位为800ms共享宿主时限先触发 I_TIME，抢在输出上限 I_OUTPUT 前。为分离目标量限，只给非时间目标测试使用独立的有限6000ms deadline，保留800ms真正超时测试、0.15s取消以及96MiB地址空间、4096字节输出、1,000,000步和逻辑费用全值。计量组9/9再次通过，随后串行整套得到114/114。无性能保证，无放宽生产监管；详细实证见 G2-23-meter.md。新门禁在保留原固定ID、严格缺测/skip阻断的基础上同时记录真实 unittest 失败断言和 traceback 尾段。

最终机读结果：`reports/g2-fix1-acceptance.json`（SHA256 10a4ed5b302317a6d3c4ccc7498a898520f7457494c665fd869cb62a510734a2）。此前 r3 总门禁报告、其初轮F05失败报告与6.3原始审计全部保留。原四项G3条款仍未运行。此结果是整改后内部及合成验证，仍须独立6.3审计确认，不直接宣称G3准入。

