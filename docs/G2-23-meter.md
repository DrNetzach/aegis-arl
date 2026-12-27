# G2-23：规范计量与受限合成监管器

目标：落实 B5 的确定性逻辑 W/M 与独立宿主监管。只运行离线固定项目和合成值，未接入真实观测、正式签发、账户或外部进程数据。

## 1. B5 接口、边界和原子性

- `arl6.g2.meter.Meter(project_limits,host_limits,host_check=None,clock=...)`：配置三项正 u64，上下限逐项取小；非法配置 authorize/P_BUDGET。不得把 bool 当数值。`limits` 不可直接改写；`spent`、`allocated` 为只读 Python 精确整数。
- `start(A,S,R,F,E)`、`begin_rule(i,b,f)`、`enter_condition(i,locals_count,max_stack,branch_index=None)`、`instruction(op,args,*,function,pc,...)`、`merge(i,b)`、`finish(R)` 对应 B3/B5 原子事件。先查宿主停止和项目墙钟，随后比较剩余 W、M，W 优先，二者都可支付才同时提交；不能退款。`instruction` 在计算有界 P/q 前也查一次宿主停止，真正扣费前再次核对，两个检查点没有重复收费。域故障、覆盖进入/提交、栈/局部/程序计数器及规则首尾提交都由 VM 在扣费成功后发生。
- `instruction_cost` 独立重算所有 29 操作码成本。P(U)=0，UTF-8 字节长度、标量槽16字节、map 键和值各一槽，q 仅已知容器项数，MAKE 的 set/map k=n*n.bit_length()（数学上 ceil(log2(n+1))），运行实参之外的共同栈前缀或编译参数 t/m 不计。普通 CALL 的内存一次为 frame=64+16*(局部槽+maxStack)，RET 不重收。
- `Meter.resources()` 返回报告逻辑费用与本计量器的单调毫秒总耗时（向上取整）；独立监管测得的全链物理峰值与总耗时由外部结果提供，不能把逻辑 M 解释成 RSS。项目墙钟从 start 到报告提交检查，恰好到限 I_TIME。`check('report','report')` 仅查截止/宿主停，不扣费用；由运行器的同轮完成检查调用。
- `saturated_add/mul` 不发生 u64 加法/乘法回绕，允许数学 W+1=2^64 的显式饱和预警。`worst_instruction_bound(verified,W)` 对已独立验证的有限调用 DAG 自叶向上计算，以各循环 limit 和完整 SC 右区及全部 guard/test 的保守指令次数累加，从不展开实际执行路径或拒绝可能在小动态输入下正常完成的任务。它不是 B5 工作量的精确预测或实际性能保证。

## 2. 隔离监管与独立失败通道

仅明确支持 Linux；其他 OS（含 Windows）当前 fail-closed I_HOST，未模拟为支持，未完成 Windows Job Object 等移植。`HostLimits(wall_ms,memory_bytes,steps,max_output_bytes=8388608,max_input_bytes=33554432)` 使用显式有限上限。

`run_supervised(worker,request:bytes,limits,cancel=None,validate=None) -> Supervised` 每轮通过 multiprocessing spawn 新建一个受监管受信 Python worker。只把有尺寸限制的不可变合成请求 bytes 交给可信模块顶层 callable，不运行任意供应者提供的 Python，也不允许把其作为任意程序安全沙箱。进程在解析请求前安装 Linux RLIMIT_AS 硬上限，不提高原有软硬限；这是虚拟地址空间的实际进程硬限（经物理峰值 RSS 独立测量，二者不等同）。外部父进程单调截止/取消 watchdog 不依赖工作进程自觉，异常、取消、超时、无法建立隔离均拒绝；进程关闭后回收独占临时目录。不会有半写的成功记录。

`worker(request,guard)->bytes`；`guard.step(count,path=...,phase=...)` 支付独立的物理工作步骤配额，`guard.host_check` 供 Meter 项目检查。worker 和可选 trusted `validate(payload)` 同在受约束进程中运行；输入及返回字节有独立量限，guard 计入其搬运步骤。实际复审接入 verifier 的逐项 step，并让 VM 的宿主检查消耗协作步数。完整 B4.5 从源码/加载每字节到绑定、排序、密码、快照、报告全程各步的细粒度核算仍取决于所有阶段接入该 guard；本模块单独不声称已覆盖所有实现的每个节点，也不提供生产硬件或 OS 监管验收。

worker 的输出经过尺寸检查及可选校验后，以私有暂存文件 fsync 并原子更名，父进程必须观察子进程正常退出、检查完整受限长度帧及截止/取消状态后才返回 bytes。异常退出/残帧/无法可信还原的进度不返回 partial success；由父进程独立产生最小诊断、实测外层单调耗时和 Linux RSS 峰值（VmHWM 和 ru_maxrss；取不到则 null），未经确认 W/M 置 null，后续请求新建隔离进程。`Supervised.failure_resources()` 是失败报告的资源投影。外部时钟/内存/取消并非语言的 E_* 领域故障。最终公开文件报告的 schema 复验、可信外部资源观测补入和发布原子性由上层报告控制器收束，不能以本地子进程运输代替发行提交。

范围限制：可信 worker 引导和固定尺寸请求搬运由外部配置/看门狗控制，RLIMIT_AS 在业务解析前安装；父端存活、私有暂存介质与控制进程本身是可信运行基础。本轮无高 CPU 压力或物理整机内存耗尽试验；仅在 96 MiB（进程地址空间）小上限内申请一个不能容纳的 128 MiB 合成 bytearray，内核拒绝；睡眠用于墙钟/取消注入，避免忙循环。并未证明任意 Python 恶意代码、生产机、容器系统或 Windows 安全隔离。

## 3. 实际验证

从工程根执行 `python -B -m unittest discover -s tests -p test_g2_meter.py -v`。不写原语料、没有 VM 替身或从 oracle 回填结果。

- `test_nine_frozen_budget_rows`：实际独立 verifier、显式授权固定快照和 VM，读取冻结 budget.json 9 组作为比较值。A=1083，S=300，开始45/7271；精确完成 W57/M7511。W44 带 M7271/7270 都先 I_WORK 且 W/M=0；M7270 且 W57 时 I_MEMORY；条件进帧、READ、RET、合并和任务汇总分别由对应真实事件截断，规则数、花费、结论精确一致。
- `test_conflict_four_cutoffs`：独立 ARLB 1199 字节，快照172，开启 W44；开规则3、两测试各4，合并前W55/M6907。W55/57均花55而 I_WORK，58/59支付合并到58才报 E_CONFLICT，不付任务汇总。四组真实 VM 返回值匹配手算。
- F04：编译并验证 S5-100full，依据源必须保留的逻辑指令单独手算开始 W0=1+ceil((A+S)/32)，第 j 次 NEXT 前的预算 W0+20+6*(j−1)。100 次新建同轮授权与 VM，全部实际在 function=0/pc=29 的 NEXT 前 I_WORK，覆盖 done=j−1（0..99），整体 unknown；合法全额对照完成100轮与 normal。
- F05：在同一个监管 API 下反复 spawn。坏 ARLB 真前缀实际 B_FORMAT；内存硬限、外部时间到限、取消、输出上限四种停止分别 I_HOST、I_TIME、I_HOST、I_OUTPUT，无成功 bytes 或未确认前缀。每次之后真实 verifier→显式授权→同轮固定快照→VM→test-mode 报告均恢复到 normal、W57/M7511。故障注入保持 1200ms 外部硬截止及 96MiB、步数、输出限额；因完整门禁并发下的冷启动/schema 导入不属于性能验收，恢复与畸形输入诊断对照使用独立有限 6000ms 外部截止，其他全部物理/逻辑预算和结果断言不变。固定小输出验证失败及验证超时、协作步骤不足亦独立触发，普通后继小输入恢复正常。没有以模拟 fake 成功替代上述真实最小报告。
- U64 饱和：实际编译并验证8层 loop limit 4096 的小合成调用图，静态计数饱和为2^64（W=u64.max），W1000饱和1001；保持未饱和最小正常指令数2。未执行数值巨大的静态最坏路径。

这些测试属于 G2-23 与受控整合交叉证据，不代表其他 G2 负例、完整首错位置、重放、外部信任、性能矩阵或 G3/真实采集通过。

### 完整门禁复跑说明

初轮总门禁固定/综合用例 432/432，但单元方法 80/81，唯一失败 ID 为 `test_f05_invalid_then_actual_minimal_after_failures`。该轮机器账本未保留具体断言与耗时，不能把冷启动因素确认为已证明根因。随后在未调整时独立复跑单项 1/1（4.493s），集成代理独立复跑整组 9/9（9.131s），均未重现。为消除不属于本项功能验收的紧截止竞态，将恢复及畸形诊断对照的外部期限独立设置为 6000ms，真正的1200ms超时/其他硬停负例、96MiB硬内存、步骤/输出和逻辑收费全部不变；补留失败诊断、外层实际耗时、峰值的断言上下文。整改后整组实测 9/9（9.288s），无跳过。后续总门禁仍需全量重跑，不据此覆盖初轮失败记录或承诺性能。


## fix1 完整门禁：独立目标限额复核

fix1 首轮综合 432/432，单元113/114，唯一失败为 `HostFaults.test_small_hard_stops_and_recovery`，不同于前轮 F05。独立原样复跑（2.395s）实证在 output 探针得到 I_TIME 而非 I_OUTPUT；800ms 共用外部截止先触发，不能用该次结果判断输出量限，也不是已证实的输出功能缺陷。将所有非时间目标探针（内存、输出、处理步、显式校验拒绝）及正常恢复使用独立有限6000ms外部截止；原实际超时（含校验超时）仍800ms，取消仍0.15s/800ms；96MiB地址空间、4096字节输出、1,000,000步、原请求及全部预期诊断/正常输出断言保持不变。追加实际诊断/耗时/RSS上下文，不删初轮失败。该隔离不视作放宽实际被测量限，更非性能达标的证据。
