# G2-20 编译器交接（ARL 0.6-r3）

仅对合成源码和项目锁进行内存编译。保持语义 arl/0.6-r3、容器 1、ISA 1、cost 1 和 arl.lib/1。编译器不读取策略、快照或设备，不调用执行器，不生成签名。所有结果仍需独立 B4 验证及后续授权。

## 入口与边界

```python
from arl6 import pipeline
from arl6.g2 import compiler, ir

artifact = compiler.compile_source(project, sources)
checked = pipeline.compile_frontend(project, sources)
assert compiler.compile_checked(checked) == artifact
program = compiler.lower_checked(checked)
ir.check_ir(program)
build = compiler.compile_with_debug(checked)
origins, warning = compiler.check_debug(checked, build.artifact, build.debug)
```

project 为规范 JSON 原字节或字典，sources 为模块路径到原始 bytes 的映射。compile_checked 只接受本轮 G1 注册的只读对象，普通字典、复制封印对象均拒绝。源错误沿用 G1 的 ArlError 六字段。IRViolation 表示内部不变量失败，禁止继续输出，不能用其替代独立验证器的诊断。

G2-23 工作进程可调用 `compile_source(project, sources, guard=g)` 或 `compile_checked(checked, guard=g)`。可选 g 为 supervisor.Guard，按实际源和项目字节、冻结树节点和引用、类型收集、声明、常量键、生成与复查指令、调用边、序列化字节等扣步。G2 排序按实际比较次数对两个 ASCII 键的全长计步。host_check 和 step 耗尽时传播 I_TIME 或 I_HOST，无部分产物。原 G2-r3 的这一部分仅预付输入及成功后树遍历，存在拒绝路径未监控缺口；fix1 已按下文整改。合作计步不能单独证明 B4.5 全链路物理隔离及逐操作覆盖。墙时与物理内存依赖外部受限进程。无 guard 的 API 供内存研究使用。调试入口也仅供离线研究。CLI 的工作进程须显式传入 guard，本次未写入 CLI。

## 结构与复核

- arl6/g2/ir.py 定义只读 Program、Function、Op、Logic、Each、Origin 等记录。Logic 保留 opener、完整右区和 MERGE，Each 保留 FOR、完整体和 NEXT。用 ir.instructions(f.body) 按函数 pc 顺序遍历。Op.cost_class 返回 B3/B5 工作量和追加逻辑内存表达式，P 表示弹出载荷之和。计费数据只在 IR 中派生，不进容器。
- arl6/g2/compiler.py 按模块与函数名排序后，再按规则名、guard、标签排序。按先后绑定分配槽，保留未调用函数、短路右侧、空循环体和 DROP。直接负字面合并，外层负号继续发 NEG。t/m 只占立即数，missing 直接发 MISS。类型包含实际容器分量。常量按 (规范类型, JCS 值) 首次使用顺序编号。
- check_ir 独立遍历结构树，从空帧复核输入输出型、活槽、短路保护前缀、循环词法域、表达式深度、条件角色、静态字段集合、可见性、调用无环及帧上限、指令跨度和函数大小。该检查针对编译器自产树，无字节码解码入口。序列化再次核对 pc、区长以及 G1 独立预检的六项汇总，采用小端 32 字节头与四个 JCS 区及裸 CODE。
- Origin 使用锁表模块索引与原始 UTF-8 半开区间。控制指令覆盖相应逻辑式或循环，普通 RET 对应 return 语句，条件 RET 对应谓词，调用语句的 DROP 含分号。调试产物为独立 arl.debug/1 JCS，超 8 MiB 整份省略并返回警告。check_debug 复核锁摘要、重编产物和整份映射原字节，缺失、失配或非法时返回空位置序列与独立警告。调试告警不写入报告。

## 实测

在工作副本根目录使用 Python 3.12.16，Linux。复跑命令如下。

```sh
python -B -m unittest discover -s tests -p test_g2_compiler.py -v
python -B -m scripts.g2_compiler_evidence
```

专项测试 12/12 通过。机读证据 reports/g2-20-compiler.json 可由第二条命令输出再按 JSON 对象比较，复跑一致。脚本核对 r3 清单中涉及的 11 份输入。原始复核记录 review-original/cases.jsonl 用于诊断位置回归，未将历史观察冒充新独立位置裁定。

|样本|结果|
|---|---|
|T1a minimal.arlb.hex|1083 字节全部相同，SHA-256 72c0e0032419310bafeac4663a8142508113ee40449e7080f9f200282dabc247|
|EX02 S4-TT|1199 字节及五区长度全部相同，SHA-256 1bcc4c6d4132618b9525b88fdce28788dd11f642dda6677b41b3e339b017aceb|
|165 + 10 + 30 + 3 + 5 个源码入口，含迁移新侧|编译 138，拒绝 75，其中 lex 10、parse 5、link 4、static 56。拒绝六字段逐项一致|
|G2-23 Guard 接入复跑|全部 213 项与无 guard 证据相符。138 份产物另交独立 verifier.verify 全部接受|
|额外合成源码|实际编码 29/29 opcode 和 18/18 builtin ID。独立验证器也接受该样例及 T1a|
|边界|9361 条 g(1) 生成 65531 字节函数，9362 条在函数声明处 static/S_LIMIT。map 128 对峰值 256，129 对拒绝。另测保护前缀、作用域、调用环、调试失配、不同哈希种子、guard 恰付与不足等|

额外编译 bench-1 和 bench-128 的候选源码，只记录产物长度与摘要。没有运行性能基准、VM、签发、Windows 或跨平台复验。


## 6. fix1 独立审计 P1-3 整改与实测

6.3 抽审发现原 compiler 在预付输入后没有把 guard 传入 G1，余额为零时仍执行静态绑定，最终报告 source/0 byte36 S_NAME。原 G1-r3/G2-r3 不修改，本 fix1 工程补充 `arl6/frontend_guard.py`，沿 `compiler.compile_source(..., guard=g)` → `pipeline.compile_frontend(..., guard=g)` 单次作用域传递，ContextVar 隔离各阶段和嵌套调用，异常/正常退出均恢复作用域，不把 guard 储存在 AST/缓存/执行产物。`compile_checked`、`lower_checked`、`ir.check_ir` 也在其受控输入范围内按真实遍历收费。旧的无 guard 内存研究 API 保留；这不是承诺无 guard 也有实际宿主硬限。

- 数据：在同轮取得/复制源映射、核对项目对象、字符串/数值/顺序、JSON 原字节深度扫描、UTF-8/JSON 处理、实际 key/元素、JCS 序列化和源码 digest、导入图边及可达性遍历计入实际查看工作。原输出仍是 M1 规范字节，受控 JSON serializer 采用实际键排序并逐次支付两个被比较键的字节；未猜测一个 n·log n 的代替成本。
- 词法/解析：按原字节和实际扫描循环计费，含评论、字符串、坏字符、非法数字和 token 截断；每次 parser 前看、consume、节点构造以及生成器帧推动有检查点。完整逐模块 lex/parse → link 规则不变，静态深度错误不提前。
- 静态：实际 AST 克隆、访问/根节点、签名导入、DAG 边和拓扑处理、绑定/槽/作用域、shape、合一与类型域、literal/reason、封闭子树和编码测量遍历均有检查点；局部编译辅助、IR 栈和边、常量池表、输出字节同样计入。即使将来拒绝也先扣已进行的处理步；从零余额不能继续查名称或以 S_NAME 掩盖 I_HOST。G1 纯值只增加继承式计量，尤其 set/map 真正排序 comparator、重复相邻比较、contains/get 扫描和文本/bytes 操作；G2 VM library 不复用 G1 值语义。
- 操作开销采用每个真实访问至少一步、变量长度保守全字节计入（不因比较早停降低下限）；部分标准库实现（如 JSON/UTF-8、哈希、固定域精确数值及容器内部哈希查找）在调用边界按实际输入/输出及显式循环配额计费，不声称对 CPython 每条机器指令、内存分配或哈希冲突作完整逐条计数。不可变缓存/进程实现与实际排序比较工作可能使外部处理步总数不同于另一构建，处理步不是规范逻辑 W/M。实际物理内存/截止继续由外部监管器负责。

`python -B -m unittest discover -s tests -p test_g2_frontend_guard.py -v`：7/7 通过（7.237s）。

1. 按 6.3 原 CLI request+项目/源字节公式重建 cap−1 与 cap 两个实际本地受限编译请求，都 I_HOST，不产出目标 artifact；直接测试旧 compiler 前端余额极限同样拒绝。高预算恢复既有 S_NAME（全诊断六字段对照）。
2. 对词法 L_TOKEN、解析 S_PARSE、链接 M_CYCLE、超深静态 S_LIMIT、静态类型 S_TYPE、字面量 S_RANGE、隐藏闭合值 E_ZERO 和 set 重复 E_DUP，实测原未监管诊断，记录实际受控调用收据，完整刚好额度精确得到同诊断，少一步均 I_HOST；set重复验证观察真实 `values.make` 内排序比较回调，不以理论估计冒充。300层括号/循环在 parser/link 首个未支付事件可停止，后续正常请求无 guard 状态泄漏。真实正常编译的同额度/少一步也分别成功/I_HOST。
3. 全213固定正/负源码（165+10+30+3+5）均沿 guarded 路径跑过：138成功，10 lex、5 parse、4 link、56 static 拒绝，对照无 guard 编译原字节/完整诊断完全一致；其中三个旧 MOD 用例仅记录 code，按既有 S_NAME/static，M_LOCK/link 裁定对照，不篡改 oracle。T1a 1083及EX02 1199字节原件逐字节相同。既有 compiler 12/12（7.080s）。未将上述结果冒充 G2 VM/发布链、Windows 实机或 B4.5 所有平台硬监管验收。
