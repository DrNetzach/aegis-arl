# ARL G1-10｜r3 有效夹具与历史归档

当前唯一运行夹具目录：**fixtures/r3/**。有效规范入口：[G0-r3 有效规范](../docs/G0-r3-有效规范.md)，完整位置裁决：[G0-r3 二进制裁决](../docs/G0-r3-二进制裁决.md)，封存身份与独立复核：[夹具索引校验](../docs/G0-r3-夹具索引校验.md)。未被覆盖的 r1 母稿与 G0 的 r2 勘误保持有效，原 r2 派生是只读历史。

## 本轮物化

- r1/、g0/、r2/ 为旧档案；r2 的32件文件可独立重建，字节级对照一致。r3-binary/ 是独立代理的首诊断 oracle、新增完整 ARLB 及矩阵，不是被测实现输出。
- r3/ 共34文件：33项清单记录（32派生文件和 provenance.json），另有 SHA256SUMS.txt。语义 arl/0.6-r3，语言头 arl 0.6，六个协议 Schema 仍 /2；ISA1、cost1、arl.lib/1 不变。
- 213 个源码/多模块/迁移的新项目/快照及原始来源按原 r1/G0 重新物化；历史 AG 改名的6例和 r2 的其它既定源预期保持，源源文件与旧帧本身不变。源锁、规范项目摘要和快照身份按新语义复算。
- 182个独立 ARLB（原162、追加20），62合法、120拒绝；全部拒绝都有六字段唯一诊断预期、零授权/快照/规则/执行。既有162份包括异常容器只变 r1 中的两个 ASCII 数字；相对归档 r2 只变 semantics 的最后一位，HEAD、其它区和故意损坏的字节保持不变。旧107条的 oracle 以 r2 原产物摘要绑定；新增20条直接来自独立 r3 附件，不经被测编译器。数据结构/诊断预期被封存不代表执行通过。
- binary.jsonl、supplemental-binary.jsonl 为保留历史 ID；added-binary.jsonl 为20条新增；binary-diagnostics.jsonl 保存107条完整独立旧样本裁决；coverage-reference.jsonl 为29条有效 r3 矩阵，宿主 host-recipes.jsonl 保留7个 ID 并解除 EX02 历史缺夹具标记（执行仍 not_run）。
- EX02 的 archived_source_row、prior_effective_source_row、effective_source_row 分开证明 r1、r2、r3 行的摘要；当前 anchor、project 与 snapshot 不混用旧指针，预算不随等长身份变化。最小样本 1083/300 byte、W57/M7511，冲突样本1199/172 byte，合并前W55/M6907；均是独立算式预期。
- provenance.json 每个用例的身份链含对应原文件 SHA；r3 有效规范文件 SHA、独立三个 oracle SHA 与有效矩阵绑定。所有派生均 actual=not_run，G1 其他测试报告独立生成实际运行结果；本目录不能授权真实设备读取或替代 G2/G3。

## 独立检查

在本副本对 r1/r2/r3 37/31/33 项摘要校验；213 源项目与快照锁独立重算，162 r2→r3 一字节变化，182字节码的62/120计数、120拒绝的六字段和零执行信息，最小 report/replay/manifest/full artifact 的摘要链、EX02 三份源行及费用独立复算；六个 Schema 元定义及六个最小示例结构核验。将两个目标版本重新物化到一次性临时目录后，r2 32件与 r3 34件均逐字节相同，临时目录自动清除。未执行任何 ARLB。

## 复现（只接受不存在的目标目录）

进入 G1-r3 工作目录：

    python -B fixtures/materialize.py fixtures/r1 fixtures/g0 fixtures/r3-reproduction

显式重建旧版历史（不要指定实际 r2 目录）：

    python -B fixtures/materialize.py fixtures/r1 fixtures/g0 fixtures/r2-reproduction --revision r2

r3 读取同目录 r3-binary、旧 r2 和 docs 中有效规范，失败的独占暂存自动移除，成功才发布新目录。历史产物不就地迁移或重新贴标。解析和实际验收另按新的脚本执行。

下列内容保留为原 G1-r2 历史 README，描述旧版本当时实现与记录，不是当前 r3 验收结果。


# G1-10｜ARL 0.6-r2 固定输入、身份与独立夹具

## 已完成

- 本目录是仅供合成验收的 r2 数据集；不是已签发的软件包或被测工具输出。
- arl6/data.py 实现 M1 限定 JCS（UTF-8、整数域、ASCII 对象键、深度、重复键、字节上限及逐字节编码）、项目源锁/规范化、模块依赖拓扑、field 类型和权限声明结构、M4 完整行校验和只读投影、M3 合成权限精确包含与预算限额。
- 项目结构验证、源码解析、模块链接、静态类型/refs 检查分开。编译入口先 validate_project(..., check_graph=False)，随后完成 lex/parse，再检查依赖及源码中的真实 imports/rules/fields。嵌入式无源码检查必须明确 embedded=True，不能宣称重验源码。
- validate_snapshot 返回递归不可变 projection（MappingProxyType 和 tuple），已知值才带值，证据 rows 不含 key/value；partial=True 是合法快照的预停，不可进入求值。所有结构、时序、顺序、字段、来源、值和覆盖检查完成后才产生投影。
- authorize_test 仅接受 mode=test 与明确 synthetic grants；返回精确请求集合（额外授权不能扩大静态请求集）及有效预算。不接任何设备、真实进程、网络、外部适配器、密钥、信任根或生产入口。

## 目录

- r1/：旧 0.6-r1 完整母稿，38 个文件字节原样复制。
- g0/：G0 冻结交接、独立复核及附件（原目录结构保留），19 文件字节原样复制。源档案均保留，原桌面目录不修改。
- r2/：32 文件，含 6 个 /2 协议 Schema、源/多模块/迁移夹具和完整二进制、最小参考组、预算/合同、benchmark、冲突费用锚点、覆盖矩阵/宿主配方、来源账和摘要。
- materialize.py：独立离线生成器，读取 r1 与 g0 档案，在不存在的目标目录内采用 exclusive-create 写入；不会重写旧文件。生成器不调用被测 lexer/compiler/VM，不签名，也不从被测实现推导期望。

r2 的身份固定为 language=0.6, semantics=arl/0.6-r2, isa=1, cost=1, library=arl.lib/1。六个 JSON protocol schema 升为 /2。源码头仍为 arl 0.6;。Schema 的约束常量显式替换，其他约束沿用审定稿。旧独立夹具的某个样本不能冒用 r2 身份。

### r2 衍生方法和负例保真

1. 源码/锁：213 个可独立绑定的项目及快照（原 165 单模块、10 多模块、5 迁移；补充 30 单模块、3 多模块），逐模块校验旧源码摘要；仅 6 个 AG 用例受新发现的原始夹具问题授权改名（保留词 first 改为 first_rule），并同步源码、project.rules、expect.order 和摘要。其他源保持原始字符/字节。G0 对应的 field_reason、verdicts 和覆盖补充已明示写入新期望。旧五条迁移仍只验证判词投影，不声称已完成审阅 C3 全流程。
2. 二进制：原 17 + 补充 145，共 162 完整 ARLB。逐条解析 32 字节头之后的 canonical META JSON，重建 META.project 的 schema 与 semantics 绑定。两处各一个 ASCII 数字变化，长度相同；每条记录公开两处 byte offset、旧/新项目摘要和产物摘要。证明 HEAD 及 META 后面的所有原字节完全一致：损坏魔数、截断、错误区长、非法 opcode 等原先故意制造的负例均保留，不因升级身份被修复。包括四个 G0 已裁定的首码，实际验证/执行仍属 G2。覆盖表中 PEND 开头仅为历史稳定 ID；这四条 r2 supplemental-binary 期望不再 pending。
3. 最小参考组：原独立 ARLB 结构与所有区长不变（1083 byte），快照保持 300 byte；故逻辑预算 W=57, M=7511 的冻结锚点不变，仍是独立预期而非运行结论。报告 oracle/tool 标签用 r2，project/snapshot/artifact/report/replay/manifest 绑定重算；policy.test 原字节不改变。unsigned manifest 和空 trust 中的全零身份只是无权占位，不能用于真实签发。
4. EX02 冲突锚点：独立 ARLB 1199 byte，快照 172 byte，META 与原 S4-TT 的 r2 project 对齐，合并前 W55/M6907。合并阈值 W55/57→I_WORK spent55，W58/59→E_CONFLICT spent58；四条都是冻结人工 oracle，不是 VM 实际执行。
5. R2 contracts 对 P4-expired/P4-down 的替换、环境明确称为合成测试上下文；对应的其余来源见原 G0 勘误。两个 benchmark 仅保留候选同义布尔判词负载，不是性能证据。
6. provenance.json 记录 375 个带身份的逐用例来源（213 源/迁移/多模块 +162 字节码），每份派生文件的来源摘要和相应限制；预算9条、合同19条、两个 benchmark 及 EX02 单独保存在固定文件。宿主配方和覆盖表为原样引用，不冒充新运行日志。SHA256SUMS.txt 封存其余31份 r2 文件；清单自身 SHA-256 为 a396c2eba119785d2a247bb225a62af6c968baf597b51bd074a1f2b72f7b377c。

## 实测与边界

Windows Python 3.12.10，执行：
    python -B -m unittest discover -s tests -p test_data.py -v

14/14 unittest 通过，覆盖包括：
- 213 个源/多模块/迁移项目绑定；其中 6 个故意畸形的快照以预期的 N_ORDER/N_SOURCE/N_VALUE/N_TIME 拒绝，合法 partial 独立检查。
- 162 个二进制旧新两处字节差分、哈希及原坏字节保真；这不是 B4 或 VM 通过。
- 8/19 个合同用例（M3-deny、M3-scope、M1-lock、M1-loop、M4-time、M4-row、M4-project、M4-extra）；剩余 11 个为 R2 报告 6、R3 重放 1、P1 发行 2、P4 信任 2，未在本数据模块冒充通过；由报告/重放/产物绑定/信任阶段分别复核。
- UTF-8/JCS 非规范数字、重复名、代理项、超深、尾随、原始字节限制、严格类型域、版本、源锁、图、快照不变性、授权隔离、r2 文件清单及独立最小锚点。
- 另用本机已安装 jsonschema 的 Draft2020-12 复核六份 Schema 定义，以及436个实例：216 project、216 snapshot、report/manifest/trust/replay 各1，均通过；这只验证结构，不替代跨项语义或真实信任。
- 原 r1 档案38件和原 G0 档案19件逐文件SHA-256完全一致；新最小 project SHA-256 为 68f1c8de2ff46658e8a34eb44d034218ba434e4d1787efe21a069220dd5d3763，snapshot 为 cb69aedb30f6fd1c7472207d0d261bddf238bbfc7437264c3707334ab575f2fb。

未在 G1-10 运行 bytecode verifier 或 VM，未做真实采集、外部授权判断、正式密码验签、私有包、公钥签发、真实时钟、物理资源监管或性能测量。所有预期不因结构检查而变成 passed，后端测试应在自己的记录中另报实际结果。G2 负责独立验证器与 VM 对全部正/负字节码和预算的运行；G3 发行安全仍关闭。

### 复现（仅在全新的输出目录）

进入 G1 工作目录后，使用以下命令产生一份独立测试集供比较，不覆盖已冻结 r2：
    python -B fixtures/materialize.py fixtures/r1 fixtures/g0 fixtures/r2-reproduction

原始档案、schema、逻辑身份及产物摘要以实际字节为准。来源文件索引用生成平台的相对路径呈现；不将索引字符串解释为用户路径或外部权限。
