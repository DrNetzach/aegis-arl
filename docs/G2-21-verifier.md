# G2-21｜ARLB/1 独立验证器（0.6-r3）

## 入口与信任边界

文件：arl6/g2/verifier.py、verify_tables.py、verify_stack.py。入口：

    from arl6.g2.verifier import verify, is_verified
    verified = verify(raw_bytes, supervisor=guard)

verify 接收原始不可变 bytes；不会接收编译器 IR、活动 AST、运行快照或既有判定结果。默认无 supervisor 仅供隔离的单测；正式 G2 的受监管入口应传 G2-23 的 Guard，内部按实际处理路径调用 step(count,path="arlb",phase="verify")，其 step 自带 host_check。局部处理步/30秒防线是保守研究限额，并非 B5 逻辑工作量，也不称物理内存监管；G2-23 外部进程的硬时间/内存边界仍独立必要。未产生真实密钥、信任结论、设备采集、宿主探测或生产许可。

VerifiedProgram 为 frozen + slots 对象，其 raw、project、types、constants、funcs、rules、instructions 均不可变；结构和索引保留原协议。artifact / artifact_digest 是完整原字节 SHA-256；project_id 是归一项目 JCS SHA-256；byte_size、section_lengths 对应原头。functions 为 funcs 的只读别名。instructions[fi] 按本函数实际 pc 增序，Instruction 含 pc/op/args/size/name，cost_class 从固定操作码的 B3/B5 费用式独立导出（动态 p/q/k/argc 由计量/VM 决定）。is_verified 只认 verify 实际登记的对象，重新构造、复制 dataclass 或提交裸 Mapping 不取得资格；此是公开 API 防误用，不声称在任意敌意 Python 代码同进程下代替沙箱。

此模块不读文件、不执行 VM、不调用授权或快照验证，不从 bundle 中授予权限。它不识别任何 fixture ID、预期错误码列表或固定样本哈希作为通过条件。只重用 G1 已审计的通用 M1 协议 JCS/工程锁/标量域代码及统一 ArlError；ISA 的解码、结构配对、栈型/局部、链接、DAG、引用和常量表重建均从原始 ARLB 独立实现，不导入 compiler、IR、AST 或参考求值器。无源字节码只能证明嵌入的结构身份和安全机型，不声称验证了锁所指的原始源码、静态闭合值或被降低消除的括号深度。

## 固定阶段顺序

1. verify_tables：先长度上限、魔数、格式版本、总长度、五个区长度及严格 JCS（UTF-8 / 无BOM / 无重复键 / ASCII规定键 / 限定整数 / 深度 / 逐字节相等）；以 M1 校验完整嵌入项目（embedded=True 且无源）。函数/槽/常量/规则表完全封闭、无额外字段；范围、类型索引、函数offset/size完整覆盖；布尔数值不混。项目版本错 V_VERSION，其他字节码表编码/形状/嵌入锁结构错 B_FORMAT。
2. verify_stack.decode：整个程序以函数/PC 顺序解码 29 操作码，固定宽度及立即数约束；未分配 B_OPCODE、截断 B_TRUNC、非法参数/索引 B_OPERAND，优先于其他函数中的结构、类型、链接错误。
3. verify_stack.structure：检查 SC/FOR 的 end 指向配对后首条，空右式、孤结束、交叉、错回边、高度层级及尾 RET；结构失败 B_FLOW。即使恒定短路或已知空集合也全检查。结构检查不假装执行右式/循环。
4. verify_stack.analyze_types：在声明槽顺序、循环活性、精确静态类型和栈高上模拟机型；SC 右区保护完整入口栈前缀；NEXT 所属局部失活，空/非空循环路径同结构；无下溢、读未初始化、非法更新、额外返回栈或声明峰值错误。独立计算每个表达式的降低树深，不求值。B_STACK→B_TYPE→B_LOCAL 在各个相应操作中按明确归责执行，并记录供较后 B_LIMIT 使用的深度位置。
5. verifier：在上述全程序阶段均正确后，分别全遍 B_LINK→B_CYCLE→B_REFS→B_LIMIT→B_FORMAT 规范池/顺序。先 RULE 指向的 FUNC 角色、孤 condition 和模块/库导入、可见性/纯度；再非递归有序 DFS 首回边、每规则字段和项目字段并集；再机器可验证的 L3 参数/声明/普通函数/调用帧/表达式深度；最终规范 CONST 按首用去重顺序、完整 type 表和函数顺序。CONST 等值分组通过有界排序和整数组号，不要求靠任意攻击输入哈希无碰撞。调用图不会展开运行次数或做递归求值。

表/头诊断从可信原始字节定位，byte 为绝对 JCS 值起点或确切头位置；缺失字段/不可信位置为 null；指令故障 path=arlb/code, function=函数索引, pc=函数内原始指令首字节, byte=null。不引用旧 focus_site 认定首错。所有定位均依当前 r3 有效规范第6节；实际执行错误及真实资源费仍为独立的 VM/计量责任。

## Linux 云端实测

    python -B -m unittest discover -s tests -p test_g2_verifier.py -v

18/18 unittest 通过（包含多组独立 subtest，不能相加成“独立测试组总数”）。

- 固定 r3 的182枚完整二进制均校验各自 SHA：62/62 accept、120/120 reject；120条精确比对独立冻结的 phase/code/path/byte/function/pc，全部一致。无语料 ID/哈希白名单；未改任何冻结夹具。
- 原最小独立 ARLB（1083 byte）的全部1083个真前缀、8MiB+1 长度样本均 B_FORMAT。额外变异包括重复JCS键/非规范空白/BOM、格式和语义版本、布尔参数、未知/缺失字段、重复及未使用常量、池首用顺序、type排序、未定义槽、maxStack错误、非相邻模块调用限制，以及跨函数多故障优先（后来解码故障压过早先结构故障，后来结构故障压过早先栈故障）、B_LINK 压过 refs、图环压过 refs。
- 实测1800次确定种子 0xA621 的单bit独立内存变异观察：1717拒绝、83接受、0未封装异常。变异可改变不影响机型的 opaque 锁或合法值，故这里只报告异常稳定性，不宣称所有变异应该拒绝，亦不推断 verifier 已完备。
- 独立编译器交叉：213固定源/多模块/迁移输入中，75个应在源阶段拒绝的 oracle code准确，138份实际编译器产物都通过独立 verify；独立最小ARLB与源编译结果逐字节相同。
- N1 对照：0/63层括号源码生成同一个 CODE 形状而嵌入项目锁不同，两者通过。64层源码在前端 S_LIMIT；人工构造只更换 opaque 源锁的同机型二进制仍可由裸验证器接受，不能把它当作真实编译物。64 NOT 链使机器表达式65层时 B_LIMIT f0@66。
- 合法裸字节码含将来 E_ZERO 的除法仍验证通过（验证器不求值）。同类型动态故障留给 VM。
- 显式监测正/负例路径中 data.authorize_test 和 data.validate_snapshot 均未调用。验证结构通过不等于已授权、读取了数据或执行过规则。单步过少的真实 Guard 拒绝 I_HOST，充分 Guard 可验证并消耗处理步。借此验证处理步的传递，未测物理硬限；后者属于 G2-23。
- 原字节、嵌入映射、指令及引用表不可变；dataclass clone 不能冒充登记对象。

本轮未声称通过 Windows 实机、跨区域/时区重复验证、完整 VM 差分、B5 逻辑计费或正式发行。各后续模块须单独验收。尤其是已验证产物仍需经明确合成策略授权后才可绑定快照；生产信任路径继续关闭。

