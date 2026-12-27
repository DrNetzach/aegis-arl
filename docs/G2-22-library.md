# G2-22｜独立运行值、三层库与合成授权

适用：ARL `arl/0.6-r3`、ISA/cost 1、library `arl.lib/1`；依 S1–S5、M1–M4、G0 r2 勘误（尤其 U 及优先域错）、G0-r3 有效规范的 N4/N5。G2 仅为合成离线 VM，**不是生产授权、真实采集、发版签名或原生代码加载能力**。

## 一、接口和独立性

`arl6/g2/library.py` 只依赖标准库和公共 ArlError。与 G1 `arl6.values`、`reference`、AST 解释器无任何运行求值调用。数据类型不可变，槽 `Value(type,data)`：Known bool 为布尔、verdict 为明确枚举、整数/定点为精确 Python int（结果域逐步检查）、string 为 Unicode 标量串、bytes 为字节；list/set 为元素 tuple，map 为有序 (key,value) tuple；U 为无有效载荷的 None。Known(verdict.unknown) 不等于 U。同型约束违背为内部错误 E_INTERNAL，不提供隐式转换。

公开纯值接口 `known`、`unknown`、`decode_value`、`encode_value`、`truth`、`unary`、`binary`、`make`、`builtin`、`payload`。VM MAKE 的 map 输入为扁平 k,v,... 栈序；库完成已知键重复检查和有序化。BUILTIN 18 个固定 ID; t/m 仅限合法常量，未用参数 FF 或 None。READ/MISS 不属于通用纯函数调用。

- 整数除法向零截断；MIN/−1 的除法/余数均检查商 E_OVERFLOW。定点采用受类型约束的精确有界整数中间量，不使用浮点；5 种舍入均只在结果目标尺度取整后查 i64。
- K3 完整真值表，VM 决定短路；库只合并已求值槽。预先可确定域错仅按 r2 冻结的零分母、已知空集合的 at/get、at 已知越界于 [0,4096) 与已知重复；其余 U 传播。已知聚合值不可含 U。
- 容器构造数目、值域、类型与顺序双层约束：验证器预检；运行函数防御性检查。重复检测采用排序相邻比较，不隐式去重；map 键先于值，VM 左到右求值。Unicode 严格字节及标量、禁码、大小界限；无区域/路径解释。
- 每个原语只抛标准诊断码，不生成业务报告、不接触外部输入。VM 负责精确位置和每次收费；payload 是 B5 P(x) 的字节计量。

## 二、合成授权与固定快照

`arl6/g2/host.py` 依赖 G2 独立 verifier 的 `is_verified` 封印及冻结的 project/ARLB 字节；共享 `arl6.data` 的严格 JCS/结构/授权/M4 处理，不使用 G1 求值逻辑。

```python
# controller must do this before reading the explicit offline fixture:
session = host.authorize(verified, synthetic_policy_bytes)
# authorization succeeded; controller may now obtain fixed bytes
bound = session.bind_snapshot(snapshot_bytes)
result = vm.run(bound)
```

普通入口严禁路径、任意 loader/callback、适配器调用、设备/网络/时钟/随机/系统数据。固定 Python dict 仅测试便利形状，不允许自定义 Mapping 或其他动态值。外部入口使用严格 JCS bytes。前置授权必须先于控制器打开快照文件；host 自身没有打开快照文件或执行加载器的 API。只认可 mode test；授权失败首错、预算错误字段、数据库/adapter/expiry 及完整请求包含沿 N5 顺序。

Session 仅可绑定一次（失败亦消费）；BoundContext 仅可被 VM claim 一次。冻结只读 project_id、artifact_digest/id、policy_id、snapshot_id、snapshot_size、row_count、as_of_ms、effective limits、evidence、partial；校验实际内容摘要和身份绑定，不接受可自由拼接的表或重新声明的对象。进程内 weak identity registry 防止正常接口误用、克隆或令牌拆换；不能将 Python 进程内边界误称抗任意恶意 Python 代码的沙箱。实际宿主隔离由 G2 supervisor 独立承担。

M4 全量校验后才投影。非 partial 的固定投影每字段只解码一次，READ/MISS 共享不可变已准备槽，不因重复读取长集合进行隐式复制；partial 不准备值。READ：known 解码为真值，其余 U；MISS：missing 真，known 假，其余 U。按规范优先 conflict（含过期不同值）再 stale 再 unavailable；缺席不同于 unsupported。证据仅提供精简元数据，不暴露 value。VM 按已付费 READ/MISS 决定实际 reads；所有静态字段的全部有效记录仍保留。partial 整批预终止且保留覆盖元数据，零规则/零费用；无非法行被较早 partial 掩盖。

## 三、可复验独立证据

`python -B -m unittest discover -s tests -p 'test_g2_library.py' -v`：7 方法全部通过。四整数域边界的 Fraction 截断 oracle；1000 对尺度/目标组合、15种固定数运算/模式；18 固定内建已知值及逐实参 U；K3、允许的先验故障、集合排序/重复/容量、文本和有效载荷、严格 wire 编解码。

`python -B -m unittest discover -s tests -p 'test_g2_host.py' -v`：6 方法全部通过。真实独立 verifier 通过冻结 minimal ARLB；拒伪封印、策略顺序和零快照读取、同轮冻结/克隆/拼接/复用、旧投影拒绝、真实列表八次读取只解码一次、M4 missing/stale/conflict/unavailable/known、partial 与非法行。合成 M4-partial 通过 compiler+verifier+VM；I_PARTIAL/零规则/零逻辑费用。固定 minimal ARLB+policy+snapshot 已实跑得到 normal、W=57、M=7511，独立锚点一致。库单测不依赖 G1 运算。测试均无跳过、不触碰设备、不开网络、不签发，也不做物理内存耗尽压力注入。

G2-22 不宣告 G2 整体通过：完整字节码错误首错、超时/宿主守卫、独立 VM 费用与报告/重放矩阵等由其他 G2 模块独立验收。

