# ARL 语言入门 / Language tour

这是面向初次接触 ARL 的简要说明，正式语法和细节以 [有效 r3 规范](G0-r3-有效规范.md) 指向的规范及 [L1–L4 源码与静态语义](../fixtures/r1/01-源码与静态语义.md) 为准。This is a tour, not a replacement for the normative grammar.

## 识别一个规则 / Read a rule

以下是 [minimal.arl](../fixtures/r3/minimal.arl) 的实际内容，而不是新造的伪语法：

```arl
arl 0.6;
rule check {
    when yes: env.flag result normal reason "set";
    otherwise result abnormal reason "clear";
    uncertain result unknown reason "unavailable";
    evidence [env.flag];
}
```

- `arl 0.6;` / language identity, checked explicitly.
- `rule check { ... }` / declares a named evaluation rule.
- `when yes:` / gives this condition the stable label `yes`. The expression below tests the already-authorized field, not a live device.
- `result normal`, `otherwise ... abnormal`, `uncertain ... unknown` / explicitly distinguishes a satisfied condition, a review condition, and insufficient knowledge.
- `evidence [env.flag]` / declares the exact static union of referenced fields. Authorization and actual reads are separate.

## 简化文法 / A short grammar

```ebnf
file = "arl" "0.6" ";" { importDecl } { function | ruleDecl } EOF ;
ruleDecl = "rule" id "{" [ "applies" expr ";" ]
           branch { branch } "otherwise" outcome
           "uncertain" "result" "unknown" "reason" string ";"
           "evidence" "[" [ field { "," field } ] "]" ";" "}" ;
branch = "when" id ":" expr outcome ;
outcome = "result" verdictLit "reason" string ";" ;
field = "env" "." external ;
verdictLit = "normal" | "abnormal" | "unknown" ;
```

这里只摘取与例子相关的正式语法。更多函数及表达式文法见 L2。ARL 独立语法使用花括号和显式分号，不是 Python 或 JavaScript 方言；用户可以采用项目锁定的 `snake_case` 或 `lower_camel_case` 英文命名风格，但不能把整段其他语言当作 ARL。标识符不折叠大小写，源文件和模块名称绑定精确内容摘要。

## 类型与执行 / Types and execution

| 群组 | Types / Meaning |
|---|---|
| 布尔、结论 | `bool` (T/F, may evaluate to U without sufficient evidence), `verdict` (normal/abnormal/unknown, not interchangeable with bool) |
| 整数 | `int` = `i64`; `i32`, `i64`, `u32`, `u64`; fixed bounds rather than Python's unbounded integers |
| 定点 | `fixed<s>`, specified decimal scale 0–9; type and checked operations matter |
| 文本与字节 | `string`, `bytes` |
| 容器 | `list<T>`, `set<T>`, `map<K,V>` for scalar types; ordering, uniqueness and declared limits are significant |

支持显式类型、普通函数、`let`（不可重绑）、`var`（可在同型内重绑）、逻辑/比较/算术运算、静态可见调用、有限循环。`for ... in ... limit N` 要求完整循环能在限制内完成；`sample first` 显式标记抽样，不能冒充完整覆盖。没有任意系统调用、动态派发、递归、任意跳转、break/continue；函数不能直接读取 env。具体合法语句、类型和首错顺序以规范为准。

ARL is a bounded DSL, not a host-language interpreter. Conditions must respect the declaration and policy; unknown observations cannot be erased by treating them as false. Rule verdicts and execution status are independent; incomplete or errored aggregate evaluation does not establish normal/abnormal. A sampled evaluation applies only to the selected coverage.

### 定界例子 / Example of bounded evaluation

下面是入门语法说明，非一个附带项目清单的独立可执行样例。它展示普通函数、参数、返回值和 `when` 条件的结构：

```arl
arl 0.6;
fn within_limit(count: int, maximum: int) -> bool {
    return count <= maximum;
}
rule check {
    when within: within_limit(env.flag_count, 5) result normal reason "within";
    otherwise result abnormal reason "review";
    uncertain result unknown reason "unavailable";
    evidence [env.flag_count];
}
```

此示例需要一个单独项目锁、字段/来源/类型声明及合成测试策略和快照。不能直接覆盖已有 minimal.arl；已有项目的源码摘要会使它被拒绝。The runnable, byte-locked example is the smallest Boolean sample in the quickstart.

## 声明、授权与报告 / Declarations, policy and reports

1. `project.json` defines the frozen module digests, entry rule IDs, field contract, library and budgets.
2. `policy.test.json` supplies explicit lab-mode grants and resource limits; it is not production authority.
3. `snapshot.json` supplies observations and their source identities/ages. Incomplete, stale, unsupported, unavailable and contradictory data are not proof of misconduct.
4. Source checking and authorization must happen before consuming the snapshot. G2 verifies executable structure independently; absence of source means the verifier cannot attest facts only present in source.
5. The emitted report separates execution status, verdicts, diagnostics, evidence references, coverage and resources. Valid structure or logical consistency with limited context is not proof that a real observation happened, who provided it, or that it was signed by an authorized issuer.

适用范围为离线合成规则研究，不包括设备扫描、系统监控、外挂判定、个人行为归因或生产签发。
