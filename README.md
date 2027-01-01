# ARL

> **研究预览分支（2027-01-02）：** 本分支新增显式 Linux G2 预准备实验；下方既有文档中的旧版测量与验收记录不自动继承。当前构建的实际验收和限制见 [实验说明](docs/PREPARED-RESEARCH.md) 与 [验证汇总](docs/PREPARED-VALIDATION.json)。


**可审计、确定性的离线规则语言。**  
[English](README.en.md) · [快速开始](docs/QUICKSTART.md) · [语言入门](docs/LANGUAGE.md) · [实测性能](docs/PERFORMANCE.md)

> ARL 0.6 开发者预览（Developer Preview）。面向规则语言开发、验证和研究，不是正式稳定/生产发行版。项目自身材料采用 MITNC-1.1（源码可用许可，不是 OSI 开源许可）；第三方许可单独保留。

ARL（Aegis Rule Language）把一条判断拆成明确、可检查的步骤：**编写规则 → 静态检查 → 授权输入 → 执行 → 输出报告**。规则不自己探查外部系统，而是消费调用者明确提供的项目、策略和快照。输入不足、不可用或矛盾是正式的结果状态，不应被偷偷当作正常。

```arl
arl 0.6;
rule check {
    when yes: env.flag result normal reason "set";
    otherwise result abnormal reason "clear";
    uncertain result unknown reason "unavailable";
    evidence [env.flag];
}
```

> 上例为随包冻结的合成布尔字段，不对应真实设备、人员或游戏。normal 仅说明该规则的已授权输入满足条件；abnormal 是复查提示，不是作弊证据；unknown 表示不能得出充分判断。

## 从哪里开始？

- **第一次学。** 下载[双语学习包](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Tools-0.2.0-Preview-Beginner-Study-Pack.zip)，解压后读入门指南。打开 `editor/` 里的 HTML，再从 `examples/` 选一个例子。指南里的结果是手算示意。
- **离线写规则。** 用浏览器打开[单文件编辑器](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Editor-Lab-tools-v0.2.0-preview.html)，写好后导出 `.arl`。用 VS Code 可装[语法扩展](https://github.com/DrNetzach/aegis-arl/releases/download/syntax-v0.1.0-preview/arl-syntax-0.1.0.vsix)。这两种写法都不用 Python，也都不运行规则。
- **想看到运行结果。** 下载 Studio IDE（[Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Windows-x64.zip) / [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Linux-x64.zip)）。先装 CPython 3.12 x64（含 venv、ensurepip），完整解压到可写的新目录。Windows 请选短路径，例如 `C:\ARL`，确保 IDE 内层 `kit` 目录的完整路径不超过 100 个字符。双击 `Learn.cmd`，Linux 运行 `sh Learn.sh`。第一课点「运行」。第二课把重试次数从 2 改成 5 再运行，超过 3 次就会提示复查。退出前另存项目。
- **在终端里使用。** 下载 [ARL CLI 0.1.0-preview.2](https://github.com/DrNetzach/aegis-arl/releases/tag/cli-v0.1.0-preview.2)（[Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Windows-x64.zip) / [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Linux-x64.zip)），按[命令行入门](docs/ECOSYSTEM.md#cli-start)完成本地离线安装后运行 `arl learn`。CLI 有独立版本号，使用冻结的 ARL 0.6 引擎。
- **编译、验证或集成。** 下载[语言核心 0.6 开发者预览](https://github.com/DrNetzach/aegis-arl/releases/download/v0.6.0-preview/ARL-0.6-Developer-Preview-74622a7f-MITNC-1.1.zip)，按[快速开始](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/QUICKSTART.md)运行随包示例。

工具单独编号。查看[平台要求、工作台与版本兼容性](docs/ECOSYSTEM.md)。

## 为什么设计 ARL？

- **规则和采集分离**：通过声明式字段、来源、类型、有效时间和授权策略界定输入；规则本身不读系统、游戏或网络。
- **可验证的语言**：前端检查源级约束，编译器输出固定格式字节码（ARLB），独立验证器检查字节码结构和类型，再交给受限 VM。
- **有边界的资源**：逻辑工作量和语义内存预算与宿主物理指标分开；类型、控制结构、循环上限及中断语义均显式约定。
- **结果可复核**：输出结构化报告、诊断、来源引用和覆盖情况；有限上下文验证不冒充真实观测、授权或生产签名。

## 五分钟上手

准备 CPython 3.12 和与本平台匹配的已验证六项运行依赖（见 [安装、详细步骤与三态示例](docs/QUICKSTART.md)）。在含 `arl6/` 和 `fixtures/` 的源码根中，用普通 Python 运行：

```shell
python -B -m arl6 version
python -B -m arl6.g2 version
python -B -m arl6 check --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl
python -B -m arl6 run --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
python -B -m arl6.g2 compile --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --output ../arl-demo.arlb
python -B -m arl6.g2 verify --artifact ../arl-demo.arlb
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
```

选择未占用的输出文件路径。不要使用 `python -O`，不要单独复制 `arl6/`（Schema 和夹具也需要），不要随意转换源码换行。正常样例末端为 `status: completed, overall: normal`，冻结 ARLB 为 1,083 字节。逻辑 `work=57, memory=7511` 不是物理时间或进程内存。

## 架构和身份

| 层 | 作用和当前入口 |
|---|---|
| G0 | 规范、固定输入、期望诊断与字节级 oracle |
| G1 | 词法/语法/静态约束、源级参考解释；`python -m arl6` |
| G2 | 编译、独立字节码验证、VM、报告与受限重放；`python -m arl6.g2` |
| G3（实验） | 信任、发行包和跨平台监管研究；仅明确实验入口、合成数据，不开放生产签发 |
| G4 | 独立矩阵、耐久、发布复现验证；结论须绑定具体构建和环境 |

语言头：`arl 0.6;`；语义协议：`arl/0.6-r3`；字节码容器/ISA/成本版本：1；库：`arl.lib/1`。r4 是勘误研究文档编号，**不是**新的 wire 版本。ARLB 不是 EXE，也不是通用系统编程语言或原生汇编。

## 测量与支持边界

已记录的 32d6832b 候选实机 Docker 60 分钟工程测量完成 3600/3600 槽，无语义错误、漏槽或超期；单规则 VM p95 0.294 ms，128 规则全链 p95 169.537 ms，进程峰值 RSS 38.34 MiB。独立 10,000 次预编译最小样例实测 153.67 批/s。详细条件、其他样例、限制和构建 SHA 见 [历史实测报告](docs/PERFORMANCE.md)。这些数字不是所有平台/工作负载的承诺，也不自动移用于后续构建。

- 已验证 G1/G2 入口在指定 Windows、Linux Python 环境中运行；没有跨平台持续服务/生产容量承诺。原生可选组件、历史 Rust 后端、实验原生密码学依赖不在这个源码包内。
- G3 公开复现须有该候选的明确依赖、固定输入和实际运行证据；只看到脚本或编译通过不算整套通过。详见 [兼容性与复现范围](COMPATIBILITY.md)。
- 不包含真实环境采集、反作弊客户端、生产信任根、强制处罚、隐藏监控或外挂识别数据库。不要由此判断个人行为。
- 生产签发保持关闭；实验信任和签名夹具不授予实际权限。

## 文档和贡献

- [详细离线上手](docs/QUICKSTART.md) / [English quickstart](docs/QUICKSTART.en.md)
- [语言概念、语法与类型](docs/LANGUAGE.md)
- [有效规范入口](docs/G0-r3-有效规范.md) / [r4 勘误草案](spec/r4-errata.md)
- [兼容性](COMPATIBILITY.md) · [发布说明](docs/RELEASE-NOTES.md) · [安全边界和报告指南](SECURITY.md)
- [G3 隔离实验迁移和复现](MIGRATION.md) · [第三方声明](THIRD-PARTY-NOTICES.md)
- 各阶段实验、失败和迭代整理为独立研发证据发行附件，按版本/构建标注保留范围。

项目许可：[MIT + No Capture License 1.1](LICENSE)（SPDX: LicenseRef-MITNC-1.1）。它不是普通 MIT，也不是禁止一般商业使用的 NonCommercial 条款；请阅读完整授权条件与[许可适用范围](LICENSE-SCOPE.md)。外部贡献在权利人确定发行形式与安全联络机制之前暂不开放。

## 开发者的话

在 ARL 这门语言上，我确实花了不少心思。

我并不是为了标新立异，也不想单纯地重复造轮子。这个项目的起点其实很简单：我想做一套专门用于环境监测的语言，而《三角洲行动》里那些把我打到红温的外挂，更是让我下定决心把这个想法变成现实。

目前，我已经实现了语言的核心、编译器和运行时，与之配套的反作弊软件仍在开发中。我希望有朝一日，ARL 能成为一把利剑，狠狠刺向那些破坏游戏公平的外挂。如果有游戏官方团队看到这个项目，我也很期待有机会与他们交流合作。当然，这或许只是我现在的一点妄想（笑）。

我希望各位开发者能够借助这门语言，更方便地开发出更多优秀的反作弊工具。但 ARL 的用途并不局限于反作弊。

作为一门字节码编译型的声明式领域专用语言，ARL 的核心是基于结构化证据进行确定性判断，并严格约束执行资源。只要具备相应的运行环境与数据接口，这套规则系统就有机会应用到更广泛的软件和硬件环境中。

目前，我们已经完成了 Windows 与 Linux 平台的适配和相应测试。未来，我还希望探索便携式 U 盘部署、单片机和嵌入式设备等方向，让环境检测真正成为一种轻量、独立、可模块化的能力。

最后，希望大家在使用或者研究 ARL 的时候，不要忘记：这门语言最初，诞生于一个被外挂打到红温、却依然相信公平竞技值得守护的玩家。

## 特别感谢

感谢那位为这个项目提供技术支持的兄弟，感谢我的对象，也感谢一路陪我讨论、开发、测试和反复推翻重来的 AI 团队。

ARL 能够从一个突发奇想走到今天，离不开你们的帮助。

非常感谢。

## 2027-01-02：预准备运行研究分支

本分支是 **可信 Linux G2 显式实验**，不改变默认运行方式。重复任务可提前验证静态工件；每次动态安全检查保留。普通 Linux 和 Windows 实验室门禁以及跨平台 11,232 项一致性已通过；不宣称 Windows 加速或生产签发。详见 [实验说明与局限](docs/PREPARED-RESEARCH.md) 和 [验证汇总](docs/PREPARED-VALIDATION.json)。
