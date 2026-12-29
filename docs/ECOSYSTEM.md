# ARL 工具与兼容性 / Tools and compatibility

[中文首页](../README.md) · [English home](../README.en.md)

**ARL 是一门离线规则语言。** 你写条件、提供输入，ARL 按规则给出结果和依据。想先读例子，选学习包。想改一个数就看到结果，选 IDE。两者可以直接任选一个，无需按版本号顺序安装。

**ARL evaluates rules against inputs you provide.** Start with the study pack to read examples or the IDE to run one. For an English walkthrough with runnable code, use the [core quickstart](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/QUICKSTART.en.md). Each tool has its own release cycle.

## 五条入口 / Five ways in

| 目标 / Goal | 预发行与下载 / Preview | 第一步 / First step |
|---|---|---|
| 学习 / Learn | [Beginner Study Pack 0.2.0](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Tools-0.2.0-Preview-Beginner-Study-Pack.zip) · [发行页 / Release](https://github.com/DrNetzach/aegis-arl/releases/tag/tools-v0.2.0-preview) | 双语指南、编辑器和四个示例已放在一起。打开 `editor/` 里的 HTML，试读 `examples/retry_observation.arl`。The pack includes the editor. Examples are worked by hand. |
| 写文本 / Draft | [Editor Lab 0.2.0 HTML](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Editor-Lab-tools-v0.2.0-preview.html) · [ARL Syntax 0.1.0 VSIX](https://github.com/DrNetzach/aegis-arl/releases/download/syntax-v0.1.0-preview/arl-syntax-0.1.0.vsix) · [扩展说明 / VSIX release](https://github.com/DrNetzach/aegis-arl/releases/tag/syntax-v0.1.0-preview) | 本地浏览器可直接写。VS Code 1.x（≥1.85）从命令面板选 `Extensions: Install from VSIX…`。两者仅辅助编辑。Neither tool executes or validates a rule. |
| 改规则、看结果 / Run | [Studio IDE 0.1.0-preview.2](https://github.com/DrNetzach/aegis-arl/releases/tag/studio-ide-v0.1.0-preview.2) · [Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Windows-x64.zip) · [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Linux-x64.zip) | 中文五课用 `Learn.cmd` / `sh Learn.sh`。自行编写用 `Start-IDE.cmd` / `sh Start-IDE.sh`。Chinese UI. Edit a rule and synthetic evidence, then run the compiler and VM. |
| 命令行 / CLI | [ARL CLI 0.1.0-preview.2](https://github.com/DrNetzach/aegis-arl/releases/tag/cli-v0.1.0-preview.2) · [Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Windows-x64.zip) · [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Linux-x64.zip) | 安装后运行 `arl learn`。编译、验证及执行使用冻结 G2 引擎；不需要 IDE。Install locally, then use the command-line entrypoint with the frozen G2 engine. |
| 进阶开发 / Develop | [ARL v0.6.0-preview](https://github.com/DrNetzach/aegis-arl/releases/tag/v0.6.0-preview) · [源码 ZIP / Source](https://github.com/DrNetzach/aegis-arl/releases/download/v0.6.0-preview/ARL-0.6-Developer-Preview-74622a7f-MITNC-1.1.zip) · [中文](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/QUICKSTART.md) / [English](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/QUICKSTART.en.md) | CPython 3.12。按指南为 G2 准备六项匹配依赖。Use `python -B -m arl6` for source checks and reference evaluation, or `python -B -m arl6.g2` to compile, verify and run. |

**第一次运行。** IDE 第一课规定重试不超过 3 次。点「运行」，2 次符合条件。第二课把 `evidence.json` 改成 `{"retries": 5}` 再运行，结果提示复查。第三课比较 `0` 和 `null`，没记录时不能当作零次。用 Ctrl+S 把项目另存到安装目录外，确认写入成功。刷新或退出不会保留课程进度。

**First run.** Lesson 1 accepts two retries against a limit of three. In lesson 2, set `retries` to 5 and run again to see a review flag. Lesson 3 contrasts zero with a missing observation. Save projects outside the installation folder with Ctrl+S. Lesson progress lasts only for the current session.

<a id="cli-start"></a>

## 命令行入门 / CLI quickstart

CLI 适用于可信本地目录的合成练习，不采集设备数据，不需要 IDE、浏览器或管理员权限。预装 **CPython 3.12 x64（venv、ensurepip）**；六项锁定依赖包含在平台包中，首次离线安装，Python 本身未随包分发。Linux x86-64 要求 glibc 2.17+；Windows x64 可解压到 `C:\ARL-CLI` 一类短目录，套件根完整路径最长 96 字符。输出所在文件系统必须支持硬链接，不使用网络路径或链接目录。请核对 [同版 SHA-256 清单](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-SHA256SUMS.txt)，完整解压到新的、可写的本地目录。

For synthetic exercises in a trusted local directory, no IDE, browser or admin access is needed. Install CPython 3.12 x64 with venv and ensurepip first; six pinned wheels are bundled for offline installation, but Python itself is not. Linux x86-64 requires glibc 2.17+. On Windows x64, keep the kit root path at most 96 characters. Use a local filesystem supporting hard links for outputs; avoid network paths and symlinked directories. Verify the release checksums, then extract everything to a new writable directory.

从解压后的套件根目录安装。PATH 修改只在当前终端生效。选择全新练习目录；若 arl-work 已存在，换个名字。Install from the extracted kit root. PATH is session-local. Choose a fresh work directory, using a different name if arl-work already exists.

**Windows (cmd.exe)**

```bat
py -3.12 -I -B install.py install
set "PATH=%CD%;%PATH%"
mkdir "..\arl-work" && cd /d "..\arl-work"
arl version
arl learn
```

**Linux (sh)**

```sh
python3.12 -I -B install.py install
export PATH="$PWD:$PATH"
mkdir ../arl-work && cd ../arl-work
arl version
arl learn
```

`arl version` 应显示 CLI 0.1.0-preview.2 和 engine v0.6.0-preview。命令行可执行 `arl init`、`arl check`、`arl compile`、`arl verify`、`arl run`，用 `arl help` 查看参数。练习和结果文件保存在套件外。README、LEARN.md、命令帮助提供完整流程和卸载说明。PowerShell 入口见随包 README。The CLI and engine versions differ intentionally. Use `arl learn` and `arl help` for the complete walkthrough. Keep projects outside the kit. For PowerShell, verification or uninstall, consult the bundled guide.

如需重建工具，使用 [CLI 具名源码 ZIP](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Source.zip) 与原版两份 Studio dev.3 Offline Kit 1 平台包；GitHub 自动生成的仓库源码不是 CLI 源码。Rebuilding requires the named CLI source archive and both pinned Studio Offline Kit 1 platform archives.

**验收范围 / Validation.** Linux x64 真实 CLI 检查 51/51；Windows x64 进行了两轮 47/47 原生命令行检查，原版非管理员安装脚本通过；普通用户创建符号链接的检查因缺少权限而跳过，并非符号链接创建能力已经验证。包内历史 README 的“Windows 尚未运行”及“未获发行审批”是封包当时的说明，以该发行页最新验收结论为准；原验收包不因文字变化重新打包。Linux x64 passed 51/51 checks; two native Windows x64 runs each passed 47/47, including the original unprivileged installation workflow. An ordinary-user symlink creation check was skipped for lack of permission. Historical notes inside the frozen package predate the subsequent Windows validation and release approval. The archived package bytes are unchanged. This is a developer preview for synthetic inputs, not a guarantee of all filesystem or platform combinations.

## 平台与其他版本 / Platforms and other releases

- **IDE 和 Studio** 都需预装 x64 CPython 3.12、venv、ensurepip 和本机浏览器。Windows x64 或 Linux x86-64（glibc 2.17+）。完整解压到可写的新目录，只用顶层入口。各平台包带六个 wheel，首次离线安装。公开要求未列出 GPU，也没有 macOS 或 ARM 版套件。Linux IDE 可另用 GTK 3 + WebKitGTK 4.1 桌面窗口。Both need CPython 3.12 x64 with venv and ensurepip, plus a browser. The six wheels are bundled. Use Windows x64 or Linux x86-64 with glibc 2.17+. Extract everything first. Use the top-level launchers. No GPU is listed as a requirement.
- **Windows 路径 / Windows paths.** 请选短路径，例如 `C:\ARL`。IDE 内层 `kit` 目录或独立 Studio Kit 根目录的完整路径不得超过 100 个字符。Choose a short path such as `C:\ARL`. The full path to the IDE’s inner `kit` directory or the standalone Studio Kit root must be at most 100 characters.
- **[Studio 0.7.0-dev.3 · Offline Kit 1](https://github.com/DrNetzach/aegis-arl/releases/tag/studio-v0.7.0-dev.3-kit.1)** 是独立工作台。选 [Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-v0.7.0-dev.3-kit.1/ARL-Studio-0.7.0-dev.3-kit.1-Windows-x64-cp312.zip) 的 `Start-Studio.cmd` 或 [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-v0.7.0-dev.3-kit.1/ARL-Studio-0.7.0-dev.3-kit.1-Linux-x64-cp312.zip) 的 `sh start.sh`。运行 IDE 无需另装 Studio。重建 IDE 源码才需要该版两个平台原包。Run Studio on its own or use both exact kit archives to rebuild the IDE. The IDE includes the six Python wheels.
- **[Editor Lab 0.1.0](https://github.com/DrNetzach/aegis-arl/releases/tag/tools-v0.1.0-preview)** 供查旧草稿和示例。0.2 可直接使用。The earlier text-only release is optional.
- **实测范围 / Coverage.** IDE 与 Kit 的 Windows 记录来自 Server 2025 CI，另有 Linux x64 验证。不能据此承诺所有桌面、输入法或浏览器都可用。IDE and Studio Kit checks covered Linux x64 and Windows Server 2025 CI. Editor Lab 0.2 was exercised in Linux Chromium. Version 0.1 had text and simulated DOM checks. VSIX installation was checked on Linux x64 VS Code Server 1.85.2. Windows and macOS GUI installation remains unverified. See the [core measurements](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/PERFORMANCE.md) for build-specific results.

## 文件能否通用？ / What carries over?

- **语言与工具。** 公开核心为 0.6（构建 `74622a7f`，语义 `arl/0.6-r3`）。Studio 的 0.7 和 CLI 的 0.1.0-preview.2 是独立工具版本。CLI 使用冻结核心，原有 Python 模块仍可独立使用。The Studio and CLI versions are independent of the language version; the original Python module entrypoints remain available.
- **草稿与项目。** `.arl` 只含规则文本。在 IDE 开发模式先选匹配的温度、库存或重试场景，再打开单文件和对应输入。不要用草稿覆盖核心的冻结示例。学习包的行数示例没有对应的内置场景。Match the draft and inputs to a built-in IDE scenario (temperature, inventory or retries). The row-count example has no built-in scene. Keep the core fixtures byte-for-byte intact.
- **CLI 输入。** CLI 接受规范 ARL JSON、原始规则文件及验证后的字节码，不直接读取 Studio/IDE 的 `.arlproj` 或简写证据 JSON；不要随意改动冻结夹具。CLI uses canonical ARL project, policy and snapshot files. It does not accept Studio project files or shorthand evidence JSON directly.
- **项目迁移。** 本版 Studio 和 IDE 使用 `.arlproj` 格式 `arl-studio-project/v2`。可读旧 v1 重试预算项目，另存后为 v2，旧版可能打不开。Back up the original. The v1 retry form is converted on import. Saving writes v2, and older tools may not read the new file.
- **范围。** 只用合成输入学习。G3 生产签发关闭，后量子功能仅供实验。Production signing is disabled. Post-quantum features are experimental.

## 下载核对 / Verify downloads

在对应发行页的 **Assets** 选具名文件和同版 SHA-256 清单。重建工具请选另附的源码 ZIP。GitHub 自动生成的源码包对应语言仓库。Compare the named download against that release’s checksum list with `Get-FileHash -Algorithm SHA256 FILE` or `sha256sum FILE`. GitHub’s automatic source snapshots do not contain the separately released tool sources.

项目自有材料适用 [MITNC-1.1](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/LICENSE)，NC 指 No Capture，不是全面禁止商业用途。MITNC-1.1 is a custom source-available license. No Capture does not ban all commercial use. It is neither standard MIT nor OSI-approved open source. See [license scope and third-party terms](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/LICENSE-SCOPE.md).
