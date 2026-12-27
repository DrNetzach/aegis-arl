# ARL 0.6：从零跑通离线样例

[回到 README](../README.md) · [English](QUICKSTART.en.md)

## 1. 准备运行环境

需要 CPython 3.12；既有记录使用 Linux 3.12.16 和 Windows 3.12.10。先校验从授权来源取得的源码 ZIP 的独立 SHA-256，再解压到独立文件夹。**保留原始字节**：源码锁绑定每一个字节，含换行。

G1 源级参考入口可用于直接阅读实例；G2 的 Schema 校验依赖 `requirements-runtime.txt` 的六个明确版本。依赖、解释器和原生实验组件不随源码捆绑。建议使用全新虚拟环境：

- Bash: `python3.12 -m venv ../arl-demo-venv`，随后 `source ../arl-demo-venv/bin/activate`。
- PowerShell: `py -3.12 -m venv ..\arl-demo-venv`；若不希望修改执行策略，后续命令中的 `python` 直接替换为 `..\arl-demo-venv\Scripts\python.exe`，无需激活。

如已有来自可信来源、适合自己操作系统/架构/ABI、独立核验过哈希的本地 wheel 文件夹，将 `WHEELHOUSE` 替换为它的实际路径：

```shell
python -m pip install --no-index --find-links WHEELHOUSE -r requirements-runtime.txt
python -m pip check
python -B -m arl6 version
python -B -m arl6.g2 version
```

对于 Windows x86-64、CPython 3.12，附带了 `requirements-windows-cp312-x64.lock.txt`，它锁定本轮验证过的六个官方 wheel 版本与各自 SHA-256；不适用于 Linux/ARM。先把这六份匹配的官方 wheel 放入已核查的本地 wheelhouse，再采用更严格的已测命令（PowerShell）：

```powershell
..\arl-demo-venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check install --no-index --no-deps --no-compile --no-cache-dir --require-hashes --find-links WHEELHOUSE -r requirements-windows-cp312-x64.lock.txt
..\arl-demo-venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check check
```

在实际全新 CPython 3.12.10 Windows x64 虚拟环境中，该精确锁完成六项离线依赖安装，安装文件 133 项哈希复核一致，`pip check` 无错误。这里的 lock 是专门的 Windows x64 匹配版，不包含解释器或 wheel 原件。

版本列表不是 wheel 原件哈希锁。若没有匹配的本地依赖，先准备并验证，不要把 Linux 二进制移到 Windows。上述安装不自动联网。已准备的 Linux 依赖环境和 Windows 依赖环境不是所有操作系统从零安装的证明。

## 2. 读懂最小样例

`fixtures/r3/minimal.arl` 中的布尔规则和 `fixtures/r3/project.json` 的 `flag` 声明相互绑定；`snapshot.json` 是合成数据，`policy.test.json` 是测试授权。四者都不是真实设备数据。

```shell
python -B -m arl6 check --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl
python -B -m arl6 run --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
```

预计第一条 `status=ok`；第二条 `status=completed, overall=normal`。其 evidence 引用当前快照中的字段证据，但不把其完整实际值复制进报告。

## 3. 编译、验证和执行

挑选源码树外新输出名（不要覆盖任何现有文件）。以下命令不访问网络：

```shell
python -B -m arl6.g2 compile --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --output ../arl-demo.arlb
python -B -m arl6.g2 verify --artifact ../arl-demo.arlb
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
```

G2 实测编译产物 1083 字节，SHA-256 `72c0e0032419310bafeac4663a8142508113ee40449e7080f9f200282dabc247`。如下命令核对冻结字节码，保持生成路径不变：

```shell
python -B -c "from pathlib import Path; import hashlib; b=Path('../arl-demo.arlb').read_bytes(); expected=bytes.fromhex(Path('fixtures/r3/minimal.arlb.hex').read_text()); print(len(b),hashlib.sha256(b).hexdigest(),'fixture match:',b==expected)"
```

规则结果与退出码是不同概念：一个完成的 abnormal/unknown 结果也可能是合法评估。测试许可不足、结构错误或执行预算停止应检查诊断与报告状态，不使用默认的退出码代替 verdict。报告里 `resources.work` 和 `resources.memory` 是规范逻辑计量；`wall_ms`、`peak_bytes` 是宿主观测，可能随运行变化。

## 4. 试验三态：正常、复查、未知

不要修改被冻结的输入文件。以下一行只从合成布尔快照派生两个新文件（源码树外；`xb` 拒绝覆盖）；按 canonical JSON 顺序和紧凑格式写入：

```shell
python -B -c "from pathlib import Path;import json;s=json.loads(Path('fixtures/r3/snapshot.json').read_bytes());s['rows'][0]['value']=False;Path('../arl-demo-false.json').open('xb').write(json.dumps(s,sort_keys=True,separators=(',',':')).encode('ascii'));s['rows'][0].update(state='unknown',value=None,seen=0,total=None);Path('../arl-demo-unknown.json').open('xb').write(json.dumps(s,sort_keys=True,separators=(',',':')).encode('ascii'))"
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot ../arl-demo-false.json --policy fixtures/r3/policy.test.json
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot ../arl-demo-unknown.json --policy fixtures/r3/policy.test.json
```

实测第一项 `completed/abnormal`，第二项 `completed/unknown`。原输入 `completed/normal`。这只是布尔规则分支实验，不涉及设备、作弊或人员结论。不要用真正的用户数据替换合成快照。

## 5. 校验文件完整性

发行 ZIP 解压后，`SHA256SUMS.txt` 每行是 64 个小写十六进制 SHA-256 字符、两个空格、相对路径；UTF-8 读取，不能将清单内部的哈希当成作者签名。清单不包含它自身，也不允许含绝对路径、`../` 或外部文件。原包字节级核对应从可信独立渠道取得 SHA。

用经过清单校验的原始源码树复建发行 ZIP（不包含运行缓存、Git 元数据或自行生成的结果）：

```shell
python -B REPACK.py ../arl-source-repacked.zip
```

预期输出为新 ZIP 的实际摘要与文件名；将其 SHA-256 与同一发行构建独立公布值比较。不要自行修改清单以掩盖受损输入。具体发行包 SHA 必须对应最后冻结的公开候选。

**排查提示：** `M_LOCK` 先检查 project/source 锁、模块映射、原始换行和是否选错版本；`P_DENIED` 先检查测试策略是否明确授权；`N_...` 看快照结构或来源/时序等；`I_...` 是未完成或限制类诊断。不要修改预期值、放宽验证或绕过授权只为显示 normal。更多见语言规范。
