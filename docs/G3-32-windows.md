# G3-32｜Win64 原生监管、失败恢复及提交门禁

范围仅 G3 候选副本。固定合成请求，不接真实设备、不签发生产包、不调用外部任意程序。Windows 原始实现不得将 Linux RLIMIT_AS / SIGALRM 当作 Windows 已生效证据。

## 原生 Job Object

- Windows x64（64-bit Python）才开放：`CreateJobObjectW(NULL,NULL)` 匿名、不可继承的 Job handle；`JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`。ProcessMemoryLimit 与 JobMemoryLimit 均为指定实际提交量字节，ActiveProcessLimit=1。设置后读回精确配置；无法确认なら I_HOST，不能回退成无界执行。
- Windows spawn 只允许受信 Python bootstrap 导入固定模块、传输不可变请求；在 `_child` 处理输入/调用 worker 前必须等私有 gate。父进程只对刚才创建的自有 process HANDLE 调用 AssignProcessToJobObject，再以 IsProcessInJob 对此 Job 验证成员关系，检查提交量上限，无错且未停止才 release gate。未能封装、嵌套 Job 受限、初始提交已超限等均不执行 worker，终止 owned process 并拒绝。Job handle 不交给 worker；parent 终止或关闭最后 Job handle 触发 kill-on-close。
- 指标区分：report.resources.peak_bytes 是实际测得的进程峰值工作集（resident working set）；Win64 独立提交回执另带 `peak_job_commit_bytes` 与 `peak_working_set_bytes`。Job 的硬额度限制**提交量**而非 Linux 虚址/物理RSS，不把两个口径写成相同。测试证明 OS 实际拒绝超额度申请，不使用大量触页或宿主压力。

## 时限、取消、发布

- Windows `monotonic_ns` 跨进程同一 QPC 时钟。沿用真正 Meter.start 后的 project deadline 与 host 从加载前起的绝对截止，Win/Linux父 watchdog按两者较小值；预判取消立即杀 Job；剩余处理步数、输出 cap 同原门禁。所有停止不构造正常规则结论。
- Windows 不模拟 SIGALRM。最终发布在**第二个同原绝对截止及剩余预算、实际原生 Job 监管**的可信发布进程内完成，父先传输明确的已验证 payload，受限发布器进行资源采样重写、最终字节验证、私稿 fsync/读回及 non-overwriting link。为避免依赖 Windows spawn 标准句柄继承，父只将自己的已存在 stdout HANDLE 通过 DuplicateHandle 传入新 Job worker（gate release前），由既定发布器直接有界写出；Job 硬停可以终止实际阻塞 stdout。
- 父用共享单任务位标记跟踪 FILE_ATTEMPTED / FILE_LINKED / STDOUT_ATTEMPTED / STDOUT_FLUSHED。链接或 stdout 已发起、迟返/杀停均为 in_doubt：不发成功提交回执、不删除可能可见目标、不在可能已有 stdout JSON 前缀上追加另一份；独立最小失败通道回报。真正原子 syscall 的可见时刻不能由 OS 时钟原子条件化，仍不得承诺平台不具备的 timed-transaction。父在完整新 Job 确认结束之前不发送成功收据，实际最终提交耗时独立实测。
- 私稿位于调用者指定目标同一文件系统上由父创建的本轮专属临时目录，受信子进程被杀后父清理该目录而非目的地。既有目标保持原字节，失败不宣称回滚。G3 stdout-only 共享 `publish_windows_stdout(got, limits, validate=...,cancel=...)`；G2 `cli` 拓展的 Windows 分路不改变 Linux 原有 SIGALRM/RLIMIT_AS 发布路径。

## 平台故障矩阵

`tests/test_g3_windows_supervisor.py` 由 Windows CI 实际运行（Linux 明确标识 Windows-only，不作为成功计数）：

1. 原生 flags、active1、Process/Job commitment 限额读回；实际工作集与 Job commitment 两种峰值。
2. 控制作业 assignment 拒绝：受信 worker 的本轮 marker 未创建，恢复后新正常请求。
3. 真实 Job 限额拒绝 VirtualAlloc 的额外提交请求；只要求提交、不触页，如果异常成功立即释放；不构造宿主内存压力。
4. 固定无害子进程 marker 测试验证 active1 禁止执行新子任务。
5. 子进程确认启动后关闭最后 Job handle，实际退出。
6. project deadline、取消、步数、超输出及之后正常请求。
7. Win64 真实 CLI run，独立 verifier+VM+第二发布Job，stdout/file同字节，B5 W57/M7511，实际双峰值与收据。
8. 三个真实二次发布 Job 注入：第一 fsync 阻塞、最终重写后二次 fsync 阻塞、先实际原子 link 再阻塞；均停止，前两者目的地不出现，后者保留既有可见链接并标记 FILE_ATTEMPTED，均无正常成功收据，私稿清理。

原 `test_g2_meter.py` Linux 测试保持行为；Windows 对同样超额度失败用原生 commit 请求，不触页。原 `test_g2_publication.py` 8项父 SIGALRM 反例仍由 Linux 实测（保留原6.3慢 fsync），Win64 的直接测试采用上述真实 Job 子进程内故障注入，而不是把 Linux parent mock 在 Windows 下当同一机制。Win64 实际通过必须提供 CI 日志与结果，不能将语法检查或 Linux 验证计为 Windows 通过。

**边界：** 当前 Job active1 固定，默认 worker 和发布 Job 不允许开启附属程序。真实加密提供者需要外部工具的多进程 P5 整体监管，若单独实验阶段尚未实证相应严格 process-tree/总内存/故障杀停则不可宣称全链准入；不得放宽默认 Job 作为绕行。Windows 运行时验证由统一 CI agent 协调，当前 Windows 主机证据等待实际 CI。

