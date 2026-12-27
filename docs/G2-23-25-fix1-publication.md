# G2-r3-fix1｜P1 发布门禁整改（Linux 合成）

## 缺陷与修复

6.3 抽审发现，旧 CLI 在受监管 worker 返回后又于父进程改写资源、校验/序列化及 fsync/link。注入父 fsync 2600ms，项目墙钟400ms、hard2500ms，仍在3929ms返回 completed/rc0。本整改只在新的 fix1 副本工作，历史 r3 与原审计均保留。

1. **两个时钟真正延续到提交。** CLI 在开始、读取输入前保存主机 monotonic_ns；run_supervised 使用该绝对 hard deadline，不另起预算。VM 真正 Meter.start 时，受信 on_deadline 钩子将绝对 project deadline 绑定同轮 Guard；Linux受监管进程共享一个64位 deadline 槽，只收紧不放宽。父监控 min(host,project)，无需等 report 出炉才知道项目截止。未开始的任务不制造 project 期限。传输回执中保留 host begin、hard/project截止、实际峰值及剩余逻辑外 processing steps。它们不是 R2 协议字段，也不授予权限。
2. **父进程受限阶段。** PublicationGuard 使用同一绝对截止、剩余处理步、输出上限、Linux软 RLIMIT_AS（不提高继承限额，退出恢复）及主线程 SIGALRM（存在其它活跃计时器则拒绝，不能安全安装则失败闭合）。定时器实际拦截可中断的慢写、fsync、校验和准备；可控取消期间轮询检查。所有最终数据大小、完整重写、最终 R2/R3 字节复验、私稿实际落盘并读回比对、哈希、原子发布前后及 stdout flush 都必须过门禁。首次已完成私稿准备后重新采样实际物理数据，更新新报告/重放报告及其身份摘要，最终重写后的确切字节还要再次验证、fsync 和比对。目标永不覆盖，阶段文件由本轮创建且仅清理自身临时路径。
3. **最终提交与不可逆边界。** 只有最后实时门禁通过才允许同文件系统 non-overwriting hard link，紧接着复查；普通成功要求 link/输出全部返回且无停止条件。POSIX link 没有“仅当单调时钟小于某值才提交”的内核事务语义。若原子 syscall 已开始却晚返回、被信号打断，可能已经发生对外可见原子提交：此情形严格不返回 rc0，不发成功收据，标 commit_in_doubt，最小失败独立输出，并**不删除目标、不声称曾未可见或已回滚**。若定时器在准备阶段阻断则目标根本未链接。若 stdout 传输已尝试且可能存在部分字节，独立失败报告进入 stderr 而非在旧 JSON 后追加。任意 OS 不可中断挂起、任意储存系统原子时钟事务及 Windows 发布隔离仍非 G2 的承诺。
4. **墙钟观测的诚实口径。** R2 内 `resources.wall_ms` 是实际单调总耗时向上取整，在首次完整验证/私稿 fsync 结束后的最后报告封存采样（无输出文件时为首次检查结束后的采样），不是子进程停止时的旧值或估计未来时间。改变墙钟本身需要重新序列化/验证/fsync，不能让报告预先包含自己尚未发生的写入时间；因此实际最终发布后的总墙钟和样本值在独立提交收据（stderr，`commit_confirmed` 含 `wall_ms`、`report_seal_sample_ms`、最终字节 SHA、命令 rc）明确区分，全部由 monotonic 实测，最终门禁覆盖两者。R2 文件与实际 stdout 同字节；收据在最终 link/flush 返回和门禁复查之后才发。语言本身 rc2 的不完整报告仍可在未受物理硬停时合法完成提交，收据不等于业务结论正常。
5. **失败通道。** 物理停止或最终准备错误仅返回最小失败，identity/规则/evidence为空，无法确认的逻辑计量 null，实际壁钟/峰值观测保留；未开始原子提交时不在用户要求的目标路径写失败文件。独立失败通道不发 success receipt，即使实际清理/最小错误报告稍晚返回也不承诺正常结论。

## 复验

- `python -B -m unittest discover -s tests -p test_g2_end_to_end.py -v`：原 4/4 真实端到端通过（compile/verify/run/replay、非覆盖、授权前零快照、硬停后恢复）。
- `python -B -m unittest discover -s tests -p test_g2_publication.py -v`：8 个独立反例。原 6.3 实际 CLI 400/2500/2600ms 场景拒绝 I_TIME；另外分别真进入第一与最终第二 fsync 后用短 sleep 注入越界，目标未发布、只最小失败；先真实 link 再延迟的情况保留已可见目标并标 commit_in_doubt，无成功认定；取消、输出上限、已存在目标及正常收据；真实 worker 在给定 project deadline 后即硬停；最终变更字节的二次独立检查失败无输出。所有文件仅在临时目录，自动清理，不接触真实设备/真实数据、不做主机压力试验。
- 实际 minimal 正常锚点 W=57/M=7511 不改变；真实 CLI 一次实测报告采样1372ms、发布后收据1376ms。此为本机示例，不构成固定性能阈值。

G2-23/25 的发行签发、当前信任、真实适配器及生产事务治理仍独立于上述合成发布门禁。

