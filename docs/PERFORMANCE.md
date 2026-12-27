# Historical measurements / 历史实测

**The following numbers refer only to the measured build 32d6832b.**  
全部结果仅绑定该构建，不自动继承至新发布构建：
`sha256:32d6832b1fa902011f84fdebbfa146b213a3f27c902551204239f09fd7c6d539`

Date: 2026-12-27. The archived evidence was independently reprocessed from original raw observations, not from an invented benchmark or a summary alone.

## Scope and reproducibility / 环境与方法

- Ordinary synthetic DSL evaluation, Linux Docker Desktop, CPython 3.12.16; six pinned Python dependencies.
- One CPU quota, one pinned logical CPU, cgroup v2 memory limit 8 GiB; visible VM memory ~7.62 GiB, per-measured-process address-space cap 256 MiB. Native Linux Docker volume used for timing. No OS cache flush; a cold *process* is not a cold storage device.
- Byte-locked, independently validated inputs in seven groups; short gate with 10 warmups and 200 measurements; 3,600 one-second slots, 9:1 minimal:128-rule workload, one independent final probe excluded from slots. The separately measured matrix used 30 fresh cold processes per case and 5 hot processes with 10 warmups and 200 formal evaluations per case per process.
- The 10,000-batch workload is a separate fresh process using the precompiled minimal artifact. It includes verification through report generation, not source compilation. No production signing path, physical 8 GiB machine, or native Windows endurance was measured by this experiment.

## Observed metrics / 指标

| Metric | Short gate | 1-hour soak | Formal hot matrix | Predeclared limit |
|---|---:|---:|---:|---:|
| Single-rule VM p95, ms | 0.220215 | 0.294451 | 0.232520 | ≤1 |
| 128-rule VM p95, ms | 5.321753 | 4.366105 | 4.464090 | ≤10 |
| 128-rule full-path p95, ms | 170.160999 | 169.536699 | 165.895507 | ≤250 |
| Steady process RSS, MiB | 36.6836 | 37.5820 | Not used | ≤64 (short/soak) |
| Maximum process RSS, MiB | 36.7148 | 38.34375 | 35.8867 | ≤96 |

All above predeclared engineering checks passed in that environment.

- Elapsed monotonic duration **3,600.001169183 s**, 3,600/3,600 completed slots: 3,240 single-rule, 360 bulk. Zero semantic errors, missed slots and deadline overruns. Normal scheduling caused a positive start delay in every slot; maximum 3.373578 ms. All work finished within the corresponding 1-second interval.
- Resource-growth check compared minutes 11–20 against 51–60. Median RSS increased **104,448 bytes (102 KiB)**, below the predeclared 8 MiB limit. Maximum FD count 4→4, thread count 1→1. All 60 minute samples, 36 hundred-slot and 36 hundred-attempt samples were present.
- 210/210 cold starts, 7,000/7,000 formal hot samples, 350 warmups, and 10,000/10,000 continuous batches: all matched the independent expected logical outputs. The latter finished in **65.074624448 s**, measuring **153.669730 batches/s**. No minimum throughput SLA was set before this measurement, so the rate is descriptive, not a formal guarantee.
- 216 separate matrix processes produced 17,560 samples. Cold 128-rule full-path p95 was 360.207 ms, with fresh-process p95 720.637 ms. These cold values are reported separately; hot thresholds are not cold thresholds.

## Other evidence / 其他测试

The frozen build also has 24 independently restarted Windows/Linux runs covering locale/timezone combinations and 11,232 matched deterministic projection comparisons. A distribution smoke check exercised ordinary G1/G2, including the 1,083-byte minimal fixture, on the specified Windows/Linux Python setups. Those checks are different from latency measurements and do not establish all platform/driver combinations. A historical G3 lab result is not a production signature or authority.

Re-running the included fixture on another CPU or Python patch version yields new timings, not necessarily identical physical metrics. Logical source/bytecode, fixture and report projections must remain comparable; physical elapsed time, peak RSS, dependency builds and workload must be reported separately. The source ZIP is deliberately free of private host logs. This table is a sanitized, build-bound summary; users may repeat the documented local commands and independently measure their own environment.

**开发者预览限定**：这里没有声称实测设备具备 DMA 或内存外挂识别能力，没有采集真实数据，没有 Windows 原生耐久认证，也没有把工程验收门槛写成生产 SLO。任何后续构建都应独立说明重新执行了哪些检查、未重新执行哪些测量。
