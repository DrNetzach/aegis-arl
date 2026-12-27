# G3-31｜成熟密码适配、P3 CMS 严格配置与真实双实现互操作

**状态：隔离研究实现、Linux 模块验收通过。** 不是生产签发设施、不是实际反作弊客户端、不是 G3 全部验收。公开签名与 cms1 实验在新 G3 副本完成，不改变 G2 或 r3 规范。实际运行仅合成消息和随机测试密钥；真实数据、生产根、密钥下发、正式权限和正式 cms1 均未开放。最终正式启用仍需独立安全审计、受信时钟/撤销/回滚/授权/密钥治理及平台门禁。

## 1. 后端和运行边界

| 后端 | 定位 | 真实实验 |
|---|---|---|
| native | OpenSSL 4.1.1 源码固定构建；轻薄 C FFI，内存 EVP/PKCS8/X509/CMS/BIO，**不 spawn** | Linux Pure ML-DSA-65及精确P3加解密，真实坏tag失败，双库交验，适合现有单进程监督框架 |
| oqs | liboqs 0.17.0 in-process 官方 per-algorithm context API，独立原语对照，研究用 | Linux 3 context 和 native 双向互验，非生产签发候选；无 CMS 实现，CMS 明确关闭 |
| bc | Bouncy Castle Java 1.87，标准 JCA/CMS API，一次性Java管道桥 | Linux 与 native/CLI 独立签验、完整 CMS 双向真实互解；属于单独互操作实验，不宣称子进程树满足单进程监督 |
| openssl | 4.1.1 原生 CLI，Linux匿名 fd、全量 stdout 缓冲 | Linux 交验，测试对照，不等同于受监督 native full-chain；不适用 Windows 匿名fd路线 |

无自动后端降级。缺配置、版本不符、SHA不符、接口失败时拒绝；不能改走 RSA、CBC、自制 KEM+AES 或明文退路。OpenSSL/BC 实现均使用真实成熟库签验/解密，Python 只处理数据边界、锁定算法和固定 DER 配置，绝不自行实施密码原语。所有测试签名使用原完整 M 字节与 ASCII context，不使用外部预哈希代替消息。

## 2. API（仅获授权合成测试环境）

```python
from arl6.g3.crypto import generate_test_signing_key, sign, verify, destroy_test_key
from arl6.g3.cms import generate_test_recipient_key, protect, unprotect, validate_profile
# 使用生成后的实验键，外部不能导入生产私钥到公开 Python API。
with generate_test_signing_key() as sk:
    sig = sign(sk, b"synthetic original message", b"ARL.release.1")
    assert verify(sk.public_key, sig, b"synthetic original message", b"ARL.release.1")
with generate_test_recipient_key() as rk:
    der = protect(rk.public_key, b"synthetic bytes", rk.kid, test_lab=True)
    validate_profile(der, rk.kid)
    assert unprotect(rk, der, rk.kid, test_lab=True) == b"synthetic bytes"
```

固定三个 context：ARL.release.1、ARL.envelope.1、ARL.trust.1。ML-DSA65公开原始公钥1952、签名3309；ML-KEM768公开原始公钥1184，kid=SHA256(raw)。句柄不公开 private bytes 序列化接口、不可 pickle，可显式 destroy 或上下文管理。Native/OQS 为同进程，不起子进程；Native 生成私钥和加解密完全内存完成，BC/CLI 仅受控匿名管道或匿名 Linux fd。当前 Python/provider/OS 内存不能证明彻底零化、不防另一个同进程的恶意代码；仅清理适配器拥有的秘密缓冲区，不对生产设施作保证。签名句柄无可信签发权限；可信角色和 P5 由包/信任上层单独控制。

`verify` 对结构不符或实际签名错误返回 False；依赖锁缺失时 fail closed。CMS 失败统一 `ArlError(P_AUTH,package,package,null,null,null)`，无密码库内部异常/原文输出。严格的 `test_lab is True` 门禁，默认禁用，不可传 1 等真值代替。

## 3. 针对 P3 的独立结构与认证边界

`cms.py` 的有限 TLV 读取器不是通用 ASN.1 或密码算法实现：固定标签、长度最短DER编码、拒绝 indefinite/尾随/越界/超12MiB/任意附加内容及超32深度；全树仅匹配审定 P3 配置。具体限制：

- 完整 AuthEnvelopedData v0，原文类型 id-data，内嵌 [0] primitive ciphertext，单收件者 ORI/KEMRecipientInfo v0，SKI 精确等于绑定的32字节 recipient。
- ML-KEM-768 ciphertext1088、HKDF-SHA256、KEK32、AES256-Wrap、wrappedCEK40，算法参数 absent、无 UKM。
- AES256-GCM nonce12，显式 ICVlen16，独立16字节 mac；无 originatorInfo/authAttrs/unauthAttrs、空 AAD。
- 认证前先按 P3 grammar 严格检查，拒绝配置变种后不调用密码库；配合底层成熟库对完整 CMS 认证解密；仅成功时交付全量明文。C 适配在内部内存 BIO 缓冲，成功前不复制给调用者；失败将调用者输出清零且长度0。Python 再校验实际 plaintext 长度等于加密内容长度。OpenSSL CLI / BC 输出也完全缓冲至成功，无回调流式交付。
- 上层 ARE1/ARP1 必须按 P5 先验证外签、认证接收身份，再解密并验证内签。P3 模块不自行赋予规则执行权限。

P3 profile 的 cryptographic configuration 不由本项目手写：OpenSSL Native 使用 CMS_encrypt_ex、CMS_add1_recipient_cert、CMS_RecipientInfo_*_get0_ctx、标准 AES256-Wrap/HKDF OID 配置、CMS_final/CMS_decrypt 等公开接口。内存 X509 对象只提供已绑定 raw public key/SKI，无证书信任效力。BC Java 使用 CMSAuthEnvelopedDataGenerator / JceKEMRecipientInfoGenerator / JceKEMEnvelopedRecipient，并明确 tag128、空 AAD 配置。

## 4. Linux 真正实测结果（本模块）

Python3.12、Linux x86-64，OpenSSL 原生、BC1.87及OQS0.17三家明确依赖锁。合成测试结果（非代码存在即通过）：

- `test_g3_crypto.py` **8/8、0跳过，29.380s**：三 context 实签实验；改消息、改 tag/签名、错 key、错 ctx/空 ctx、摘要冒充、窄长度拒绝；坏锁不回退，销毁后签名拒绝，禁止序列化；native/OQS 两方向三 context 真实交验、native/BC 双方向上下文签验；在禁用 subprocess.run 的检查中真实 native 路径完成。
- `test_g3_cms.py` **6/6、0跳过，32.644s**：实际随机新封装/完整明文互解、空明文、默认关闭、坏 mac、错 kid；25 个精确 DER 配置反例先于密码库调用拒绝；将另一把钥密文的 rid 改为期望 key 后仍是精确 P3 结构，但底层认证拒绝；native 禁止 subprocess 后真实加解密；Native↔BC 两个独立成熟 CMS 实现真实双向互解、各自坏标签认证拒绝。
- 原生 C FFI 独立探针：ctx/sign/verify 验证、13字节短数据严格P3封装→认证解密等值；改 tag 实际 return 0、out_len=0、调用者输出缓冲全零。动态依赖检查只 Linux libc/加载器，符号导出恰为六个 arl_lab_*，内部 OpenSSL 符号隐藏。
- 早期独立前检（非当前业务实现）：BC原生/Native CLI的4成功5拒绝/132断言及OpenSSL原生接收键增强6正项12拒绝/248断言各真实重复两次；原、修复探针、失败日志和两组相同重复日志均保留于 `reports/G3-31-preflight/`。不得把早期OpenSSL3.5缺CMS报告误当成4.1.1现状；新版报告说明补齐经过。历史失败的 BC 返回缓冲区所有权误清理已如实记录，rc2 key解码错从未计认证拒绝。     
- 本次模块验收不是 Windows Job、目标客户端、正式密码设施或所有上游供应链自测；完整受监督包执行另见 G3-32、33记录。

## 5. 依赖锁、构建、平台和许可

锁定实际实验版本和来源，隔离构建。不在源码仓库、发布包放入二进制、JAR、私钥或真实记录。摘要：

| 依赖/物 | SHA-256 / 版本 |
|---|---|
| 官方 OpenSSL 4.1.1 源 tar | cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 |
| Linux 実测 OpenSSL CLI | 2df127812da762700d73c55393993365875df29595fb4d698fc37384acc625bc |
| Linux 実测隔离 Native FFI SO | e931946073f807aded1d7309ff98f850dac4b96edc271fb725cc8a4cbeaa4b8f |
| liboqs 0.17.0 OQS-only shared build (tag commit 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83) | e7704a4cc930202ee6e82e27b9b52cff7d27185148f2a3b292968f93e7aab348 |
| bcprov-jdk18on-1.87.jar | 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa |
| bcpkix-jdk18on-1.87.jar | a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1 |
| bcutil-jdk18on-1.87.jar | af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0 |

- OpenSSL 4.1.1（2026-12-01）Apache-2.0，来源 https://www.openssl-library.org/source/ 和 https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz 。不可降到已经停止维护的3.6。Linux原构建 GCC14.2/Perl5.40.1、静态 libcrypto（no-shared/no-tests/no-docs/no-comp），C胶水 `gcc -fPIC -shared -O2 -fvisibility=hidden -Wall -Wextra -Werror -Wl,-Bsymbolic -Wl,--exclude-libs,ALL -I[build/include] -I[source/include] ArlOpenSSLLab.c [build/libcrypto.a] -ldl -pthread -o [isolated.so]`。共享库仅六个导出、libc动态依赖。脚本 `arl6/g3/cms_support/build_native_linux.sh EMPTY_DIR [OFFICIAL_TAR]` 给出新隔离重建配方；本轮实际使用前检先构建的 libcrypto.a，不把跨机器构建摘要假设一致。
- BC Java1.87 三 JAR 自带 MIT License，从官方 Maven Central（https://repo.maven.apache.org/maven2/org/bouncycastle/）下载并校验发布摘要、官方发行 https://www.bouncycastle.org/download/bouncy-castle-java/ ，JDK21.0.13.1 source launcher。JAR 内容签名校验通过，但原隔离环境证书链PKIX警告，正式依赖审计不得声称发布方身份认证已完成。版本锁与补丁复查必须正式做。
- liboqs 总体 MIT license，包含单列第三方模块许可；准确来源/配置见前检报告。上游定位研究实验，不直接作为生产密码设施。原库 OQS_USE_OPENSSL=OFF，独立性实测成立，非 FIPS 认证。
- Windows native 候选脚本 `arl6/g3/cms_support/build_native_windows.ps1 -BuildRoot EMPTY_DIR` 使用官方源SHA、Visual Studio x64 `perl Configure VC-WIN64A no-shared no-asm no-tests no-docs no-comp no-makedepend`、NMAKE build_libs、`cl /TC /std:c11 /Gd /MT /LD /MACHINE:X64` 显式六个 C ABI 导出，dumpbin 检查x64、六导出与仅系统依赖，成功后生成同 job 的路径与SHA锁；不下载未核验二进制/不安装系统组件。这一构建脚本尚非 Windows 实证，须以独立 CI 实际构建、加载、签验与CMS测试验证可用性。本次 Python 候选 DLL 锁以 CreateFileW 仅读且不共享写/删、GetFinalPathNameByHandleW、限定 DLL_LOAD_DIR|SYSTEM32 加载，x64 ABI；不假称 Windows 已成功。无实证则 Windows full chain 仍标阻塞，不自动降级。

模式均从显式环境锁选择，例如 Linux Native：
```sh
export ARL_G3_BACKEND=native
export ARL_G3_NATIVE=/absolute/isolated/libarl_openssl_lab.so
export ARL_G3_NATIVE_SHA256=<verified-build-sha256>
# 若要同时跑独立对照：
export ARL_G3_OQS=/absolute/isolated/liboqs.so.0.17.0
export ARL_G3_OQS_SHA256=<verified-build-sha256>
export ARL_G3_BC_JAVA=/absolute/java
export ARL_G3_BC_JARS=/absolute/locked-jars
python -B -m unittest discover -s tests -p 'test_g3_crypto.py' -v
python -B -m unittest discover -s tests -p 'test_g3_cms.py' -v
```
显式配错必须失败而非跳过；仅未配独立对照的三个特定 ID 标 skip，不称完整14项。Windows PowerShell构建脚本若实际成功可直接为后续 CI 步骤输出 native 路径和本 job SHA。所有依赖锁均须由获授权测试设施管理，不是攻击者可自选的生产信任根。

## 6. 仍未解锁的正式条件

不把通过本章当作生产许可。必须正式固定/验证供应链签名和SBOM、真实可审计密钥设施/授权和轮换、可信时间/撤销/持久化与回滚水位，加强恶意ASN.1/故障注入审计、真实目标平台性能/资源监督、签发审批和所有父级 G3 独立复审。密钥/测试密文没有持久化；前检中仅临时公开证书与合成封装，已自动清理。任何生产入口默认关闭，没有私有模式自动降级，未使用真实人员、游戏或电脑采集数据。
