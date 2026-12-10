# StubVault Wire

StubVault Wire 是一套面向社区广场、商业街区与影院“第二观赛现场”离线服务台的二进制票根归档编解码、损坏重同步恢复与核销证据对账引擎。各现场临时服务台在离线状态下将票根登记（`ISSUE_STUB`）、联动商户权益核销（`REDEEM_PERK`）、备注订正（`AMEND_NOTE`）与批次封口（`CHECKPOINT_SEAL`）写入紧凑的 `SVAR` 二进制容器及 `STBF` v1/v2 同步帧流。赛后集中汇入各服务台导出的字节流时，引擎可在严格内存与膨胀比预算下抵御截断流、伪造超长帧头、内层比特流越界回引与脏字节干扰，完成前瞻重同步恢复、离线格式升级与保留原始字节证据的冲突核对。

仓库内所有二进制协议规范与 `fixtures/` 目录下的演练样本均为本地虚构合成数据，不依赖任何外部网络接口或在线服务。

## 目录与模块职责

- `src/protocol/constants.ts`：定义 `SVAR` 容器与 `STBF` v1/v2 帧二进制常量、错误分类码、解码资源预算（`DecodeBudget`）以及票根业务字段约束。
- `src/protocol/checksum.ts`：提供表驱动 `CRC16-CCITT`（帧头快速同步校验）、`CRC32C`（压缩帧体完整性校验）、`SHA-256` 原始切片摘要及跨版本规范逻辑摘要计算。
- `src/protocol/bitstream.ts`：实现位级读写游标、位宽受限的最小编码变长整数，以及带窗口边界与膨胀比硬门禁的滑动窗口 LZ-RLE 压缩与防御性解压。
- `src/wire/frameCodec.ts`：负责 `SVAR` 16 字节容器头与 `STBF` 24 字节帧头编解码、前置内存预算拦截、v1 位图紧凑载荷与 v2 单层标量 TLV 扩展段解析。
- `src/wire/resyncScanner.ts`：对损坏或夹杂伪造 `STBF` 魔数的畸形字节流执行有界前瞻重同步扫描，隔离损坏字节区间并恢复后续合法记录帧。
- `src/wire/bypassPatch.ts`：实现带双侧锚点见证的 `SVBP` 二进制旁路补丁包编解码、受 `DecodeBudget` 长度与膨胀比门禁保护的载荷校验、`archiveSha256` 与缺口区间 `[startOffset, endOffset)` 绑定、相邻合法帧/容器边界锚点见证核验、缺口内局部重同步提取与只读接合（绝不改写源归档字节）。
- `src/wire/upgrader.ts`：将历史 `STBF` v1 或混合版本归档无损升级为统一 v2 压缩容器，逐帧核验升级前后规范逻辑摘要一致性，并输出损坏旁路清单；支持把已验证旁路补丁与只读源归档联合升级为 v2，在溯源扩展与清单中区分原流记录、已修复缺口与残余损坏区间。
- `src/reconcile/evidenceLedger.ts`：维护多服务台票根生命周期与核销结算台账，区分完全相同字节重放（`EXACT_WIRE_DUP`）、跨版本重编码等价重复（`CROSS_VERSION_EQUIV_DUP`）与篡改冲突（`CONFLICTING_PAYLOAD_DUP`），完整保留每帧原始字节偏移和哈希证据链并冻结冲突票根；补回记录带补丁来源与缺口区间溯源，同缺口同载荷（含跨版本等价）幂等合并，竞争载荷与二次核销冲突转入 `FROZEN_CONFLICT` 并保留双方字节证据，原流既有帧偏移与 `rawSha256` 零漂移。
- `src/adversarial/fuzzCampaign.ts`：基于确定性伪随机种子构造超长帧头炸弹、零偏移与越界回引、伪魔数拼接和篡改重放字节流，回归核验内存预算与尾随哨兵帧恢复能力。
- `src/cli/main.ts`：提供离线归档校验、诊断检查、格式升级、旁路补丁封装/接合对账/联合升级与确定性对抗回归的终端入口。

## 构建、测试与运行方式

编译 TypeScript 生产代码：

```bash
npm run build
```

执行完整单元测试与对抗字节流回归测试：

```bash
npm test
```

使用本地合成演练夹具运行端到端损坏恢复、v1 至 v2 格式升级、重复与篡改对账及确定性回归验证：

```bash
node dist/cli/main.js fixture-verify --fixture fixtures/community-evening-spool.json
```

其他常用离线命令示例：

```bash
node dist/cli/main.js inspect --input archive.svar
node dist/cli/main.js upgrade --input legacy-v1.svar --output upgraded-v2.svar
node dist/cli/main.js fuzz-check --seed 20261210 --iterations 60
```

旁路补丁工作流（只读源归档 + 本地循环缓存导出的补丁包）：

```bash
# 依据缺口下标与服务台恢复记录封装带双侧锚点见证的 SVBP 补丁包
node dist/cli/main.js patch-seal --input damaged.svar --gap 0 --recovery recovery.json --output gap0.svbp

# 校验并接合多份补丁，输出原流零漂移对账报告（可多次 --patch，竞争补丁将冻结并拒绝）
node dist/cli/main.js patch-apply --input damaged.svar --patch gap0.svbp --patch gap1.svbp --output ledger.json

# 只读损坏源归档 + 已验证补丁联合升级为 v2 归档
node dist/cli/main.js patch-upgrade --input damaged.svar --patch gap0.svbp --patch gap1.svbp --output upgraded-v2.svar
```
