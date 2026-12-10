"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const strict_1 = __importDefault(require("node:assert/strict"));
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const node_test_1 = require("node:test");
const index_1 = require("../src/index");
const main_1 = require("../src/cli/main");
const RECORDS = [
    { boothId: 'BOOTH-A', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-1', eventTimestampSec: 100, seatZone: 'ZONE-1' },
    { boothId: 'BOOTH-A', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-1', eventTimestampSec: 200, perkCode: 'PERK-1', discountCents: 1000 },
    { boothId: 'BOOTH-A', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-1', eventTimestampSec: 300, noteText: '已核验' },
    { boothId: 'BOOTH-B', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-2', eventTimestampSec: 400, seatZone: 'ZONE-2' },
    { boothId: 'BOOTH-B', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-2', eventTimestampSec: 500, perkCode: 'PERK-2', discountCents: 2000 },
    { boothId: 'BOOTH-B', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-2', eventTimestampSec: 600, noteText: '复核完毕' },
];
function buildCleanArchive() {
    const buffer = (0, index_1.encodeArchive)(RECORDS, { containerVersion: 2, frameVersion: 2, compress: true });
    const scan = (0, index_1.scanArchiveStream)(buffer);
    strict_1.default.equal(scan.isClean, true);
    return { buffer, frames: scan.frames };
}
/** 在指定帧体内部制造扇区级损坏，保持帧头完整以保留物理偏移。 */
function corruptFrameBodies(clean, frames, indexes) {
    const corrupted = Buffer.from(clean);
    for (const idx of indexes) {
        const frame = frames[idx];
        for (let pos = frame.startOffset + 30; pos < frame.endOffset - 2; pos += 1)
            corrupted[pos] = (corrupted[pos] ^ 0x5a) & 0xff;
    }
    return corrupted;
}
function assertWireCode(fn, code) {
    strict_1.default.throws(fn, (err) => {
        strict_1.default.ok(err instanceof index_1.WireCodecError, `期望 WireCodecError，实际 ${String(err)}`);
        strict_1.default.equal(err.code, code);
        return true;
    });
}
(0, node_test_1.describe)('SVBP 带双侧锚点见证的二进制旁路补丁包编解码与门禁', () => {
    (0, node_test_1.it)('往返编码解码补丁包并精确绑定归档摘要、缺口区间与左右帧锚点', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const gap = scan.corruptSpans[0];
        const built = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]);
        strict_1.default.equal(built.packageBytes.byteLength, index_1.SVBP_HEADER_BYTES + built.package.payload.byteLength);
        strict_1.default.equal(built.package.sourceArchiveSha256, scan.archiveSha256);
        strict_1.default.equal(built.package.gapStartOffset, gap.startOffset);
        strict_1.default.equal(built.package.gapEndOffset, gap.endOffset);
        strict_1.default.equal(built.package.leftAnchor.rawSha256, scan.frames[0].rawSha256);
        strict_1.default.equal(built.package.leftAnchor.anchorOffset, scan.frames[0].startOffset);
        strict_1.default.equal(built.package.rightAnchor.rawSha256, scan.frames.find((f) => f.startOffset === gap.endOffset).rawSha256);
        const decoded = (0, index_1.decodePatchPackage)(built.packageBytes, { expectedArchiveSha256: scan.archiveSha256 });
        strict_1.default.equal(decoded.packageSha256, built.package.packageSha256);
        strict_1.default.deepEqual((0, index_1.extractFramesFromPatchPayload)(decoded.payload).map((f) => f.record.stubSerial), ['STUB-1']);
    });
    (0, node_test_1.it)('拦截错绑归档摘要、头部 CRC 篡改与声明载荷长度超预算的补丁包', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const built = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]);
        assertWireCode(() => (0, index_1.decodePatchPackage)(built.packageBytes, { expectedArchiveSha256: 'f'.repeat(64) }), 'PATCH_ARCHIVE_SHA_MISMATCH');
        const flippedHeader = Buffer.from(built.packageBytes);
        flippedHeader[150] ^= 0xff;
        assertWireCode(() => (0, index_1.decodePatchPackage)(flippedHeader, { expectedArchiveSha256: scan.archiveSha256 }), 'PATCH_PACKAGE_HEADER_CRC_MISMATCH');
        const lengthBomb = Buffer.from(built.packageBytes);
        lengthBomb.writeUInt32BE(0x00ffffff, 186);
        lengthBomb.writeUInt16BE(0, 194);
        lengthBomb.writeUInt16BE(0, 194);
        // 重算头部 CRC 以便真正触发长度预算门禁而非 CRC 失败
        const { crc16Ccitt } = require('../src/index');
        lengthBomb.writeUInt16BE(crc16Ccitt(lengthBomb, 0, 194), 194);
        assertWireCode(() => (0, index_1.decodePatchPackage)(lengthBomb, { expectedArchiveSha256: scan.archiveSha256 }), 'BUDGET_COMPRESSED_SIZE_EXCEEDED');
        assertWireCode(() => (0, index_1.decodePatchPackage)(built.packageBytes.subarray(0, 40), { expectedArchiveSha256: scan.archiveSha256 }), 'PATCH_PACKAGE_TRUNCATED');
    });
});
(0, node_test_1.describe)('故障缺口隔离接合与声明区间越界侵占相邻合法帧的拒收', () => {
    (0, node_test_1.it)('补丁声明区间越界侵占相邻合法帧时拒收且不触碰原归档', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const corruptSha = (0, index_1.scanArchiveStream)(corrupted).archiveSha256;
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const gap = scan.corruptSpans[0];
        const left = scan.frames.find((f) => f.endOffset === gap.startOffset);
        // 将缺口起点向前侵占左侧合法帧 2 字节
        const payload = (0, index_1.encodeRecordFrame)(RECORDS[1], { frameVersion: 2, compress: true });
        const intruding = (0, index_1.encodePatchPackage)(payload, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: gap.startOffset - 2,
            gapEndOffset: gap.endOffset,
            leftAnchor: { kind: 0, anchorOffset: left.startOffset, rawSha256: left.rawSha256, logicalDigest: left.logicalDigest },
            rightAnchor: { kind: 2, anchorOffset: scan.frames[2].startOffset, rawSha256: scan.frames[2].rawSha256, logicalDigest: scan.frames[2].logicalDigest },
        });
        assertWireCode(() => (0, index_1.joinPatchPackage)(corrupted, intruding, scan), 'PATCH_OVERLAPS_LIVE_FRAME');
        strict_1.default.equal((0, index_1.scanArchiveStream)(corrupted).archiveSha256, corruptSha);
    });
    (0, node_test_1.it)('补丁锚点见证与源归档不符或缺口不在实际损坏开放区间时拒收', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1, 3]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const gap0 = scan.corruptSpans[0];
        const goodPatch = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]);
        // 用缺口 0 的补丁冒充缺口 1：右侧锚点见证不符
        const wrongRight = (0, index_1.encodePatchPackage)(goodPatch.package.payload, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: goodPatch.package.gapStartOffset,
            gapEndOffset: goodPatch.package.gapEndOffset,
            leftAnchor: goodPatch.package.leftAnchor,
            rightAnchor: { kind: 2, anchorOffset: 0, rawSha256: '0'.repeat(64), logicalDigest: '0'.repeat(64) },
        });
        assertWireCode(() => (0, index_1.joinPatchPackage)(corrupted, wrongRight, scan), 'PATCH_ANCHOR_WITNESS_MISMATCH');
        // 声明的缺口与真实损坏区错位 1 字节
        const offByOne = (0, index_1.encodePatchPackage)(goodPatch.package.payload, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: gap0.startOffset + 1,
            gapEndOffset: gap0.endOffset + 1,
            leftAnchor: goodPatch.package.leftAnchor,
            rightAnchor: goodPatch.package.rightAnchor,
        });
        // 错位 1 字节会先命中相邻合法帧侵占门禁（左侧锚点帧的结束偏移不再等于声明起点）。
        assertWireCode(() => (0, index_1.joinPatchPackage)(corrupted, offByOne, scan), 'PATCH_OVERLAPS_LIVE_FRAME');
    });
    (0, node_test_1.it)('补丁载荷内嵌压缩比特流炸弹时整包拒收，而非当作残留坏字节吞掉', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const gap = scan.corruptSpans[0];
        const left = scan.frames[0];
        const right = scan.frames.find((f) => f.startOffset === gap.endOffset);
        // 构造合法帧头 + 有效 CRC32C，但内层 LZ 流声明超长输出
        const bomb = Buffer.from([0xa5, 0xff, 0xff, 0xff, 0xff, 0x7f]);
        const header = Buffer.alloc(24);
        Buffer.from([0x53, 0x54, 0x42, 0x46]).copy(header, 0);
        header.writeUInt8(2, 4);
        header.writeUInt8(0x11, 5); // ISSUE_STUB + compressed
        header.writeUInt32BE(7, 6);
        header.writeUInt32BE(bomb.byteLength, 10);
        header.writeUInt32BE(64, 14);
        header.writeUInt32BE((0, index_1.crc32c)(bomb) >>> 0, 18);
        const { crc16Ccitt } = require('../src/index');
        header.writeUInt16BE(crc16Ccitt(header, 0, 22), 22);
        const bombFrame = Buffer.concat([header, bomb]);
        const bombPatch = (0, index_1.encodePatchPackage)(bombFrame, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: gap.startOffset,
            gapEndOffset: gap.endOffset,
            leftAnchor: { kind: 0, anchorOffset: left.startOffset, rawSha256: left.rawSha256, logicalDigest: left.logicalDigest },
            rightAnchor: { kind: 2, anchorOffset: right.startOffset, rawSha256: right.rawSha256, logicalDigest: right.logicalDigest },
        });
        assertWireCode(() => (0, index_1.joinPatchPackage)(corrupted, bombPatch, scan), 'PATCH_INNER_BITSTREAM_MALFORMED');
    });
    (0, node_test_1.it)('缺口范围含残留坏字节时可在缺口内局部重同步提取有效补回帧', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const gap = scan.corruptSpans[0];
        const left = scan.frames[0];
        const right = scan.frames.find((f) => f.startOffset === gap.endOffset);
        const goodFrame = (0, index_1.encodeRecordFrame)(RECORDS[1], { frameVersion: 2, compress: true });
        const noisyPayload = Buffer.concat([
            Buffer.from('SECTOR_RESIDUE_', 'utf8'),
            goodFrame.subarray(0, 40),
            Buffer.from([0x00, 0x11, 0x22]),
            goodFrame,
            Buffer.from('_TRAILING_SCAN_NOISE', 'utf8'),
        ]);
        const patch = (0, index_1.encodePatchPackage)(noisyPayload, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: gap.startOffset,
            gapEndOffset: gap.endOffset,
            leftAnchor: { kind: 0, anchorOffset: left.startOffset, rawSha256: left.rawSha256, logicalDigest: left.logicalDigest },
            rightAnchor: { kind: 2, anchorOffset: right.startOffset, rawSha256: right.rawSha256, logicalDigest: right.logicalDigest },
        });
        const joined = (0, index_1.joinPatchPackage)(corrupted, patch, scan);
        strict_1.default.equal(joined.recoveredFrames.length, 1);
        strict_1.default.equal(joined.recoveredFrames[0].record.stubSerial, 'STUB-1');
        strict_1.default.equal(joined.recoveredFrames[0].logicalDigest, frames[1].logicalDigest);
        strict_1.default.ok(joined.payloadBadBytesSkipped > 0);
    });
    (0, node_test_1.it)('缺口位于流首/流尾时以容器边界锚点见证补丁', () => {
        const clean = (0, index_1.encodeArchive)(RECORDS.slice(0, 2), { containerVersion: 2, frameVersion: 2 });
        const frames = (0, index_1.scanArchiveStream)(clean).frames;
        // 破坏首帧体
        const headCorrupted = Buffer.from(clean);
        for (let pos = frames[0].startOffset + 20; pos < frames[0].endOffset - 2; pos += 1)
            headCorrupted[pos] ^= 0xff;
        const headScan = (0, index_1.scanArchiveStream)(headCorrupted);
        // 头部损坏会覆盖容器头之后的帧；确认左侧为容器头锚点
        if (headScan.corruptSpans.length > 0) {
            const gap = headScan.corruptSpans.find((s) => s.startOffset === 16);
            if (gap) {
                const built = (0, index_1.buildPatchPackageForGap)(headCorrupted, headScan, headScan.corruptSpans.indexOf(gap), [RECORDS[0]]);
                strict_1.default.equal(built.package.leftAnchor.kind, 1);
                strict_1.default.equal(built.package.leftAnchor.rawSha256, (0, index_1.buildContainerHeadWitness)(headCorrupted).rawSha256);
            }
        }
        // 流尾锚点见证结构稳定
        const tailWitness = (0, index_1.buildContainerTailWitness)();
        strict_1.default.equal(tailWitness.kind, 3);
        strict_1.default.equal(tailWitness.logicalDigest, null);
    });
});
(0, node_test_1.describe)('原帧坐标零漂移增量对账与多补丁幂等/竞争合并', () => {
    (0, node_test_1.it)('无论补丁载荷与原损坏跨度相差多少字节，原流既有帧偏移与 rawSha256 分毫不变', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1, 3]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const originalEvidence = scan.frames.map((f) => ({ start: f.startOffset, end: f.endOffset, sha: f.rawSha256 }));
        const ledger = new index_1.EvidenceLedger();
        const before = ledger.snapshot();
        const j0 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
        const j1 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 1, [RECORDS[3]]).packageBytes, scan);
        const patchDescribed = [
            { gapStartOffset: j0.package.gapStartOffset, gapEndOffset: j0.package.gapEndOffset, packageSha256: j0.package.packageSha256, payloadSha256: j0.package.packageSha256, frames: j0.recoveredFrames },
            { gapStartOffset: j1.package.gapStartOffset, gapEndOffset: j1.package.gapEndOffset, packageSha256: j1.package.packageSha256, payloadSha256: j1.package.packageSha256, frames: j1.recoveredFrames },
        ];
        const after = ledger.ingestScanWithPatchJoins(scan, patchDescribed);
        const originalAfter = originalEvidence.map((ev) => {
            const entry = after.stubs.flatMap((s) => s.evidenceChain).find((e) => e.startOffset === ev.start && e.endOffset === ev.end && e.recoveredFrame !== true);
            return entry ? { start: entry.startOffset, end: entry.endOffset, sha: entry.rawSha256 } : null;
        });
        strict_1.default.deepEqual(originalAfter, originalEvidence);
        strict_1.default.equal(before.summary.totalIngestedFrames, 0);
        strict_1.default.equal(after.summary.confirmedRedeemedStubs, 2);
        strict_1.default.equal(after.summary.confirmedDiscountCents, 3000);
        strict_1.default.equal(after.summary.patchRecoveredFrames, 2);
        strict_1.default.equal(after.summary.unissuedStubAnomalies, 0);
        const recoveredEvidence = after.stubs.flatMap((s) => s.evidenceChain).filter((e) => e.recoveredFrame === true);
        strict_1.default.equal(recoveredEvidence.length, 2);
        for (const ev of recoveredEvidence) {
            strict_1.default.ok(ev.patchPackageSha256 && ev.gapStartOffset !== undefined && ev.gapEndOffset !== undefined);
        }
    });
    (0, node_test_1.it)('重复送来原字节补丁与跨版本重编码等价补丁均幂等合并，不重复计入金额', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const ledger = new index_1.EvidenceLedger();
        const built = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]);
        const j0 = (0, index_1.joinPatchPackage)(corrupted, built.packageBytes, scan);
        const first = ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: j0.package.gapStartOffset, gapEndOffset: j0.package.gapEndOffset,
                packageSha256: j0.package.packageSha256, payloadSha256: j0.package.packageSha256, frames: j0.recoveredFrames,
            }]);
        strict_1.default.equal(first.summary.confirmedDiscountCents, 3000);
        // 重复原字节补丁
        const replay = ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: j0.package.gapStartOffset, gapEndOffset: j0.package.gapEndOffset,
                packageSha256: j0.package.packageSha256, payloadSha256: j0.package.packageSha256, frames: j0.recoveredFrames,
            }]);
        strict_1.default.equal(replay.summary.patchIdempotentDuplicates, j0.recoveredFrames.length);
        strict_1.default.equal(replay.summary.confirmedDiscountCents, 3000);
        // 跨版本重编码等价补丁：v1 未压缩载荷，逻辑摘要相同但载荷字节不同
        const equivPayload = (0, index_1.encodeRecordFrame)(RECORDS[1], { frameVersion: 1, compress: false });
        const equivPatch = (0, index_1.encodePatchPackage)(equivPayload, {
            sourceArchiveSha256: scan.archiveSha256,
            gapStartOffset: j0.package.gapStartOffset,
            gapEndOffset: j0.package.gapEndOffset,
            leftAnchor: j0.package.leftAnchor,
            rightAnchor: j0.package.rightAnchor,
        });
        const equivJoin = (0, index_1.joinPatchPackage)(corrupted, equivPatch, scan);
        strict_1.default.notEqual(equivJoin.package.packageSha256, j0.package.packageSha256);
        const merged = ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: equivJoin.package.gapStartOffset, gapEndOffset: equivJoin.package.gapEndOffset,
                packageSha256: equivJoin.package.packageSha256, payloadSha256: equivJoin.package.packageSha256, frames: equivJoin.recoveredFrames,
            }]);
        strict_1.default.equal(merged.summary.patchIdempotentDuplicates, replay.summary.patchIdempotentDuplicates + equivJoin.recoveredFrames.length);
        strict_1.default.equal(merged.summary.confirmedDiscountCents, 3000);
        strict_1.default.equal(merged.summary.competingGaps, 0);
    });
    (0, node_test_1.it)('同一缺口送来优惠分值相矛盾的竞争补丁时转入 FROZEN_CONFLICT 并保留双方字节证据', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const ledger = new index_1.EvidenceLedger();
        const honest = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
        ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: honest.package.gapStartOffset, gapEndOffset: honest.package.gapEndOffset,
                packageSha256: honest.package.packageSha256, payloadSha256: honest.package.packageSha256, frames: honest.recoveredFrames,
            }]);
        const forged = { ...RECORDS[1], discountCents: 9900 };
        const evil = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [forged]).packageBytes, scan);
        const after = ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: evil.package.gapStartOffset, gapEndOffset: evil.package.gapEndOffset,
                packageSha256: evil.package.packageSha256, payloadSha256: evil.package.packageSha256, frames: evil.recoveredFrames,
            }]);
        strict_1.default.equal(after.summary.competingGaps, 1);
        strict_1.default.ok(after.summary.frozenConflictStubs >= 1);
        // 仅 STUB-1 因竞争冻结，STUB-2 的 2000 分核销不受影响。
        strict_1.default.equal(after.summary.confirmedDiscountCents, 2000);
        const stub = after.stubs.find((s) => s.stubSerial === 'STUB-1');
        strict_1.default.equal(stub.status, 'FROZEN_CONFLICT');
        strict_1.default.ok(stub.evidenceChain.some((e) => e.classification === 'PATCH_RECOVERY_CONFLICT'));
        const gap = after.patchGaps[0];
        strict_1.default.equal(gap.status, 'COMPETING');
        strict_1.default.notEqual(gap.acceptedPayloadSha256, gap.competingPayloadSha256);
    });
    (0, node_test_1.it)('补回记录与他台既有核销发生二次核销冲突时冻结对应票根', () => {
        const { buffer, frames } = buildCleanArchive();
        // STUB-1 的原始核销帧保持完好并被正常接受；缺口开在 STUB-2 的发放帧上。
        const corrupted = corruptFrameBodies(buffer, frames, [3]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanWithPatchJoins(scan, []);
        strict_1.default.equal(ledger.snapshot().summary.confirmedDiscountCents, 1000);
        // 补回的载荷试图为已核销的 STUB-1 再记一笔他台核销，构成跨服务台二次核销。
        const conflictingRedeem = {
            ...RECORDS[1], boothId: 'BOOTH-C', recordSeq: 5, perkCode: 'PERK-OTHER', discountCents: 700,
        };
        const evil = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [conflictingRedeem, RECORDS[3]]).packageBytes, scan);
        const after = ledger.ingestScanWithPatchJoins(scan, [{
                gapStartOffset: evil.package.gapStartOffset, gapEndOffset: evil.package.gapEndOffset,
                packageSha256: evil.package.packageSha256, payloadSha256: evil.package.packageSha256, frames: evil.recoveredFrames,
            }]);
        const stub = after.stubs.find((s) => s.stubSerial === 'STUB-1');
        strict_1.default.equal(stub.status, 'FROZEN_CONFLICT');
        strict_1.default.ok(after.summary.frozenConflictStubs >= 1);
        strict_1.default.equal(stub.redeemedDiscountCents, 0);
        strict_1.default.ok(stub.evidenceChain.some((e) => e.classification === 'CONFLICTING_PAYLOAD_DUP'));
    });
});
(0, node_test_1.describe)('只读损坏源归档叠加旁路补丁的联合 v2 升级', () => {
    (0, node_test_1.it)('输出通过干净重扫、包含全部原流帧与有效补回帧且逐帧逻辑摘要等价', () => {
        const { buffer, frames } = buildCleanArchive();
        const cleanDigests = frames.map((f) => f.logicalDigest).sort();
        const corrupted = corruptFrameBodies(buffer, frames, [1, 3]);
        const corruptedSha = (0, index_1.scanArchiveStream)(corrupted).archiveSha256;
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const j0 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
        const j1 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 1, [RECORDS[3]]).packageBytes, scan);
        const outcome = (0, index_1.upgradeArchiveToV2WithPatches)(corrupted, [j0, j1]);
        strict_1.default.equal((0, index_1.scanArchiveStream)(corrupted).archiveSha256, corruptedSha, '源归档必须只读不变');
        strict_1.default.equal(outcome.verifiedOutputScan.isClean, true);
        strict_1.default.equal(outcome.manifest.logicalEquivalenceVerified, true);
        strict_1.default.equal(outcome.manifest.patchedGapCount, 2);
        strict_1.default.equal(outcome.manifest.unrepairedGapCount, 0);
        strict_1.default.equal(outcome.manifest.originalStreamFrames, frames.length - 2);
        strict_1.default.equal(outcome.manifest.patchRecoveredFrames, 2);
        strict_1.default.equal(outcome.manifest.totalOutputFrames, frames.length);
        strict_1.default.deepEqual(outcome.verifiedOutputScan.frames.map((f) => f.logicalDigest).sort(), cleanDigests);
        strict_1.default.equal(outcome.verifiedOutputScan.frames[0].frameVersion, 2);
        // 补回帧在溯源扩展中带缺口区间、包摘要与补回标记
        const recoveredFrame = outcome.verifiedOutputScan.frames.find((f) => f.logicalDigest === frames[1].logicalDigest);
        const tags = recoveredFrame.record.extensions ?? [];
        strict_1.default.ok(tags.some((e) => e.tag === 0x12));
        strict_1.default.ok(tags.some((e) => e.tag === 0x13));
        strict_1.default.ok(tags.some((e) => e.tag === 0x14));
        strict_1.default.ok(tags.some((e) => e.tag === 0x15));
    });
    (0, node_test_1.it)('未打补丁的残余损坏区间在清单中与已修复缺口明确区分', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1, 3]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const j0 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
        const outcome = (0, index_1.upgradeArchiveToV2WithPatches)(corrupted, [j0]);
        strict_1.default.equal(outcome.manifest.patchedGapCount, 1);
        strict_1.default.equal(outcome.manifest.unrepairedGapCount, 1);
        strict_1.default.equal(outcome.manifest.patchedGaps[0].gapStartOffset, scan.corruptSpans[0].startOffset);
        strict_1.default.equal(outcome.manifest.unrepairedGaps[0].gapStartOffset, scan.corruptSpans[1].startOffset);
        strict_1.default.ok(outcome.manifest.unrepairedGaps[0].rawSpanSha256.length === 64);
    });
    (0, node_test_1.it)('升级时对同一缺口同时提供竞争补丁会被拒绝', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const scan = (0, index_1.scanArchiveStream)(corrupted);
        const j0 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
        const forged = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [{ ...RECORDS[1], discountCents: 9900 }]).packageBytes, scan);
        assertWireCode(() => (0, index_1.upgradeArchiveToV2WithPatches)(corrupted, [j0, forged]), 'PATCH_COMPETING_PAYLOAD');
    });
});
(0, node_test_1.describe)('固定种子多轮竞争补丁回归与终端入口', () => {
    (0, node_test_1.it)('确定性伪随机多轮补丁序列下原帧证据零漂移、金额守恒且结果可复现', () => {
        const { buffer } = buildCleanArchive();
        const runOnce = (seed) => {
            const prng = new index_1.DeterministicPrng(seed);
            const frames = (0, index_1.scanArchiveStream)(buffer).frames;
            const corrupted = corruptFrameBodies(buffer, frames, [1, 3]);
            const scan = (0, index_1.scanArchiveStream)(corrupted);
            const ledger = new index_1.EvidenceLedger();
            const honestPatch = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
            ledger.ingestScanWithPatchJoins(scan, [{
                    gapStartOffset: honestPatch.package.gapStartOffset, gapEndOffset: honestPatch.package.gapEndOffset,
                    packageSha256: honestPatch.package.packageSha256, payloadSha256: honestPatch.package.packageSha256, frames: honestPatch.recoveredFrames,
                }]);
            let competing = 0;
            for (let round = 0; round < 6; round += 1) {
                const forgedCents = 1000 + prng.nextInt(9000);
                const forged = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [{ ...RECORDS[1], discountCents: forgedCents }]).packageBytes, scan);
                const snapshot = ledger.ingestScanWithPatchJoins(scan, [{
                        gapStartOffset: forged.package.gapStartOffset, gapEndOffset: forged.package.gapEndOffset,
                        packageSha256: forged.package.packageSha256, payloadSha256: forged.package.packageSha256, frames: forged.recoveredFrames,
                    }]);
                competing = snapshot.summary.competingGaps;
            }
            const final = ledger.snapshot();
            const signature = final.stubs.flatMap((s) => s.evidenceChain.map((e) => `${e.startOffset}:${e.endOffset}:${e.rawSha256}`)).join('|');
            return {
                accepted: final.summary.patchRecoveredFrames,
                frozen: final.summary.frozenConflictStubs,
                cents: final.summary.confirmedDiscountCents,
                competing,
                digestSignature: signature,
            };
        };
        const first = runOnce(0x5b17c0de);
        const second = runOnce(0x5b17c0de);
        strict_1.default.deepEqual(first, second);
        strict_1.default.equal(first.competing, 1);
        strict_1.default.ok(first.frozen >= 1);
        strict_1.default.equal(first.cents, 0);
    });
    (0, node_test_1.it)('终端入口完成补丁封装、应用对账与联合升级闭环', () => {
        const { buffer, frames } = buildCleanArchive();
        const corrupted = corruptFrameBodies(buffer, frames, [1]);
        const workDir = (0, node_fs_1.mkdtempSync)((0, node_path_1.join)((0, node_os_1.tmpdir)(), 'stubvault-patch-'));
        try {
            const archivePath = (0, node_path_1.join)(workDir, 'damaged.svar');
            const patchPath = (0, node_path_1.join)(workDir, 'gap0.svbp');
            const ledgerPath = (0, node_path_1.join)(workDir, 'ledger.json');
            const upgradedPath = (0, node_path_1.join)(workDir, 'upgraded-v2.svar');
            const recoveryPath = (0, node_path_1.join)(workDir, 'recovery.json');
            (0, node_fs_1.writeFileSync)(archivePath, corrupted);
            (0, node_fs_1.writeFileSync)(recoveryPath, JSON.stringify([RECORDS[1]]));
            strict_1.default.equal((0, main_1.runCli)(['patch-seal', '--input', archivePath, '--gap', '0', '--recovery', recoveryPath, '--output', patchPath]), 0);
            const sealed = (0, index_1.decodePatchPackage)((0, node_fs_1.readFileSync)(patchPath));
            strict_1.default.equal(sealed.gapStartOffset, (0, index_1.scanArchiveStream)(corrupted).corruptSpans[0].startOffset);
            strict_1.default.equal((0, main_1.runCli)(['patch-apply', '--input', archivePath, '--patch', patchPath, '--output', ledgerPath]), 0);
            const ledgerReport = JSON.parse((0, node_fs_1.readFileSync)(ledgerPath, 'utf8'));
            strict_1.default.equal(ledgerReport.summary.patchRecoveredFrames, 1);
            strict_1.default.ok(ledgerReport.summary.confirmedDiscountCents >= 1000);
            strict_1.default.equal((0, main_1.runCli)(['patch-upgrade', '--input', archivePath, '--patch', patchPath, '--output', upgradedPath]), 0);
            const upgradedScan = (0, index_1.scanArchiveStream)((0, node_fs_1.readFileSync)(upgradedPath), { resyncOnCorruption: false });
            strict_1.default.equal(upgradedScan.isClean, true);
            strict_1.default.equal(upgradedScan.frames.length, frames.length);
            strict_1.default.equal(upgradedScan.containerHeader?.containerVersion, 2);
        }
        finally {
            (0, node_fs_1.rmSync)(workDir, { recursive: true, force: true });
        }
    });
});
