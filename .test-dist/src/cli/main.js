"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.runCli = runCli;
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
const fuzzCampaign_1 = require("../adversarial/fuzzCampaign");
const constants_1 = require("../protocol/constants");
const checksum_1 = require("../protocol/checksum");
const evidenceLedger_1 = require("../reconcile/evidenceLedger");
const bypassPatch_1 = require("../wire/bypassPatch");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const upgrader_1 = require("../wire/upgrader");
function runBypassPatchScenario(scenario) {
    // 以 v2 干净归档为基准：按帧序号在帧体内制造两处独立扇区损坏，模拟拔盘瞬间损毁。
    const baseRecords = [];
    // 末尾额外补一帧作为流尾哨兵，保证被损毁帧之后仍有可重同步的合法帧。
    for (let idx = 0; idx < Math.max(...scenario.damagedFrameIndexes) + 2; idx += 1) {
        baseRecords.push({
            boothId: `BOOTH-PATCH-${idx % 2 === 0 ? 'P1' : 'Q2'}`,
            recordSeq: Math.floor(idx / 2) + 1,
            operation: idx % 2 === 0 ? 'ISSUE_STUB' : 'REDEEM_PERK',
            stubSerial: `STUB-PATCH-${Math.floor(idx / 2) + 1}`,
            eventTimestampSec: 1_765_400_000 + idx * 100,
            ...(idx % 2 === 0 ? { seatZone: `PATCH-ZONE-${idx}` } : { perkCode: `PERK-PATCH-${idx}`, discountCents: 1000 * (Math.floor(idx / 2) + 1) }),
        });
    }
    const clean = (0, frameCodec_1.encodeArchive)(baseRecords, { containerVersion: 2, frameVersion: 2, compress: true });
    const cleanScan = (0, resyncScanner_1.scanArchiveStream)(clean);
    const damaged = Buffer.from(clean);
    for (const frameIdx of scenario.damagedFrameIndexes) {
        const frame = cleanScan.frames[frameIdx];
        if (!frame)
            continue;
        for (let pos = frame.startOffset + 20; pos < frame.endOffset - 2; pos += 1)
            damaged[pos] = (damaged[pos] ^ 0x5a) & 0xff;
    }
    const damagedSha = (0, checksum_1.sha256Hex)(damaged);
    const damagedScan = (0, resyncScanner_1.scanArchiveStream)(damaged);
    // 补回的应是"驻场技术员从本地循环缓存导出的"原记录，即被损毁帧的真实逻辑内容。
    const recoveryRecordsByGap = scenario.damagedFrameIndexes.map((frameIdx) => {
        const original = cleanScan.frames[frameIdx];
        return original ? [original.record] : [];
    });
    const joins = [];
    const gapCount = Math.min(damagedScan.corruptSpans.length, recoveryRecordsByGap.length);
    for (let gapIdx = 0; gapIdx < gapCount; gapIdx += 1) {
        const built = (0, bypassPatch_1.buildPatchPackageForGap)(damaged, damagedScan, gapIdx, recoveryRecordsByGap[gapIdx]);
        joins.push((0, bypassPatch_1.joinPatchPackage)(damaged, built.packageBytes, damagedScan));
    }
    const ledger = new evidenceLedger_1.EvidenceLedger();
    const joined = ledger.ingestScanWithPatchJoins(damagedScan, joins.map((join) => ({
        gapStartOffset: join.package.gapStartOffset,
        gapEndOffset: join.package.gapEndOffset,
        packageSha256: join.package.packageSha256,
        payloadSha256: (0, checksum_1.sha256Hex)(join.package.payload),
        frames: join.recoveredFrames,
    })));
    const upgrade = (0, upgrader_1.upgradeArchiveToV2WithPatches)(damaged, joins);
    const cleanDigests = cleanScan.frames.map((frame) => frame.logicalDigest).sort();
    // 竞争补丁：对首个缺口送入优惠分值矛盾的载荷，应冻结而不改写已接受结果。
    const competingRecords = recoveryRecordsByGap[0].map((record) => ({
        ...record, discountCents: scenario.competingDiscountCents,
    }));
    const competingBuilt = (0, bypassPatch_1.buildPatchPackageForGap)(damaged, damagedScan, 0, competingRecords);
    const competingJoin = (0, bypassPatch_1.joinPatchPackage)(damaged, competingBuilt.packageBytes, damagedScan);
    const competingSnapshot = ledger.ingestScanWithPatchJoins(damagedScan, [{
            gapStartOffset: competingJoin.package.gapStartOffset,
            gapEndOffset: competingJoin.package.gapEndOffset,
            packageSha256: competingJoin.package.packageSha256,
            payloadSha256: (0, checksum_1.sha256Hex)(competingJoin.package.payload),
            frames: competingJoin.recoveredFrames,
        }]);
    const expected = scenario.expectedAssertions;
    const verified = upgrade.manifest.patchedGapCount === expected.patchedGapCount
        && upgrade.manifest.patchRecoveredFrames === expected.patchRecoveredFrames
        && (0, checksum_1.sha256Hex)(damaged) === damagedSha
        && upgrade.verifiedOutputScan.isClean
        && JSON.stringify(upgrade.verifiedOutputScan.frames.map((f) => f.logicalDigest).sort()) === JSON.stringify(cleanDigests)
        && joined.summary.confirmedDiscountCents === expected.confirmedDiscountCentsAfterPatches
        && competingSnapshot.summary.competingGaps >= 1;
    return {
        verified,
        detail: {
            damagedSpans: damagedScan.corruptSpans.length,
            patchedGaps: upgrade.manifest.patchedGapCount,
            patchRecoveredFrames: upgrade.manifest.patchRecoveredFrames,
            confirmedDiscountCentsAfterPatches: joined.summary.confirmedDiscountCents,
            competingGaps: competingSnapshot.summary.competingGaps,
            frozenConflictStubs: competingSnapshot.summary.frozenConflictStubs,
            originalArchiveStable: (0, checksum_1.sha256Hex)(damaged) === damagedSha,
            outputLogicEquivalent: JSON.stringify(upgrade.verifiedOutputScan.frames.map((f) => f.logicalDigest).sort()) === JSON.stringify(cleanDigests),
        },
    };
}
function readFlagValue(args, flag) {
    const idx = args.indexOf(flag);
    return idx === -1 || idx + 1 >= args.length ? undefined : args[idx + 1];
}
function readFlagValues(args, flag) {
    const values = [];
    for (let idx = 0; idx < args.length; idx += 1) {
        if (args[idx] === flag && idx + 1 < args.length)
            values.push(args[idx + 1]);
    }
    return values;
}
function fail(message, code = 1) {
    process.stderr.write(`${message}\n`);
    return code;
}
function readArchive(path) {
    return (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), path));
}
function runFixtureVerify(args) {
    const fixtureRel = readFlagValue(args, '--fixture');
    if (!fixtureRel) {
        process.stderr.write('缺少 --fixture <path> 参数\n');
        return 2;
    }
    const fixture = JSON.parse((0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), fixtureRel), 'utf8'));
    const v1Archive = (0, frameCodec_1.encodeArchive)(fixture.primaryV1Records, {
        containerVersion: 1, frameVersion: 1, compress: false,
        venueEpoch: fixture.venueMeta.venueEpoch, createdAtSec: fixture.venueMeta.createdAtSec,
    });
    const garbageAscii = Buffer.from(fixture.corruptSpliceScenario.injectedAsciiGarbage, 'utf8');
    const decoyCrcHeader = (0, fuzzCampaign_1.buildCraftedFrameWithValidCrcs)(Buffer.from('corrupt-inner-body', 'utf8'), {
        frameVersion: 2, compressed: false, declaredCompressedLength: 18, declaredUncompressedLength: 18,
    });
    decoyCrcHeader[decoyCrcHeader.byteLength - 2] ^= 0xff;
    const trailingFrames = fixture.corruptSpliceScenario.trailingV2Records.map((rec) => (0, frameCodec_1.encodeRecordFrame)(rec, { frameVersion: 2, compress: true }));
    const splicedStream = Buffer.concat([v1Archive, garbageAscii, decoyCrcHeader, ...trailingFrames]);
    const splicedScan = (0, resyncScanner_1.scanArchiveStream)(splicedStream, { resyncOnCorruption: true });
    if (splicedScan.frames.length !== fixture.expectedAssertions.recoveredFrameCountAfterSplice || splicedScan.resyncCount < 1) {
        process.stderr.write(`重同步恢复帧数不符合预期: ${splicedScan.frames.length}\n`);
        return 1;
    }
    const upgradeOutcome = (0, upgrader_1.upgradeArchiveToV2)(splicedStream, { allowBypassCorruptSpans: true, attachProvenanceTlv: true });
    if (!upgradeOutcome.manifest.logicalEquivalenceVerified || upgradeOutcome.manifest.bypassedSpans.length < 1) {
        process.stderr.write('v1->v2 离线格式升级逻辑等价校验未通过\n');
        return 1;
    }
    let patchScenarioSummary = null;
    if (fixture.bypassPatchScenario) {
        const scenarioOutcome = runBypassPatchScenario(fixture.bypassPatchScenario);
        if (!scenarioOutcome.verified) {
            process.stderr.write(`旁路补丁场景校验未通过: ${JSON.stringify(scenarioOutcome.detail)}\n`);
            return 1;
        }
        patchScenarioSummary = scenarioOutcome.detail;
    }
    const ledger = new evidenceLedger_1.EvidenceLedger();
    ledger.ingestScanResult(splicedScan, 'raw-spliced-spool');
    ledger.ingestScanResult(splicedScan, 'exact-replay-spool');
    const preTamperSnap = ledger.ingestScanResult(upgradeOutcome.verifiedOutputScan, 'upgraded-v2-spool');
    const expectedExactDups = splicedScan.frames.length + fixture.corruptSpliceScenario.trailingV2Records.length;
    if (preTamperSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsBeforeTamper ||
        preTamperSnap.summary.exactWireDuplicates !== expectedExactDups ||
        preTamperSnap.summary.crossVersionEquivDuplicates !== fixture.primaryV1Records.length) {
        process.stderr.write('跨版本重复收录与优惠核对金额不符合预期\n');
        return 1;
    }
    const tamperArchive = (0, frameCodec_1.encodeArchive)(fixture.tamperConflictRecords, { containerVersion: 2, frameVersion: 2, compress: true });
    const tamperScan = (0, resyncScanner_1.scanArchiveStream)(tamperArchive, { resyncOnCorruption: false });
    const finalSnap = ledger.ingestScanResult(tamperScan, 'tampered-late-spool');
    if (finalSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsAfterTamper ||
        finalSnap.summary.frozenConflictStubs < 1 ||
        finalSnap.summary.unissuedStubAnomalies < 1) {
        process.stderr.write('篡改载荷冲突冻结或未发放票根拦截结果不符合预期\n');
        return 1;
    }
    const fuzzReport = (0, fuzzCampaign_1.runAdversarialCampaign)({
        seed: fixture.expectedAssertions.fuzzSeed,
        iterations: fixture.expectedAssertions.fuzzIterations,
        corpusRecords: fixture.primaryV1Records,
    });
    if (!fuzzReport.allInvariantsHeld) {
        process.stderr.write(`确定性对抗回归出现违例: ${JSON.stringify(fuzzReport.violations)}\n`);
        return 1;
    }
    process.stdout.write(`${JSON.stringify({
        status: 'verified',
        recoveredFrames: splicedScan.frames.length,
        resyncRecoveries: splicedScan.resyncCount,
        decoysRejected: splicedScan.decoyCandidatesRejected,
        upgradedV1Frames: upgradeOutcome.manifest.v1FramesUpgraded,
        bypassedCorruptBytes: upgradeOutcome.manifest.totalBypassedBytes,
        bypassPatchScenario: patchScenarioSummary,
        ledgerSummary: finalSnap.summary,
        fuzzCampaign: {
            seed: fuzzReport.seed,
            iterations: fuzzReport.iterations,
            sentinelChecksPassed: fuzzReport.sentinelChecksPassed,
            allInvariantsHeld: fuzzReport.allInvariantsHeld,
        },
    }, null, 2)}\n`);
    return 0;
}
function runInspect(args) {
    const inputRel = readFlagValue(args, '--input');
    if (!inputRel) {
        process.stderr.write('缺少 --input <archive.svar> 参数\n');
        return 2;
    }
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: !args.includes('--no-resync') });
    const ledger = (0, evidenceLedger_1.reconcileScannedFrames)(scan, inputRel);
    process.stdout.write(`${JSON.stringify({
        archiveSha256: scan.archiveSha256, totalBytes: scan.totalBytes, isClean: scan.isClean,
        frameCount: scan.frames.length, resyncCount: scan.resyncCount,
        corruptSpans: scan.corruptSpans, reconciliation: ledger.summary,
    }, null, 2)}\n`);
    return 0;
}
function runUpgrade(args) {
    const inputRel = readFlagValue(args, '--input');
    const outputRel = readFlagValue(args, '--output');
    if (!inputRel || !outputRel) {
        process.stderr.write('用法: upgrade --input <src.svar> --output <dst.svar>\n');
        return 2;
    }
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    const outcome = (0, upgrader_1.upgradeArchiveToV2)(raw, { allowBypassCorruptSpans: true });
    (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), outcome.upgradedBuffer);
    process.stdout.write(`${JSON.stringify(outcome.manifest, null, 2)}\n`);
    return 0;
}
function runFuzzCheck(args) {
    const seed = Number.parseInt(readFlagValue(args, '--seed') ?? '20261210', 10);
    const iterations = Number.parseInt(readFlagValue(args, '--iterations') ?? '60', 10);
    if (!Number.isInteger(seed) || !Number.isInteger(iterations) || iterations < 1) {
        process.stderr.write('种子与迭代次数必须为有效整数\n');
        return 2;
    }
    const report = (0, fuzzCampaign_1.runAdversarialCampaign)({ seed, iterations });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.allInvariantsHeld ? 0 : 1;
}
function runPatchSeal(args) {
    const inputRel = readFlagValue(args, '--input');
    const outputRel = readFlagValue(args, '--output');
    const gapIndexRaw = readFlagValue(args, '--gap');
    const recoveryRel = readFlagValue(args, '--recovery');
    if (!inputRel || !outputRel || gapIndexRaw === undefined || !recoveryRel) {
        return fail('用法: patch-seal --input <damaged.svar> --gap <idx> --recovery <records.json> --output <patch.svbp>', 2);
    }
    const gapIndex = Number.parseInt(gapIndexRaw, 10);
    if (!Number.isInteger(gapIndex) || gapIndex < 0)
        return fail('--gap 必须为非负整数', 2);
    const raw = readArchive(inputRel);
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: true });
    const recoveryRecords = JSON.parse((0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), recoveryRel), 'utf8'));
    const built = (0, bypassPatch_1.buildPatchPackageForGap)(raw, scan, gapIndex, recoveryRecords);
    (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), built.packageBytes);
    process.stdout.write(`${JSON.stringify({
        status: 'sealed',
        sourceArchiveSha256: built.package.sourceArchiveSha256,
        gapStartOffset: built.package.gapStartOffset,
        gapEndOffset: built.package.gapEndOffset,
        payloadBytes: built.package.payload.byteLength,
        packageSha256: built.package.packageSha256,
        packageBytes: built.packageBytes.byteLength,
    }, null, 2)}\n`);
    return 0;
}
function runPatchApply(args) {
    const inputRel = readFlagValue(args, '--input');
    const patchRels = readFlagValues(args, '--patch');
    if (!inputRel || patchRels.length === 0) {
        return fail('用法: patch-apply --input <damaged.svar> --patch <a.svbp> [--patch <b.svbp> ...] [--output <ledger.json>]', 2);
    }
    const outputRel = readFlagValue(args, '--output');
    const raw = readArchive(inputRel);
    const sourceShaBefore = (0, checksum_1.sha256Hex)(raw);
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: true });
    const ledger = new evidenceLedger_1.EvidenceLedger();
    ledger.ingestScanResult(scan, inputRel);
    const originalEvidenceFingerprint = JSON.stringify(ledger.snapshot().stubs.flatMap((s) => s.evidenceChain.map((e) => [e.startOffset, e.endOffset, e.rawSha256])));
    const joins = [];
    const rejected = [];
    let peakJoinBuffer = 0;
    for (const patchRel of patchRels) {
        try {
            const patchBytes = readArchive(patchRel);
            const decoded = (0, bypassPatch_1.decodePatchPackage)(patchBytes, { expectedArchiveSha256: sourceShaBefore });
            // 先单独解码以取得 payloadSha256；joinPatchPackage 内部再完整校验一次。
            const joined = (0, bypassPatch_1.joinPatchPackage)(raw, patchBytes, scan);
            const payloadSha256 = (0, checksum_1.sha256Hex)(decoded.payload);
            const outcome = ledger.ingestPatchRecovery(joined.package.gapStartOffset, joined.package.gapEndOffset, joined.package.packageSha256, payloadSha256, joined.recoveredFrames, patchRel);
            joins.push(joined);
            peakJoinBuffer = Math.max(peakJoinBuffer, joined.joinWorkingBufferBytes);
            if (outcome.gapStatus === 'COMPETING') {
                rejected.push({ patch: patchRel, code: 'PATCH_COMPETING_PAYLOAD', message: '同缺口竞争载荷，票根已冻结' });
            }
        }
        catch (err) {
            const code = err instanceof constants_1.WireCodecError ? err.code : 'PATCH_PACKAGE_BAD_MAGIC';
            rejected.push({ patch: patchRel, code, message: err instanceof Error ? err.message : String(err) });
        }
    }
    if (!args.includes('--allow-rejects') && rejected.length > 0) {
        process.stdout.write(`${JSON.stringify({ status: 'rejected', rejected }, null, 2)}\n`);
        return 1;
    }
    const snapshot = ledger.snapshot();
    const originalEvidenceAfter = JSON.stringify(snapshot.stubs.flatMap((s) => s.evidenceChain
        .filter((e) => e.recoveredFrame !== true)
        .map((e) => [e.startOffset, e.endOffset, e.rawSha256])));
    const originalEvidenceIntact = originalEvidenceFingerprint === originalEvidenceAfter;
    if (!originalEvidenceIntact) {
        return fail('内部不变量被破坏：打补丁后原流证据偏移/哈希发生漂移');
    }
    if (outputRel)
        (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), `${JSON.stringify({
            sourceArchiveSha256: sourceShaBefore,
            joins: joins.map((join) => ({
                gapStartOffset: join.package.gapStartOffset,
                gapEndOffset: join.package.gapEndOffset,
                gapSkippedBytes: join.gapSkippedBytes,
                payloadByteLength: join.payloadByteLength,
                payloadBadBytesSkipped: join.payloadBadBytesSkipped,
                packageSha256: join.package.packageSha256,
                recoveredFrames: join.recoveredFrames.map((f) => ({ stubSerial: f.record.stubSerial, logicalDigest: f.logicalDigest })),
            })),
            rejected,
            summary: snapshot.summary,
            patchGaps: snapshot.patchGaps,
        }, null, 2)}\n`);
    process.stdout.write(`${JSON.stringify({
        status: rejected.length > 0 ? 'partial' : 'applied',
        sourceArchiveSha256: sourceShaBefore,
        sourceArchiveUnchanged: (0, checksum_1.sha256Hex)(raw) === sourceShaBefore,
        acceptedPatches: joins.length,
        rejectedPatches: rejected.length,
        rejected,
        peakJoinWorkingBufferBytes: peakJoinBuffer,
        originalEvidenceIntact,
        summary: snapshot.summary,
    }, null, 2)}\n`);
    return rejected.length > 0 ? 1 : 0;
}
function runPatchUpgrade(args) {
    const inputRel = readFlagValue(args, '--input');
    const outputRel = readFlagValue(args, '--output');
    const patchRels = readFlagValues(args, '--patch');
    if (!inputRel || !outputRel) {
        return fail('用法: patch-upgrade --input <damaged.svar> --patch <a.svbp> [--patch <b.svbp>...] --output <upgraded-v2.svar>', 2);
    }
    const raw = readArchive(inputRel);
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: true });
    const joins = [];
    const rejected = [];
    for (const patchRel of patchRels) {
        try {
            joins.push((0, bypassPatch_1.joinPatchPackage)(raw, readArchive(patchRel), scan));
        }
        catch (err) {
            rejected.push({
                patch: patchRel,
                code: err instanceof constants_1.WireCodecError ? err.code : 'PATCH_PACKAGE_BAD_MAGIC',
                message: err instanceof Error ? err.message : String(err),
            });
        }
    }
    if (!args.includes('--allow-rejects') && rejected.length > 0) {
        process.stdout.write(`${JSON.stringify({ status: 'rejected', rejected }, null, 2)}\n`);
        return 1;
    }
    const outcome = (0, upgrader_1.upgradeArchiveToV2WithPatches)(raw, joins);
    (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), outcome.upgradedBuffer);
    process.stdout.write(`${JSON.stringify({
        status: 'upgraded',
        ...outcome.manifest,
        rejectedPatches: rejected,
    }, null, 2)}\n`);
    return 0;
}
function runCli(argv) {
    const [subcommand, ...rest] = argv;
    switch (subcommand) {
        case 'fixture-verify': return runFixtureVerify(rest);
        case 'inspect': return runInspect(rest);
        case 'upgrade': return runUpgrade(rest);
        case 'fuzz-check': return runFuzzCheck(rest);
        case 'patch-seal': return runPatchSeal(rest);
        case 'patch-apply': return runPatchApply(rest);
        case 'patch-upgrade': return runPatchUpgrade(rest);
        default:
            process.stderr.write('可用子命令: fixture-verify | inspect | upgrade | fuzz-check | patch-seal | patch-apply | patch-upgrade\n');
            return 2;
    }
}
if (require.main === module) {
    process.exitCode = runCli(process.argv.slice(2));
}
