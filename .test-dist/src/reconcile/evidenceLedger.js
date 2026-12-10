"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.EvidenceLedger = void 0;
exports.reconcileScannedFrames = reconcileScannedFrames;
class EvidenceLedger {
    sequenceTable = new Map();
    stubTable = new Map();
    checkpointTable = new Map();
    patchGapTable = new Map();
    digestToSerial = new Map();
    totalIngestedFrames = 0;
    primaryAcceptedFrames = 0;
    exactWireDuplicates = 0;
    crossVersionEquivDuplicates = 0;
    conflictingPayloadDuplicates = 0;
    unissuedStubAnomalies = 0;
    patchRecoveredFrames = 0;
    patchIdempotentDuplicates = 0;
    patchCompetingConflicts = 0;
    getOrCreateStub(stubSerial) {
        let entry = this.stubTable.get(stubSerial);
        if (!entry) {
            entry = {
                stubSerial, status: 'UNISSUED_ANOMALY', wasIssued: false, issuedByBooth: null,
                issuedAtSec: null, seatZone: null, redeemedByBooth: null, redeemedPerkCode: null,
                tentativeDiscountCents: 0, frozenConflictReason: null, waitingForIssueFrame: false,
                notes: [], evidenceChain: [],
            };
            this.stubTable.set(stubSerial, entry);
        }
        return entry;
    }
    freezeStub(stubSerial, reason, extraPotentialCents = 0) {
        const entry = this.getOrCreateStub(stubSerial);
        entry.status = 'FROZEN_CONFLICT';
        if (!entry.frozenConflictReason)
            entry.frozenConflictReason = reason;
        if (extraPotentialCents > entry.tentativeDiscountCents)
            entry.tentativeDiscountCents = extraPotentialCents;
        return entry;
    }
    buildEvidence(envelope, sourceLabel, classification) {
        const patch = envelope.patchRecovery;
        return {
            sourceLabel, frameIndex: envelope.frameIndex, boothId: envelope.record.boothId,
            recordSeq: envelope.record.recordSeq, startOffset: envelope.startOffset, endOffset: envelope.endOffset,
            frameVersion: envelope.frameVersion, wasCompressed: envelope.wasCompressed,
            rawSha256: envelope.rawSha256, logicalDigest: envelope.logicalDigest, classification,
            ...(patch
                ? {
                    patchPackageSha256: patch.patchPackageSha256,
                    gapStartOffset: patch.gapStartOffset,
                    gapEndOffset: patch.gapEndOffset,
                    recoveredFrame: true,
                }
                : {}),
        };
    }
    /**
     * 缺口级补丁决策：返回 ACCEPT_FIRST / IDEMPOTENT / COMPETING。
     * 竞争载荷在此阶段原子地冻结涉及票根并保留双方证据；ACCEPT_FIRST 的登记由调用方在
     * 逐帧入账成功后通过 commitPatchGapAcceptance 提交，避免半途污染台账。
     */
    beginPatchGap(gapStartOffset, gapEndOffset, packageSha256, payloadSha256, frames, sourceLabel) {
        const gapKey = `${gapStartOffset}:${gapEndOffset}`;
        const gapState = this.patchGapTable.get(gapKey);
        if (gapState && gapState.status === 'COMPETING') {
            this.patchCompetingConflicts += frames.length;
            return 'COMPETING';
        }
        if (gapState && gapState.acceptedPayloadSha256 === payloadSha256) {
            this.patchIdempotentDuplicates += frames.length;
            return 'IDEMPOTENT';
        }
        if (gapState) {
            const sortedAccepted = [...gapState.acceptedLogicalDigests].sort();
            const sortedIncoming = frames.map((frame) => frame.logicalDigest).sort();
            if (sortedAccepted.length === sortedIncoming.length
                && sortedAccepted.every((digest, idx) => digest === sortedIncoming[idx])) {
                this.patchIdempotentDuplicates += frames.length;
                return 'IDEMPOTENT';
            }
            gapState.status = 'COMPETING';
            gapState.competingPayloadSha256 = payloadSha256;
            gapState.competingPackageSha256 = packageSha256;
            gapState.competingLogicalDigests.push(...frames.map((frame) => frame.logicalDigest));
            this.patchCompetingConflicts += frames.length;
            const conflictEvidence = frames.map((frame) => this.buildEvidence({ ...frame, patchRecovery: { patchPackageSha256: packageSha256, gapStartOffset, gapEndOffset } }, sourceLabel, 'PATCH_RECOVERY_CONFLICT'));
            const incomingMaxDiscountCents = Math.max(0, ...frames.map((f) => f.record.discountCents ?? 0));
            const alreadyFrozenSerials = new Set();
            for (const frame of frames) {
                const serial = frame.record.stubSerial;
                if (alreadyFrozenSerials.has(serial))
                    continue;
                const stub = this.freezeStub(serial, `缺口 [${gapStartOffset}, ${gapEndOffset}) 收到与既有补回记录相矛盾的竞争载荷`, Math.max(incomingMaxDiscountCents, gapState.acceptedMaxDiscountCents));
                stub.evidenceChain.push(...conflictEvidence);
                alreadyFrozenSerials.add(serial);
            }
            for (const serial of this.serialsForGapDigests(gapState.acceptedLogicalDigests)) {
                if (alreadyFrozenSerials.has(serial))
                    continue;
                const stub = this.freezeStub(serial, `缺口 [${gapStartOffset}, ${gapEndOffset}) 已接受补回记录后出现竞争补丁`, Math.max(incomingMaxDiscountCents, gapState.acceptedMaxDiscountCents));
                stub.evidenceChain.push(...conflictEvidence);
            }
            return 'COMPETING';
        }
        return 'ACCEPT_FIRST';
    }
    applyPatchGapFrames(gapStartOffset, gapEndOffset, packageSha256, frames, sourceLabel) {
        const acceptedDigests = [];
        const deferred = [];
        let maxDiscountCents = 0;
        for (const frame of frames) {
            const withProvenance = {
                ...frame,
                patchRecovery: { patchPackageSha256: packageSha256, gapStartOffset, gapEndOffset },
            };
            const classification = this.ingestEnvelope(withProvenance, sourceLabel);
            if (classification === 'PRIMARY_ACCEPTED' || classification === 'EXACT_WIRE_DUP'
                || classification === 'CROSS_VERSION_EQUIV_DUP' || classification === 'PATCH_RECOVERY_ACCEPTED') {
                acceptedDigests.push(frame.logicalDigest);
                this.digestToSerial.set(frame.logicalDigest, frame.record.stubSerial);
                this.patchRecoveredFrames += 1;
                maxDiscountCents = Math.max(maxDiscountCents, frame.record.discountCents ?? 0);
            }
            else {
                deferred.push(frame);
            }
        }
        return { acceptedDigests, deferred, maxDiscountCents };
    }
    commitPatchGapAcceptance(gapStartOffset, gapEndOffset, packageSha256, payloadSha256, acceptedDigests, deferredCount, maxDiscountCents) {
        const nextGapState = {
            gapStartOffset,
            gapEndOffset,
            status: deferredCount > 0 ? 'COMPETING' : 'PATCHED',
            acceptedPayloadSha256: payloadSha256,
            acceptedPackageSha256: packageSha256,
            acceptedLogicalDigests: [...acceptedDigests],
            acceptedMaxDiscountCents: maxDiscountCents,
            competingPayloadSha256: null,
            competingPackageSha256: null,
            competingLogicalDigests: [],
        };
        this.patchGapTable.set(`${gapStartOffset}:${gapEndOffset}`, nextGapState);
        return nextGapState;
    }
    /**
     * 以补丁补回帧入账：先在暂存区完成全量决策，再原子提交，确保任何竞争/冲突
     * 都不会污染原流已入账的既有结果。同缺口同载荷（含跨版本重编码等价）幂等合并。
     */
    ingestPatchRecovery(gapStartOffset, gapEndOffset, packageSha256, payloadSha256, frames, sourceLabel = 'bypass-patch') {
        const decision = this.beginPatchGap(gapStartOffset, gapEndOffset, packageSha256, payloadSha256, frames, sourceLabel);
        if (decision === 'COMPETING') {
            return { gapStatus: 'COMPETING', idempotent: false, recoveredFrames: 0, conflictingFrames: frames.length, deferredFrames: [] };
        }
        if (decision === 'IDEMPOTENT') {
            return { gapStatus: 'PATCHED', idempotent: true, recoveredFrames: 0, conflictingFrames: 0, deferredFrames: [] };
        }
        const applied = this.applyPatchGapFrames(gapStartOffset, gapEndOffset, packageSha256, frames, sourceLabel);
        const state = this.commitPatchGapAcceptance(gapStartOffset, gapEndOffset, packageSha256, payloadSha256, applied.acceptedDigests, applied.deferred.length, applied.maxDiscountCents);
        return {
            gapStatus: state.status,
            idempotent: false,
            recoveredFrames: applied.acceptedDigests.length,
            conflictingFrames: applied.deferred.length,
            deferredFrames: applied.deferred,
        };
    }
    /**
     * 按物理位置联合入账：对每个缺口在其左锚点之后、右锚点之前的原始流位置插入补回帧，
     * 使补回的 ISSUE 先于后续 REDEEM 参与生命周期判定；原流帧偏移与哈希保持不变。
     */
    ingestScanWithPatchJoins(scan, joins, defaultSourceLabel = 'patch-joined-spool') {
        const orderedJoins = [...joins].sort((a, b) => a.gapStartOffset - b.gapStartOffset);
        for (let i = 1; i < orderedJoins.length; i += 1) {
            if (orderedJoins[i].gapStartOffset === orderedJoins[i - 1].gapStartOffset) {
                throw new Error('同一缺口在一次联合入账中出现重复补丁描述');
            }
        }
        let joinIdx = 0;
        const applyJoin = (join) => {
            const label = join.sourceLabel ?? defaultSourceLabel;
            const decision = this.beginPatchGap(join.gapStartOffset, join.gapEndOffset, join.packageSha256, join.payloadSha256, join.frames, label);
            if (decision !== 'ACCEPT_FIRST')
                return;
            const applied = this.applyPatchGapFrames(join.gapStartOffset, join.gapEndOffset, join.packageSha256, join.frames, label);
            this.commitPatchGapAcceptance(join.gapStartOffset, join.gapEndOffset, join.packageSha256, join.payloadSha256, applied.acceptedDigests, applied.deferred.length, applied.maxDiscountCents);
        };
        for (const frame of scan.frames) {
            while (joinIdx < orderedJoins.length && orderedJoins[joinIdx].gapEndOffset <= frame.startOffset) {
                applyJoin(orderedJoins[joinIdx]);
                joinIdx += 1;
            }
            this.ingestEnvelope(frame, defaultSourceLabel);
        }
        while (joinIdx < orderedJoins.length) {
            applyJoin(orderedJoins[joinIdx]);
            joinIdx += 1;
        }
        return this.snapshot();
    }
    serialsForGapDigests(digests) {
        const serials = new Set();
        for (const digest of digests) {
            const serial = this.digestToSerial.get(digest);
            if (serial !== undefined)
                serials.add(serial);
        }
        return [...serials];
    }
    ingestEnvelope(envelope, sourceLabel = 'default-spool') {
        this.totalIngestedFrames += 1;
        const { record } = envelope;
        const seqKey = `${record.boothId}#${record.recordSeq}`;
        const existingSeq = this.sequenceTable.get(seqKey);
        if (existingSeq) {
            if (envelope.logicalDigest === existingSeq.logicalDigest && !existingSeq.hasConflict) {
                const isExactRaw = existingSeq.seenRawHashes.has(envelope.rawSha256);
                const classification = isExactRaw ? 'EXACT_WIRE_DUP' : 'CROSS_VERSION_EQUIV_DUP';
                if (isExactRaw)
                    this.exactWireDuplicates += 1;
                else {
                    existingSeq.seenRawHashes.add(envelope.rawSha256);
                    this.crossVersionEquivDuplicates += 1;
                }
                const evidence = this.buildEvidence(envelope, sourceLabel, classification);
                if (existingSeq.isCheckpoint)
                    this.checkpointTable.get(seqKey)?.evidenceChain.push(evidence);
                else
                    this.getOrCreateStub(record.stubSerial).evidenceChain.push(evidence);
                return classification;
            }
            // 同一补回帧重复送达：若其首次入账时状态仍待修复（例如发放帧后到），
            // 允许以同样的字节重复入账来推进追溯修复，而非判为篡改冲突。
            if (existingSeq.patchOrigin
                && existingSeq.seenRawHashes.has(envelope.rawSha256)
                && this.stubTable.get(record.stubSerial)?.waitingForIssueFrame === true
                && this.stubTable.get(record.stubSerial)?.wasIssued !== true) {
                const evidence = this.buildEvidence(envelope, sourceLabel, 'PATCH_RECOVERY_EQUIV_DUP');
                this.getOrCreateStub(record.stubSerial).evidenceChain.push(evidence);
                this.patchIdempotentDuplicates += 1;
                return 'CROSS_VERSION_EQUIV_DUP';
            }
            existingSeq.hasConflict = true;
            this.conflictingPayloadDuplicates += 1;
            const evidence = this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP');
            if (existingSeq.isCheckpoint) {
                const cp = this.checkpointTable.get(seqKey);
                if (cp) {
                    cp.conflicted = true;
                    cp.evidenceChain.push(evidence);
                }
            }
            else {
                this.freezeStub(existingSeq.firstStubSerial, `服务台序号 ${seqKey} 出现载荷摘要不一致的篡改冲突帧`, record.discountCents ?? 0).evidenceChain.push(evidence);
            }
            if (!existingSeq.isCheckpoint && record.stubSerial !== existingSeq.firstStubSerial) {
                this.freezeStub(record.stubSerial, `服务台序号 ${seqKey} 跨票根号篡改关联冻结`, record.discountCents ?? 0).evidenceChain.push(evidence);
            }
            else if (existingSeq.isCheckpoint && record.operation !== 'CHECKPOINT_SEAL') {
                this.freezeStub(record.stubSerial, `封口序号 ${seqKey} 被篡改为普通票根业务帧`, record.discountCents ?? 0).evidenceChain.push(evidence);
            }
            return 'CONFLICTING_PAYLOAD_DUP';
        }
        const isCheckpoint = record.operation === 'CHECKPOINT_SEAL';
        const seqState = {
            boothId: record.boothId, recordSeq: record.recordSeq, firstStubSerial: record.stubSerial,
            isCheckpoint, logicalDigest: envelope.logicalDigest, seenRawHashes: new Set([envelope.rawSha256]), hasConflict: false,
            patchOrigin: envelope.patchRecovery !== undefined,
        };
        this.sequenceTable.set(seqKey, seqState);
        if (isCheckpoint) {
            this.primaryAcceptedFrames += 1;
            this.checkpointTable.set(seqKey, {
                boothId: record.boothId, recordSeq: record.recordSeq, sealSerial: record.stubSerial,
                sealedCount: record.sealedCount ?? 1, eventTimestampSec: record.eventTimestampSec,
                conflicted: false, evidenceChain: [this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED')],
            });
            return 'PRIMARY_ACCEPTED';
        }
        const stub = this.getOrCreateStub(record.stubSerial);
        if (stub.status === 'FROZEN_CONFLICT') {
            seqState.hasConflict = true;
            this.conflictingPayloadDuplicates += 1;
            stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
            return 'CONFLICTING_PAYLOAD_DUP';
        }
        if (record.operation === 'ISSUE_STUB') {
            // 补丁追溯：若该票根先前仅因缺口未修复而暂挂业务记录（waitingForIssueFrame），
            // 则补回的发放帧可追溯修复之，核销记录恢复为已确认，而非误判为迟到补发篡改。
            if (stub.waitingForIssueFrame && stub.status === 'UNISSUED_ANOMALY' && !stub.wasIssued) {
                stub.wasIssued = true;
                stub.status = stub.redeemedByBooth !== null ? 'REDEEMED' : 'ISSUED';
                stub.waitingForIssueFrame = false;
                stub.issuedByBooth = record.boothId;
                stub.issuedAtSec = record.eventTimestampSec;
                stub.seatZone = record.seatZone ?? null;
                if (record.noteText)
                    stub.notes.push(record.noteText);
                this.primaryAcceptedFrames += 1;
                stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PATCH_RECOVERY_ACCEPTED'));
                return 'PRIMARY_ACCEPTED';
            }
            if (stub.wasIssued || (stub.evidenceChain.length > 0 && stub.status === 'UNISSUED_ANOMALY' && !stub.waitingForIssueFrame)) {
                seqState.hasConflict = true;
                this.conflictingPayloadDuplicates += 1;
                const reason = stub.wasIssued
                    ? `票根 ${record.stubSerial} 在不同序号重复发放冲突`
                    : `票根 ${record.stubSerial} 在先出现未发放异常操作后迟到补发，进入冻结待核`;
                this.freezeStub(record.stubSerial, reason).evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
                return 'CONFLICTING_PAYLOAD_DUP';
            }
            this.primaryAcceptedFrames += 1;
            stub.wasIssued = true;
            stub.status = 'ISSUED';
            stub.issuedByBooth = record.boothId;
            stub.issuedAtSec = record.eventTimestampSec;
            stub.seatZone = record.seatZone ?? null;
            if (record.noteText)
                stub.notes.push(record.noteText);
            stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
            return 'PRIMARY_ACCEPTED';
        }
        if (!stub.wasIssued) {
            // 缺口可能吞掉了发放帧：暂挂后续业务记录，等待旁路补丁补回的发放帧追溯修复。
            // 对外仍呈现 UNISSUED_ANOMALY，waitingForIssueFrame 仅作内部追溯标记。
            this.unissuedStubAnomalies += 1;
            stub.status = 'UNISSUED_ANOMALY';
            stub.waitingForIssueFrame = true;
            if (record.operation === 'REDEEM_PERK') {
                stub.redeemedByBooth = record.boothId;
                stub.redeemedPerkCode = record.perkCode ?? null;
                stub.tentativeDiscountCents = record.discountCents ?? 0;
            }
            stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'UNISSUED_STUB_ANOMALY'));
            return 'UNISSUED_STUB_ANOMALY';
        }
        if (record.operation === 'REDEEM_PERK') {
            if (stub.status === 'REDEEMED') {
                seqState.hasConflict = true;
                this.conflictingPayloadDuplicates += 1;
                this.freezeStub(record.stubSerial, `票根 ${record.stubSerial} 发生跨帧或跨服务台二次核销冲突`, record.discountCents ?? 0)
                    .evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
                return 'CONFLICTING_PAYLOAD_DUP';
            }
            this.primaryAcceptedFrames += 1;
            stub.status = 'REDEEMED';
            stub.redeemedByBooth = record.boothId;
            stub.redeemedPerkCode = record.perkCode ?? null;
            stub.tentativeDiscountCents = record.discountCents ?? 0;
            if (record.noteText)
                stub.notes.push(record.noteText);
            stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
            return 'PRIMARY_ACCEPTED';
        }
        this.primaryAcceptedFrames += 1;
        if (record.noteText)
            stub.notes.push(record.noteText);
        stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
        return 'PRIMARY_ACCEPTED';
    }
    ingestScanResult(scan, sourceLabel = 'default-spool') {
        for (const frame of scan.frames)
            this.ingestEnvelope(frame, sourceLabel);
        return this.snapshot();
    }
    snapshot() {
        const stubs = [];
        let activeIssuedStubs = 0;
        let confirmedRedeemedStubs = 0;
        let frozenConflictStubs = 0;
        let confirmedDiscountCents = 0;
        let frozenConflictCents = 0;
        for (const serial of [...this.stubTable.keys()].sort()) {
            const state = this.stubTable.get(serial);
            if (state.status === 'ISSUED')
                activeIssuedStubs += 1;
            else if (state.status === 'REDEEMED') {
                confirmedRedeemedStubs += 1;
                confirmedDiscountCents += state.tentativeDiscountCents;
            }
            else if (state.status === 'FROZEN_CONFLICT') {
                frozenConflictStubs += 1;
                frozenConflictCents += state.tentativeDiscountCents;
            }
            stubs.push({
                stubSerial: state.stubSerial, status: state.status, issuedByBooth: state.issuedByBooth,
                issuedAtSec: state.issuedAtSec, seatZone: state.seatZone, redeemedByBooth: state.redeemedByBooth,
                redeemedPerkCode: state.redeemedPerkCode,
                redeemedDiscountCents: state.status === 'REDEEMED' ? state.tentativeDiscountCents : 0,
                frozenConflictReason: state.frozenConflictReason, notes: [...state.notes], evidenceChain: [...state.evidenceChain],
            });
        }
        const checkpoints = [...this.checkpointTable.values()]
            .sort((a, b) => (a.boothId === b.boothId ? a.recordSeq - b.recordSeq : a.boothId.localeCompare(b.boothId)))
            .map((cp) => ({
            boothId: cp.boothId, recordSeq: cp.recordSeq, sealSerial: cp.sealSerial,
            sealedCount: cp.sealedCount, eventTimestampSec: cp.eventTimestampSec,
            conflicted: cp.conflicted, evidenceChain: [...cp.evidenceChain],
        }));
        const patchGaps = [...this.patchGapTable.values()]
            .sort((a, b) => a.gapStartOffset - b.gapStartOffset || a.gapEndOffset - b.gapEndOffset)
            .map((gap) => ({
            gapStartOffset: gap.gapStartOffset,
            gapEndOffset: gap.gapEndOffset,
            status: gap.status,
            acceptedPayloadSha256: gap.acceptedPayloadSha256,
            acceptedPackageSha256: gap.acceptedPackageSha256,
            recoveredLogicalDigests: [...gap.acceptedLogicalDigests],
            competingPayloadSha256: gap.competingPayloadSha256,
            competingPackageSha256: gap.competingPackageSha256,
            competingLogicalDigests: [...gap.competingLogicalDigests],
        }));
        const patchedGaps = patchGaps.filter((gap) => gap.status === 'PATCHED').length;
        const competingGaps = patchGaps.filter((gap) => gap.status === 'COMPETING').length;
        return {
            summary: {
                totalIngestedFrames: this.totalIngestedFrames, primaryAcceptedFrames: this.primaryAcceptedFrames,
                exactWireDuplicates: this.exactWireDuplicates, crossVersionEquivDuplicates: this.crossVersionEquivDuplicates,
                conflictingPayloadDuplicates: this.conflictingPayloadDuplicates, unissuedStubAnomalies: this.unissuedStubAnomalies,
                activeIssuedStubs, confirmedRedeemedStubs, frozenConflictStubs,
                confirmedDiscountCents, frozenConflictCents, checkpointSealCount: checkpoints.length,
                patchRecoveredFrames: this.patchRecoveredFrames,
                patchIdempotentDuplicates: this.patchIdempotentDuplicates,
                patchCompetingConflicts: this.patchCompetingConflicts,
                patchedGaps,
                competingGaps,
            },
            stubs,
            checkpoints,
            patchGaps,
        };
    }
}
exports.EvidenceLedger = EvidenceLedger;
function reconcileScannedFrames(scan, sourceLabel = 'default-spool') {
    return new EvidenceLedger().ingestScanResult(scan, sourceLabel);
}
