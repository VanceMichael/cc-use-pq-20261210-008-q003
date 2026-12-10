import { canonicalLogicalDigest, crc32c, sha256Hex } from '../protocol/checksum';
import {
  DecodeBudget, DecodeErrorCode, resolveDecodeBudget, ScalarTlvEntry, StubRecord,
  TLV_TAG_PATCH_GAP_END, TLV_TAG_PATCH_GAP_START, TLV_TAG_PATCH_PACKAGE_SHA,
  TLV_TAG_RECOVERY_FRAME, TLV_TAG_SOURCE_OFFSET, TLV_TAG_UPGRADED_FROM_V1, WireCodecError,
  WireFrameEnvelope,
} from '../protocol/constants';
import { encodeArchive } from './frameCodec';
import { ArchiveScanResult, scanArchiveStream } from './resyncScanner';
import { PatchPackage } from './bypassPatch';

export interface BypassedSpanEntry {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly skippedBytes: number;
  readonly errorCode: DecodeErrorCode;
  readonly rawSpanSha256: string;
  readonly resynced: boolean;
}

export interface PatchedGapManifestEntry {
  readonly gapStartOffset: number;
  readonly gapEndOffset: number;
  readonly gapSkippedBytes: number;
  readonly patchPackageSha256: string;
  readonly payloadByteLength: number;
  readonly payloadBadBytesSkipped: number;
  readonly recoveredFrameLogicalDigests: readonly string[];
  readonly recoveredFrameCount: number;
}

export interface UnrepairedGapManifestEntry {
  readonly gapStartOffset: number;
  readonly gapEndOffset: number;
  readonly skippedBytes: number;
  readonly rawSpanSha256: string;
  readonly errorCode: DecodeErrorCode;
}

export interface BypassCorruptionManifest {
  readonly sourceArchiveSha256: string;
  readonly upgradedArchiveSha256: string;
  readonly sourceContainerVersion: 1 | 2 | null;
  readonly targetContainerVersion: 2;
  readonly v1FramesUpgraded: number;
  readonly v2FramesRetained: number;
  readonly originalStreamFrames: number;
  readonly patchRecoveredFrames: number;
  readonly totalOutputFrames: number;
  readonly totalBypassedBytes: number;
  readonly patchedGapCount: number;
  readonly unrepairedGapCount: number;
  readonly logicalEquivalenceVerified: boolean;
  readonly bypassedSpans: readonly BypassedSpanEntry[];
  readonly patchedGaps: readonly PatchedGapManifestEntry[];
  readonly unrepairedGaps: readonly UnrepairedGapManifestEntry[];
}

export interface UpgradeArchiveOptions {
  readonly allowBypassCorruptSpans?: boolean;
  readonly attachProvenanceTlv?: boolean;
  readonly compress?: boolean;
  readonly venueEpochOverride?: number;
  readonly createdAtSecOverride?: number;
  readonly budget?: Partial<DecodeBudget>;
}

export interface ArchiveUpgradeResult {
  readonly upgradedBuffer: Buffer;
  readonly sourceScan: ArchiveScanResult;
  readonly verifiedOutputScan: ArchiveScanResult;
  readonly manifest: BypassCorruptionManifest;
}

/**
 * 已验证旁路补丁的接合描述：由 joinPatchPackage 产出（或等价的已验证结构），
 * 升级器据此把补回帧按缺口区间顺序并入输出流，原流帧偏移保持不变。
 */
export interface VerifiedPatchJoin {
  readonly package: PatchPackage;
  readonly recoveredFrames: readonly WireFrameEnvelope[];
  readonly payloadBadBytesSkipped: number;
  readonly payloadByteLength: number;
  readonly gapSkippedBytes: number;
  readonly idempotencyKey: string;
}

function mergeUpgradeProvenanceExtensions(
  envelope: WireFrameEnvelope,
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
  extraTags: readonly ScalarTlvEntry[] = [],
): readonly ScalarTlvEntry[] | undefined {
  const existing = envelope.record.extensions ? [...envelope.record.extensions] : [];
  if (envelope.frameVersion !== 1) {
    const merged = [...existing];
    for (const entry of extraTags) {
      if (merged.length >= budget.maxTlvCount) break;
      if (!merged.some((item) => item.tag === entry.tag)) merged.push(entry);
    }
    return merged.length > 0 ? merged : undefined;
  }
  if (attachProvenanceTlv) {
    const existingTags = new Set(existing.map((item) => item.tag));
    if (!existingTags.has(TLV_TAG_UPGRADED_FROM_V1) && existing.length < budget.maxTlvCount) {
      existing.push({ tag: TLV_TAG_UPGRADED_FROM_V1, data: { kind: 'uint32', value: 1 } });
      existingTags.add(TLV_TAG_UPGRADED_FROM_V1);
    }
    if (!existingTags.has(TLV_TAG_SOURCE_OFFSET) && existing.length < budget.maxTlvCount && envelope.startOffset <= 0xffffffff) {
      existing.push({ tag: TLV_TAG_SOURCE_OFFSET, data: { kind: 'uint32', value: envelope.startOffset >>> 0 } });
    }
  }
  for (const entry of extraTags) {
    if (existing.length >= budget.maxTlvCount) break;
    if (!existing.some((item) => item.tag === entry.tag)) existing.push(entry);
  }
  return existing.length > 0 ? existing : undefined;
}

function toUpgradedV2Record(
  envelope: WireFrameEnvelope,
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
  extraTags: readonly ScalarTlvEntry[] = [],
): StubRecord {
  const mergedExtensions = mergeUpgradeProvenanceExtensions(envelope, attachProvenanceTlv, budget, extraTags);
  const base = envelope.record;
  const candidate: StubRecord = {
    boothId: base.boothId,
    recordSeq: base.recordSeq,
    operation: base.operation,
    stubSerial: base.stubSerial,
    eventTimestampSec: base.eventTimestampSec,
    ...(base.seatZone !== undefined ? { seatZone: base.seatZone } : {}),
    ...(base.perkCode !== undefined ? { perkCode: base.perkCode } : {}),
    ...(base.discountCents !== undefined ? { discountCents: base.discountCents } : {}),
    ...(base.noteText !== undefined ? { noteText: base.noteText } : {}),
    ...(base.sealedCount !== undefined ? { sealedCount: base.sealedCount } : {}),
    ...(mergedExtensions !== undefined ? { extensions: mergedExtensions } : {}),
  };
  if (canonicalLogicalDigest(candidate) !== envelope.logicalDigest) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `帧 #${envelope.frameIndex} 升级后逻辑摘要不一致`, envelope.startOffset);
  }
  return candidate;
}

interface OrderedOutputFrame {
  readonly record: StubRecord;
  readonly sourceDigest: string;
  readonly patchRecovered: boolean;
}

function assembleOrderedOutputFrames(
  sourceScan: ArchiveScanResult,
  patchJoins: readonly VerifiedPatchJoin[],
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
): { readonly frames: readonly OrderedOutputFrame[]; readonly patchedGaps: readonly PatchedGapManifestEntry[] } {
  const patchByGap = new Map<string, VerifiedPatchJoin>();
  for (const join of patchJoins) {
    const key = `${join.package.gapStartOffset}:${join.package.gapEndOffset}`;
    if (patchByGap.has(key)) {
      throw new WireCodecError('PATCH_COMPETING_PAYLOAD', `升级输入同时包含同一缺口 [${key}] 的多份补丁，拒绝合入`);
    }
    patchByGap.set(key, join);
  }

  for (const key of patchByGap.keys()) {
    const matched = sourceScan.corruptSpans.some((span) => `${span.startOffset}:${span.endOffset}` === key && span.resynced);
    if (!matched) {
      throw new WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', `补丁缺口 [${key}] 与源归档损坏区间不匹配或缺少右侧重同步边界`);
    }
  }

  const ordered: OrderedOutputFrame[] = [];
  const patchedGaps: PatchedGapManifestEntry[] = [];
  let rightmostEmittedOffset = 0;

  const emitPatchGap = (join: VerifiedPatchJoin): void => {
    const gapTags: ScalarTlvEntry[] = [
      { tag: TLV_TAG_PATCH_GAP_START, data: { kind: 'uint32', value: join.package.gapStartOffset >>> 0 } },
      { tag: TLV_TAG_PATCH_GAP_END, data: { kind: 'uint32', value: join.package.gapEndOffset >>> 0 } },
      { tag: TLV_TAG_PATCH_PACKAGE_SHA, data: { kind: 'bytes', value: Uint8Array.from(Buffer.from(join.package.packageSha256, 'hex')) } },
    ];
    const recoveredDigests: string[] = [];
    for (const recovered of join.recoveredFrames) {
      ordered.push({
        record: toUpgradedV2Record(recovered, attachProvenanceTlv, budget, [
          ...gapTags,
          { tag: TLV_TAG_RECOVERY_FRAME, data: { kind: 'uint32', value: 1 } },
        ]),
        sourceDigest: recovered.logicalDigest,
        patchRecovered: true,
      });
      recoveredDigests.push(recovered.logicalDigest);
    }
    patchedGaps.push({
      gapStartOffset: join.package.gapStartOffset,
      gapEndOffset: join.package.gapEndOffset,
      gapSkippedBytes: join.gapSkippedBytes,
      patchPackageSha256: join.package.packageSha256,
      payloadByteLength: join.payloadByteLength,
      payloadBadBytesSkipped: join.payloadBadBytesSkipped,
      recoveredFrameLogicalDigests: recoveredDigests,
      recoveredFrameCount: recoveredDigests.length,
    });
    rightmostEmittedOffset = join.package.gapEndOffset;
  };

  for (const frame of sourceScan.frames) {
    // 在到达该原流帧前，先按缺口起点顺序插入所有完全位于其左侧的补回帧。
    const readyGaps = [...patchByGap.values()]
      .filter((join) => join.package.gapEndOffset <= frame.startOffset && join.package.gapStartOffset >= rightmostEmittedOffset)
      .sort((a, b) => a.package.gapStartOffset - b.package.gapStartOffset);
    for (const join of readyGaps) {
      if (join.package.gapEndOffset < rightmostEmittedOffset) continue;
      emitPatchGap(join);
      patchByGap.delete(`${join.package.gapStartOffset}:${join.package.gapEndOffset}`);
    }
    ordered.push({
      record: toUpgradedV2Record(frame, attachProvenanceTlv, budget),
      sourceDigest: frame.logicalDigest,
      patchRecovered: false,
    });
    rightmostEmittedOffset = frame.endOffset;
  }

  // 右侧为容器尾锚点、缺口位于归档末端的补丁在全部原流帧之后并入。
  for (const join of [...patchByGap.values()].sort((a, b) => a.package.gapStartOffset - b.package.gapStartOffset)) {
    emitPatchGap(join);
  }

  return { frames: ordered, patchedGaps };
}

function produceUpgradedBuffer(
  sourceScan: ArchiveScanResult,
  patchJoins: readonly VerifiedPatchJoin[],
  options: UpgradeArchiveOptions | undefined,
  budget: DecodeBudget,
): { readonly buffer: Buffer; readonly ordered: readonly OrderedOutputFrame[]; readonly patchedGaps: readonly PatchedGapManifestEntry[] } {
  const attachProvenanceTlv = options?.attachProvenanceTlv ?? true;
  const compress = options?.compress ?? true;
  const { frames: ordered, patchedGaps } = assembleOrderedOutputFrames(sourceScan, patchJoins, attachProvenanceTlv, budget);

  const buffer = encodeArchive(ordered.map((item) => item.record), {
    containerVersion: 2,
    frameVersion: 2,
    compress,
    venueEpoch: options?.venueEpochOverride ?? sourceScan.containerHeader?.venueEpoch ?? 1,
    createdAtSec: options?.createdAtSecOverride ?? sourceScan.containerHeader?.createdAtSec ?? 1_765_360_000,
    budget,
  });

  const verifiedOutputScan = scanArchiveStream(buffer, { resyncOnCorruption: false, budget });
  if (!verifiedOutputScan.isClean || verifiedOutputScan.frames.length !== ordered.length) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '升级产物自检失败：输出 v2 容器未能无损通过干净重扫');
  }
  for (let i = 0; i < ordered.length; i += 1) {
    const outFrame = verifiedOutputScan.frames[i]!;
    if (outFrame.frameVersion !== 2 || outFrame.logicalDigest !== ordered[i]!.sourceDigest) {
      throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `升级产物第 ${i} 帧逻辑摘要与源帧不匹配`, outFrame.startOffset);
    }
  }
  return { buffer, ordered, patchedGaps };
}

function buildManifest(
  sourceScan: ArchiveScanResult,
  buffer: Buffer,
  verifiedOutputScan: ArchiveScanResult,
  ordered: readonly OrderedOutputFrame[],
  patchedGaps: readonly PatchedGapManifestEntry[],
  patchJoins: readonly VerifiedPatchJoin[],
): BypassCorruptionManifest {
  const bypassedSpans: BypassedSpanEntry[] = sourceScan.corruptSpans.map((span) => ({
    startOffset: span.startOffset,
    endOffset: span.endOffset,
    skippedBytes: span.skippedBytes,
    errorCode: span.primaryErrorCode,
    rawSpanSha256: span.rawSpanSha256,
    resynced: span.resynced,
  }));

  const patchedKeys = new Set(patchedGaps.map((gap) => `${gap.gapStartOffset}:${gap.gapEndOffset}`));
  const unrepairedGaps: UnrepairedGapManifestEntry[] = bypassedSpans
    .filter((span) => !patchedKeys.has(`${span.startOffset}:${span.endOffset}`))
    .map((span) => ({
      gapStartOffset: span.startOffset,
      gapEndOffset: span.endOffset,
      skippedBytes: span.skippedBytes,
      rawSpanSha256: span.rawSpanSha256,
      errorCode: span.errorCode,
    }));

  const patchRecoveredFrames = ordered.filter((item) => item.patchRecovered).length;
  const v1FramesUpgraded = sourceScan.frames.filter((frame) => frame.frameVersion === 1).length;
  const totalBypassedBytes = patchJoins.reduce((acc, join) => acc + join.gapSkippedBytes, 0)
    + unrepairedGaps.reduce((acc, gap) => acc + gap.skippedBytes, 0);

  return {
    sourceArchiveSha256: sourceScan.archiveSha256,
    upgradedArchiveSha256: sha256Hex(buffer),
    sourceContainerVersion: sourceScan.containerHeader?.containerVersion ?? null,
    targetContainerVersion: 2,
    v1FramesUpgraded,
    v2FramesRetained: sourceScan.frames.length - v1FramesUpgraded,
    originalStreamFrames: sourceScan.frames.length,
    patchRecoveredFrames,
    totalOutputFrames: verifiedOutputScan.frames.length,
    totalBypassedBytes,
    patchedGapCount: patchedGaps.length,
    unrepairedGapCount: unrepairedGaps.length,
    logicalEquivalenceVerified: true,
    bypassedSpans,
    patchedGaps,
    unrepairedGaps,
  };
}

export function upgradeArchiveToV2(input: Uint8Array, options?: UpgradeArchiveOptions): ArchiveUpgradeResult {
  const budget = resolveDecodeBudget(options?.budget);
  const allowBypass = options?.allowBypassCorruptSpans ?? true;

  const sourceScan = scanArchiveStream(input, { resyncOnCorruption: allowBypass, budget });
  if (!allowBypass && !sourceScan.isClean) {
    const firstFault = sourceScan.corruptSpans[0];
    throw new WireCodecError(
      firstFault ? firstFault.primaryErrorCode : 'CONTAINER_BAD_MAGIC',
      '严格升级模式下输入归档存在损坏区间，拒绝旁路升级',
      firstFault ? firstFault.startOffset : 0,
    );
  }

  const { buffer, ordered, patchedGaps } = produceUpgradedBuffer(sourceScan, [], options, budget);
  const verifiedOutputScan = scanArchiveStream(buffer, { resyncOnCorruption: false, budget });

  return {
    upgradedBuffer: buffer,
    sourceScan,
    verifiedOutputScan,
    manifest: buildManifest(sourceScan, buffer, verifiedOutputScan, ordered, patchedGaps, []),
  };
}

/**
 * 将只读损坏源归档 + 已验证旁路补丁联合升级为 v2 归档。源归档字节只读，不被改写。
 * 原流合法帧逐帧保持规范逻辑摘要等价；补回帧按缺口位置并入，并在扩展 TLV 与清单中标注来源。
 */
export function upgradeArchiveToV2WithPatches(
  input: Uint8Array,
  patchJoins: readonly VerifiedPatchJoin[],
  options?: UpgradeArchiveOptions,
): ArchiveUpgradeResult {
  const budget = resolveDecodeBudget(options?.budget);
  const allowBypass = options?.allowBypassCorruptSpans ?? true;

  const sourceScan = scanArchiveStream(input, { resyncOnCorruption: allowBypass, budget });
  if (!allowBypass && !sourceScan.isClean) {
    const firstFault = sourceScan.corruptSpans[0];
    throw new WireCodecError(
      firstFault ? firstFault.primaryErrorCode : 'CONTAINER_BAD_MAGIC',
      '严格升级模式下输入归档存在损坏区间，拒绝旁路升级',
      firstFault ? firstFault.startOffset : 0,
    );
  }

  const { buffer, ordered, patchedGaps } = produceUpgradedBuffer(sourceScan, patchJoins, options, budget);
  const verifiedOutputScan = scanArchiveStream(buffer, { resyncOnCorruption: false, budget });

  return {
    upgradedBuffer: buffer,
    sourceScan,
    verifiedOutputScan,
    manifest: buildManifest(sourceScan, buffer, verifiedOutputScan, ordered, patchedGaps, patchJoins),
  };
}
