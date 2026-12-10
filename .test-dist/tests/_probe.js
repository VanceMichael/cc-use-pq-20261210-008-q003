"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const index_1 = require("../src/index");
const recs = [
    { boothId: 'BOOTH-A', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-1', eventTimestampSec: 100, seatZone: 'Z1' },
    { boothId: 'BOOTH-A', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-1', eventTimestampSec: 200, perkCode: 'P-1', discountCents: 1000 },
    { boothId: 'BOOTH-A', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-1', eventTimestampSec: 300, noteText: 'ok' },
    { boothId: 'BOOTH-B', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-2', eventTimestampSec: 400, seatZone: 'Z2' },
    { boothId: 'BOOTH-B', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-2', eventTimestampSec: 500, perkCode: 'P-2', discountCents: 2000 },
    { boothId: 'BOOTH-B', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-2', eventTimestampSec: 600, noteText: 'done' },
];
const clean = (0, index_1.encodeArchive)(recs, { containerVersion: 2, frameVersion: 2, compress: true });
const cs = (0, index_1.scanArchiveStream)(clean);
const corrupted = Buffer.from(clean);
for (const idx of [1, 3]) {
    const f = cs.frames[idx];
    for (let i = f.startOffset + 30; i < f.endOffset - 2; i++)
        corrupted[i] ^= 0x5a;
}
const scan = (0, index_1.scanArchiveStream)(corrupted);
const pA = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [recs[1]]);
const pB = (0, index_1.buildPatchPackageForGap)(corrupted, scan, 1, [recs[3]]);
const jA = (0, index_1.joinPatchPackage)(corrupted, pA.packageBytes, scan);
const jB = (0, index_1.joinPatchPackage)(corrupted, pB.packageBytes, scan);
const ledger = new index_1.EvidenceLedger();
const snap = ledger.ingestScanWithPatchJoins(scan, [
    { gapStartOffset: jA.package.gapStartOffset, gapEndOffset: jA.package.gapEndOffset, packageSha256: jA.package.packageSha256, payloadSha256: (0, index_1.sha256Hex)(jA.package.payload), frames: jA.recoveredFrames },
    { gapStartOffset: jB.package.gapStartOffset, gapEndOffset: jB.package.gapEndOffset, packageSha256: jB.package.packageSha256, payloadSha256: (0, index_1.sha256Hex)(jB.package.payload), frames: jB.recoveredFrames },
]);
console.log('summary', snap.summary);
// idempotent re-apply
const snap2 = ledger.ingestScanWithPatchJoins(scan, [
    { gapStartOffset: jA.package.gapStartOffset, gapEndOffset: jA.package.gapEndOffset, packageSha256: jA.package.packageSha256, payloadSha256: (0, index_1.sha256Hex)(jA.package.payload), frames: jA.recoveredFrames },
]);
console.log('after replay', snap2.summary.patchIdempotentDuplicates, snap2.summary.patchedGaps, snap2.summary.confirmedDiscountCents);
const up = (0, index_1.upgradeArchiveToV2WithPatches)(corrupted, [jA, jB]);
console.log('up', up.verifiedOutputScan.frames.map(f => [f.record.stubSerial, f.record.operation]), up.manifest.patchedGapCount);
const digestsClean = cs.frames.map(f => f.logicalDigest).sort();
const digestsUp = up.verifiedOutputScan.frames.map(f => f.logicalDigest).sort();
console.log('digest set equal to clean:', JSON.stringify(digestsClean) === JSON.stringify(digestsUp));
