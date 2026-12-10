"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const index_1 = require("../src/index");
const RECORDS = [
    { boothId: 'BOOTH-A', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-1', eventTimestampSec: 100, seatZone: 'ZONE-1' },
    { boothId: 'BOOTH-A', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-1', eventTimestampSec: 200, perkCode: 'PERK-1', discountCents: 1000 },
    { boothId: 'BOOTH-A', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-1', eventTimestampSec: 300, noteText: '已核验' },
    { boothId: 'BOOTH-B', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-2', eventTimestampSec: 400, seatZone: 'ZONE-2' },
    { boothId: 'BOOTH-B', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-2', eventTimestampSec: 500, perkCode: 'PERK-2', discountCents: 2000 },
    { boothId: 'BOOTH-B', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-2', eventTimestampSec: 600, noteText: '复核完毕' },
];
const buffer = (0, index_1.encodeArchive)(RECORDS, { containerVersion: 2, frameVersion: 2, compress: true });
const frames = (0, index_1.scanArchiveStream)(buffer).frames;
const corrupted = Buffer.from(buffer);
for (const idx of [1, 3]) {
    const f = frames[idx];
    for (let p = f.startOffset + 30; p < f.endOffset - 2; p++)
        corrupted[p] ^= 0x5a;
}
const scan = (0, index_1.scanArchiveStream)(corrupted);
console.log('gaps', scan.corruptSpans.map(s => [s.startOffset, s.endOffset]));
console.log('frames', scan.frames.map(f => [f.record.operation, f.record.stubSerial, f.startOffset, f.endOffset]));
const j0 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 0, [RECORDS[1]]).packageBytes, scan);
const j1 = (0, index_1.joinPatchPackage)(corrupted, (0, index_1.buildPatchPackageForGap)(corrupted, scan, 1, [RECORDS[3]]).packageBytes, scan);
console.log('j0 gap', j0.package.gapStartOffset, j0.package.gapEndOffset, j0.recoveredFrames.map(f => f.record.operation));
console.log('j1 gap', j1.package.gapStartOffset, j1.package.gapEndOffset, j1.recoveredFrames.map(f => f.record.operation));
const ledger = new index_1.EvidenceLedger();
ledger.ingestScanResult(scan, 'damaged');
const after = ledger.ingestScanWithPatchJoins(scan, [
    { gapStartOffset: j0.package.gapStartOffset, gapEndOffset: j0.package.gapEndOffset, packageSha256: j0.package.packageSha256, payloadSha256: j0.package.packageSha256, frames: j0.recoveredFrames },
    { gapStartOffset: j1.package.gapStartOffset, gapEndOffset: j1.package.gapEndOffset, packageSha256: j1.package.packageSha256, payloadSha256: j1.package.packageSha256, frames: j1.recoveredFrames },
]);
console.log('summary', after.summary);
console.log('gaps', after.patchGaps);
for (const s of after.stubs)
    console.log(s.stubSerial, s.status, s.evidenceChain.map(e => [e.classification, e.recordSeq, e.recoveredFrame, e.startOffset]));
