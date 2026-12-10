"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const index_1 = require("../src/index");
const R = [
    { boothId: 'BOOTH-A', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-1', eventTimestampSec: 100, seatZone: 'Z1' },
    { boothId: 'BOOTH-A', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-1', eventTimestampSec: 200, perkCode: 'P1', discountCents: 1000 },
    { boothId: 'BOOTH-A', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-1', eventTimestampSec: 300, noteText: 'n' },
    { boothId: 'BOOTH-B', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-2', eventTimestampSec: 400, seatZone: 'Z2' },
    { boothId: 'BOOTH-B', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-2', eventTimestampSec: 500, perkCode: 'P2', discountCents: 2000 },
    { boothId: 'BOOTH-B', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: 'STUB-2', eventTimestampSec: 600, noteText: 'm' },
];
const buf = (0, index_1.encodeArchive)(R, { containerVersion: 2, frameVersion: 2, compress: true });
const frames = (0, index_1.scanArchiveStream)(buf).frames;
const cor = Buffer.from(buf);
const f = frames[1];
for (let p = f.startOffset + 30; p < f.endOffset - 2; p++)
    cor[p] ^= 0x5a;
const scan = (0, index_1.scanArchiveStream)(cor);
const j0 = (0, index_1.joinPatchPackage)(cor, (0, index_1.buildPatchPackageForGap)(cor, scan, 0, [R[1]]).packageBytes, scan);
const ledger = new index_1.EvidenceLedger();
const desc = { gapStartOffset: j0.package.gapStartOffset, gapEndOffset: j0.package.gapEndOffset, packageSha256: j0.package.packageSha256, payloadSha256: j0.package.packageSha256, frames: j0.recoveredFrames };
let s = ledger.ingestScanWithPatchJoins(scan, [desc]);
console.log('first', s.summary.patchRecoveredFrames, s.summary.patchIdempotentDuplicates, j0.recoveredFrames.length);
s = ledger.ingestScanWithPatchJoins(scan, [desc]);
console.log('replay', s.summary.patchRecoveredFrames, s.summary.patchIdempotentDuplicates);
