"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const index_1 = require("../src/index");
const baseRecords = [];
for (let idx = 0; idx < 5; idx += 1) {
    baseRecords.push({
        boothId: `BOOTH-PATCH-${idx % 2 === 0 ? 'P1' : 'Q2'}`,
        recordSeq: Math.floor(idx / 2) + 1,
        operation: idx % 2 === 0 ? 'ISSUE_STUB' : 'REDEEM_PERK',
        stubSerial: `STUB-PATCH-${Math.floor(idx / 2) + 1}`,
        eventTimestampSec: 1_765_400_000 + idx * 100,
        ...(idx % 2 === 0 ? { seatZone: `PATCH-ZONE-${idx}` } : { perkCode: `PERK-PATCH-${idx}`, discountCents: 1000 * (Math.floor(idx / 2) + 1) }),
    });
}
const clean = (0, index_1.encodeArchive)(baseRecords, { containerVersion: 2, frameVersion: 2, compress: true });
const cs = (0, index_1.scanArchiveStream)(clean);
console.log(cs.frames.map(f => [f.record.operation, f.record.stubSerial, f.startOffset, f.endOffset]));
const damaged = Buffer.from(clean);
for (const fi of [1, 4]) {
    const f = cs.frames[fi];
    for (let p = f.startOffset + 20; p < f.endOffset - 2; p++)
        damaged[p] ^= 0x5a;
}
const ds = (0, index_1.scanArchiveStream)(damaged);
console.log(ds.corruptSpans.map(s => ({ s: s.startOffset, e: s.endOffset, r: s.resynced, c: s.primaryErrorCode })));
