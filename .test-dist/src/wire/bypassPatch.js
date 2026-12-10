"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.encodePatchPackage = encodePatchPackage;
exports.decodePatchPackage = decodePatchPackage;
exports.buildAnchorWitnessForFrame = buildAnchorWitnessForFrame;
exports.buildContainerHeadWitness = buildContainerHeadWitness;
exports.buildContainerTailWitness = buildContainerTailWitness;
exports.buildPatchPackageForGap = buildPatchPackageForGap;
exports.extractFramesFromPatchPayloadDetailed = extractFramesFromPatchPayloadDetailed;
exports.extractFramesFromPatchPayload = extractFramesFromPatchPayload;
exports.joinPatchPackage = joinPatchPackage;
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("./frameCodec");
function parseWitnessHex(text, fieldName, byteOffset) {
    if (!/^[0-9a-f]{64}$/.test(text)) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', `锚点摘要字段 ${fieldName} 不是合法 SHA-256 十六进制串`, byteOffset);
    }
    return text;
}
function validateWitness(kind, rawHex, digestHex, fieldSide, byteOffset) {
    const isLeftContainer = kind === constants_1.PATCH_ANCHOR_LEFT_CONTAINER_HEAD;
    const isRightContainer = kind === constants_1.PATCH_ANCHOR_RIGHT_CONTAINER_TAIL;
    const isLeftFrame = kind === constants_1.PATCH_ANCHOR_LEFT_FRAME;
    const isRightFrame = kind === constants_1.PATCH_ANCHOR_RIGHT_FRAME;
    if (!isLeftContainer && !isRightContainer && !isLeftFrame && !isRightFrame) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', `未知锚点类型字节 ${kind}`, byteOffset);
    }
    if (fieldSide === 'left' && (isRightContainer || isRightFrame)) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '左侧见证被写入了仅允许右侧的锚点类型', byteOffset);
    }
    if (fieldSide === 'right' && (isLeftContainer || isLeftFrame)) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧见证被写入了仅允许左侧的锚点类型', byteOffset);
    }
    const rawSha256 = parseWitnessHex(rawHex, `${fieldSide}.rawSha256`, byteOffset);
    if (isLeftFrame || isRightFrame) {
        const logicalDigest = parseWitnessHex(digestHex, `${fieldSide}.logicalDigest`, byteOffset);
        return { kind, anchorOffset: 0, rawSha256, logicalDigest };
    }
    const digestIsZero = digestHex === '0'.repeat(64);
    if (!digestIsZero) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '容器边界锚点的逻辑摘要必须为全零占位', byteOffset);
    }
    return { kind, anchorOffset: 0, rawSha256, logicalDigest: null };
}
function encodeWitness(target, baseOffset, witness) {
    target.writeUInt8(witness.kind & 0xff, baseOffset);
    Buffer.from(witness.rawSha256, 'hex').copy(target, baseOffset + 1);
    Buffer.from(witness.logicalDigest ?? '0'.repeat(64), 'hex').copy(target, baseOffset + 33);
    target.writeUInt32BE(witness.anchorOffset >>> 0, baseOffset + 65);
}
function readWitness(source, baseOffset, fieldSide, byteOffset) {
    const kind = source.readUInt8(baseOffset);
    const rawHex = source.toString('hex', baseOffset + 1, baseOffset + 33);
    const digestHex = source.toString('hex', baseOffset + 33, baseOffset + 65);
    const witness = validateWitness(kind, rawHex, digestHex, fieldSide, byteOffset);
    const anchorOffset = source.readUInt32BE(baseOffset + 65);
    return { ...witness, anchorOffset };
}
function encodePatchPackage(payload, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    if (!Number.isInteger(options.gapStartOffset) || !Number.isInteger(options.gapEndOffset)) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '缺口偏移必须为整数');
    }
    if (options.gapStartOffset < constants_1.SVAR_HEADER_BYTES || options.gapEndOffset < options.gapStartOffset) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '缺口区间必须位于 SVAR 容器头之后且结束不小于起始');
    }
    const payloadBudget = budget.maxFrameCompressedBytes + budget.maxRecoveryScanBytes;
    if (payload.byteLength > payloadBudget) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `补丁载荷 ${payload.byteLength} 超出旁路补丁工作缓冲上限 ${payloadBudget}`);
    }
    for (const [side, witness] of [['left', options.leftAnchor], ['right', options.rightAnchor]]) {
        if (side === 'left' && witness.kind !== constants_1.PATCH_ANCHOR_LEFT_FRAME && witness.kind !== constants_1.PATCH_ANCHOR_LEFT_CONTAINER_HEAD) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '左侧锚点类型非法');
        }
        if (side === 'right' && witness.kind !== constants_1.PATCH_ANCHOR_RIGHT_FRAME && witness.kind !== constants_1.PATCH_ANCHOR_RIGHT_CONTAINER_TAIL) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧锚点类型非法');
        }
    }
    const header = Buffer.alloc(constants_1.SVBP_HEADER_BYTES);
    constants_1.SVBP_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(constants_1.SVBP_VERSION, 4);
    header.writeUInt8(0, 5);
    header.writeUInt16BE(0, 6);
    Buffer.from(options.sourceArchiveSha256, 'hex').copy(header, 8);
    header.writeUInt32BE(options.gapStartOffset >>> 0, 40);
    header.writeUInt32BE(options.gapEndOffset >>> 0, 44);
    encodeWitness(header, 48, options.leftAnchor);
    encodeWitness(header, 117, options.rightAnchor);
    header.writeUInt32BE(payload.byteLength >>> 0, 186);
    header.writeUInt32BE((0, checksum_1.crc32c)(payload) >>> 0, 190);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 194), 194);
    return Buffer.concat([header, Buffer.from(payload)]);
}
function decodePatchPackage(packageBytes, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    // 以只读视图解析，避免额外复制整包；仅对声明载荷做一次受预算限制的拷贝。
    const source = Buffer.isBuffer(packageBytes)
        ? packageBytes
        : Buffer.from(packageBytes.buffer, packageBytes.byteOffset, packageBytes.byteLength);
    if (source.byteLength < constants_1.SVBP_HEADER_BYTES) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_TRUNCATED', `补丁包不足 ${constants_1.SVBP_HEADER_BYTES} 字节头部`, 0);
    }
    if (source.readUInt32BE(0) !== constants_1.SVBP_MAGIC_U32) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_BAD_MAGIC', '补丁包魔数不是 SVBP', 0);
    }
    const version = source.readUInt8(4);
    if (version !== constants_1.SVBP_VERSION) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_VERSION_UNSUPPORTED', `不支持的补丁包版本 ${version}`, 4);
    }
    if (source.readUInt8(5) !== 0 || source.readUInt16BE(6) !== 0) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_HEADER_CRC_MISMATCH', '补丁包头保留字段含未知标志', 5);
    }
    const expectedHeaderCrc = (0, checksum_1.crc16Ccitt)(source, 0, 194);
    if (source.readUInt16BE(194) !== expectedHeaderCrc) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_HEADER_CRC_MISMATCH', '补丁包头 CRC16 校验失败', 194);
    }
    const sourceArchiveSha256 = source.toString('hex', 8, 40);
    if (options?.expectedArchiveSha256 !== undefined && options.expectedArchiveSha256 !== sourceArchiveSha256) {
        throw new constants_1.WireCodecError('PATCH_ARCHIVE_SHA_MISMATCH', '补丁包绑定的源归档摘要与目标归档不符', 8);
    }
    const gapStartOffset = source.readUInt32BE(40);
    const gapEndOffset = source.readUInt32BE(44);
    if (gapStartOffset < constants_1.SVAR_HEADER_BYTES || gapEndOffset < gapStartOffset) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', `补丁声明缺口区间 [${gapStartOffset}, ${gapEndOffset}) 非法`, 40);
    }
    const leftAnchor = readWitness(source, 48, 'left', 48);
    const rightAnchor = readWitness(source, 117, 'right', 117);
    const payloadLength = source.readUInt32BE(186);
    const declaredCrc = source.readUInt32BE(190);
    const payloadBudget = budget.maxFrameCompressedBytes + budget.maxRecoveryScanBytes;
    if (payloadLength > payloadBudget) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `补丁载荷声明长度 ${payloadLength} 超出旁路补丁工作缓冲上限 ${payloadBudget}`, 186);
    }
    if (source.byteLength < constants_1.SVBP_HEADER_BYTES + payloadLength) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_TRUNCATED', `补丁载荷声明 ${payloadLength} 字节，实际不足`, constants_1.SVBP_HEADER_BYTES);
    }
    if (source.byteLength > constants_1.SVBP_HEADER_BYTES + payloadLength) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_BODY_CRC_MISMATCH', '补丁包尾部存在声明长度之外的脏字节', constants_1.SVBP_HEADER_BYTES + payloadLength);
    }
    const payload = Buffer.from(source.subarray(constants_1.SVBP_HEADER_BYTES, constants_1.SVBP_HEADER_BYTES + payloadLength));
    if ((0, checksum_1.crc32c)(payload) !== declaredCrc) {
        throw new constants_1.WireCodecError('PATCH_PACKAGE_BODY_CRC_MISMATCH', '补丁载荷 CRC32C 校验失败', constants_1.SVBP_HEADER_BYTES);
    }
    return {
        packageVersion: version,
        sourceArchiveSha256,
        gapStartOffset,
        gapEndOffset,
        leftAnchor,
        rightAnchor,
        payload,
        packageSha256: (0, checksum_1.sha256Hex)(source),
    };
}
// ---------------------------------------------------------------------------
// 锚点见证推导与补丁构造（现场技术员侧）
// ---------------------------------------------------------------------------
function buildAnchorWitnessForFrame(envelope, side) {
    return {
        kind: side === 'left' ? constants_1.PATCH_ANCHOR_LEFT_FRAME : constants_1.PATCH_ANCHOR_RIGHT_FRAME,
        anchorOffset: envelope.startOffset,
        rawSha256: envelope.rawSha256,
        logicalDigest: envelope.logicalDigest,
    };
}
function buildContainerHeadWitness(archive) {
    if (archive.byteLength < constants_1.SVAR_HEADER_BYTES) {
        throw new constants_1.WireCodecError('CONTAINER_TRUNCATED', '归档不足容器头长度，无法构造容器头锚点见证', 0);
    }
    (0, frameCodec_1.decodeContainerHeader)(archive, 0);
    return {
        kind: constants_1.PATCH_ANCHOR_LEFT_CONTAINER_HEAD,
        anchorOffset: 0,
        rawSha256: (0, checksum_1.sha256Hex)(archive, 0, constants_1.SVAR_HEADER_BYTES),
        logicalDigest: null,
    };
}
function buildContainerTailWitness() {
    return { kind: constants_1.PATCH_ANCHOR_RIGHT_CONTAINER_TAIL, anchorOffset: 0, rawSha256: (0, checksum_1.sha256Hex)(Buffer.alloc(0)), logicalDigest: null };
}
function buildPatchPackageForGap(sourceArchive, scan, gapIndex, recoveryRecords, options) {
    const gap = scan.corruptSpans[gapIndex];
    if (!gap)
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', `不存在第 ${gapIndex} 个损坏缺口`);
    const gapEndsAtStreamTail = gap.endOffset === sourceArchive.byteLength;
    if (!gap.resynced && !gapEndsAtStreamTail) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '该缺口未被重同步且未抵达流尾，缺少右侧锚点，无法构造补丁');
    }
    const rightEnvelope = scan.frames.find((f) => f.startOffset === gap.endOffset);
    if (!rightEnvelope && !gapEndsAtStreamTail) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '未能定位缺口右侧相邻合法帧');
    }
    const leftEnvelope = scan.frames
        .filter((f) => f.endOffset === gap.startOffset)
        .sort((a, b) => b.endOffset - a.endOffset)[0];
    const rightAnchor = rightEnvelope ? buildAnchorWitnessForFrame(rightEnvelope, 'right') : buildContainerTailWitness();
    const leftAnchor = leftEnvelope ? buildAnchorWitnessForFrame(leftEnvelope, 'left') : buildContainerHeadWitness(sourceArchive);
    const payloadFrames = [];
    for (const record of recoveryRecords) {
        payloadFrames.push((0, frameCodec_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true, budget: options?.budget }));
    }
    const payload = Buffer.concat(payloadFrames);
    const packageBytes = encodePatchPackage(payload, {
        sourceArchiveSha256: scan.archiveSha256,
        gapStartOffset: gap.startOffset,
        gapEndOffset: gap.endOffset,
        leftAnchor,
        rightAnchor,
        budget: options?.budget,
    });
    return { packageBytes, package: decodePatchPackage(packageBytes, { budget: options?.budget }) };
}
// ---------------------------------------------------------------------------
// 载荷内局部重同步提取
// ---------------------------------------------------------------------------
function bytesEqual(left, right) {
    if (left.byteLength !== right.byteLength)
        return false;
    for (let i = 0; i < left.byteLength; i += 1)
        if (left[i] !== right[i])
            return false;
    return true;
}
function containsStbfMagic(source, start) {
    for (let pos = start; pos + 4 <= source.byteLength; pos += 1) {
        if (source[pos] === 0x53 && source[pos + 1] === 0x54 && source[pos + 2] === 0x42 && source[pos + 3] === 0x46)
            return true;
    }
    return false;
}
function extractFramesFromPatchPayloadDetailed(payload, budget = (0, constants_1.resolveDecodeBudget)()) {
    const frames = [];
    let cursor = 0;
    let badBytes = 0;
    while (cursor < payload.byteLength) {
        if (frames.length >= budget.maxFramesPerArchive) {
            throw new constants_1.WireCodecError('FRAME_COUNT_EXCEEDED', '补丁载荷内帧数达到上限', cursor);
        }
        try {
            const envelope = (0, frameCodec_1.decodeRecordFrameAt)(payload, cursor, frames.length, budget);
            frames.push(envelope);
            cursor = envelope.endOffset;
            continue;
        }
        catch (err) {
            if (!(err instanceof constants_1.WireCodecError)) {
                throw new constants_1.WireCodecError('PATCH_INNER_BITSTREAM_MALFORMED', `补丁载荷解析出现非编解码异常: ${String(err)}`, cursor);
            }
            // 仅对结构性损坏做局部重同步；内层压缩比特流炸弹等预算/语义错误必须整包拒收。
            const recoverable = [
                'FRAME_BAD_MAGIC', 'FRAME_TRUNCATED_HEADER', 'FRAME_HEADER_CRC_MISMATCH',
                'FRAME_TRUNCATED_BODY', 'FRAME_PAYLOAD_CRC_MISMATCH', 'FRAME_UNSUPPORTED_VERSION',
                'FRAME_INVALID_FLAGS',
            ];
            if (!recoverable.includes(err.code)) {
                throw new constants_1.WireCodecError('PATCH_INNER_BITSTREAM_MALFORMED', `补丁载荷内层比特流畸形: ${err.message}`, err.byteOffset);
            }
        }
        const searchEnd = Math.min(payload.byteLength - constants_1.STBF_HEADER_BYTES, cursor + budget.maxRecoveryScanBytes);
        let advanced = false;
        for (let pos = cursor + 1; pos <= searchEnd; pos += 1) {
            if (payload[pos] !== 0x53 || payload[pos + 1] !== 0x54 || payload[pos + 2] !== 0x42 || payload[pos + 3] !== 0x46)
                continue;
            try {
                const envelope = (0, frameCodec_1.decodeRecordFrameAt)(payload, pos, frames.length, budget);
                frames.push(envelope);
                badBytes += pos - cursor;
                cursor = envelope.endOffset;
                advanced = true;
                break;
            }
            catch {
                // 继续向后寻找
            }
        }
        if (!advanced) {
            // 无法重同步出下一帧：若剩余区域不再出现任何 STBF 魔数，视为缺口范围内的残留坏字节并停止；
            // 若仍存在魔数（结构疑似帧但解析失败），则判定为内层比特流畸形并整包拒收（含压缩炸弹）。
            if (containsStbfMagic(payload, cursor)) {
                throw new constants_1.WireCodecError('PATCH_INNER_BITSTREAM_MALFORMED', `补丁载荷在偏移 ${cursor} 后无法重同步出有效帧`, cursor);
            }
            badBytes += payload.byteLength - cursor;
            cursor = payload.byteLength;
        }
    }
    if (frames.length === 0) {
        throw new constants_1.WireCodecError('PATCH_INNER_BITSTREAM_MALFORMED', '补丁载荷内未包含任何有效补回帧', 0);
    }
    return { frames, badBytesSkipped: badBytes, payloadByteLength: payload.byteLength };
}
function extractFramesFromPatchPayload(payload, budget = (0, constants_1.resolveDecodeBudget)()) {
    return [...extractFramesFromPatchPayloadDetailed(payload, budget).frames];
}
function findAnchorFrame(source, witness, budget) {
    try {
        const envelope = (0, frameCodec_1.decodeRecordFrameAt)(source, witness.anchorOffset, 0, budget);
        if (envelope.rawSha256 !== witness.rawSha256)
            return null;
        if (envelope.logicalDigest !== witness.logicalDigest)
            return null;
        return envelope;
    }
    catch {
        return null;
    }
}
function verifyContainerHeadWitness(source, witness) {
    try {
        (0, frameCodec_1.decodeContainerHeader)(source, 0);
    }
    catch {
        return false;
    }
    return (0, checksum_1.sha256Hex)(source, 0, constants_1.SVAR_HEADER_BYTES) === witness.rawSha256;
}
function joinPatchPackage(sourceArchive, packageBytes, scan, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const archiveSha256 = (0, checksum_1.sha256Hex)(sourceArchive);
    const patch = decodePatchPackage(packageBytes, { budget, expectedArchiveSha256: archiveSha256 });
    if (patch.gapStartOffset > sourceArchive.byteLength || patch.gapEndOffset > sourceArchive.byteLength) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', `补丁缺口 [${patch.gapStartOffset}, ${patch.gapEndOffset}) 越出源归档长度 ${sourceArchive.byteLength}`, 40);
    }
    const overlappingSpan = scan.corruptSpans.find((span) => span.startOffset === patch.gapStartOffset && span.endOffset === patch.gapEndOffset);
    if (!overlappingSpan) {
        // 精确匹配失败时，给出更细的越界/侵占诊断。
        const crossedFrame = scan.frames.find((frame) => (patch.gapStartOffset < frame.endOffset && patch.gapEndOffset > frame.startOffset));
        if (crossedFrame) {
            throw new constants_1.WireCodecError('PATCH_OVERLAPS_LIVE_FRAME', `补丁声明区间侵占了既有合法帧 [${crossedFrame.startOffset}, ${crossedFrame.endOffset})`, 40);
        }
        const mismatchedGap = scan.corruptSpans.find((span) => (patch.gapStartOffset < span.endOffset && patch.gapEndOffset > span.startOffset));
        if (mismatchedGap) {
            throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', `补丁声明 [${patch.gapStartOffset}, ${patch.gapEndOffset}) 与实际损坏未恢复区间 [${mismatchedGap.startOffset}, ${mismatchedGap.endOffset}) 不一致`, 40);
        }
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '源归档中不存在与补丁声明一致的损坏缺口', 40);
    }
    const gapEndsAtStreamTail = patch.gapEndOffset === sourceArchive.byteLength;
    if (!overlappingSpan.resynced && !gapEndsAtStreamTail) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '目标缺口缺少重同步边界，无法验证右侧锚点', 40);
    }
    if (patch.rightAnchor.kind === constants_1.PATCH_ANCHOR_RIGHT_CONTAINER_TAIL && !gapEndsAtStreamTail) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧容器尾锚点补丁的缺口必须延伸至归档末尾', 44);
    }
    if (patch.rightAnchor.kind === constants_1.PATCH_ANCHOR_RIGHT_FRAME && gapEndsAtStreamTail) {
        throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '缺口延伸至归档末尾时必须使用容器尾锚点', 44);
    }
    if (overlappingSpan.skippedBytes !== patch.gapEndOffset - patch.gapStartOffset) {
        throw new constants_1.WireCodecError('PATCH_RANGE_OUT_OF_BOUNDS', '补丁声明范围与实际损坏区跨越字节数不一致', 40);
    }
    // 左侧锚点见证
    if (patch.leftAnchor.kind === constants_1.PATCH_ANCHOR_LEFT_CONTAINER_HEAD) {
        if (patch.gapStartOffset !== constants_1.SVAR_HEADER_BYTES) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '容器头锚点补丁的缺口必须紧邻容器头之后');
        }
        if (!verifyContainerHeadWitness(sourceArchive, patch.leftAnchor)) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '左侧容器头锚点见证摘要与源归档不符');
        }
    }
    else {
        const leftFrame = findAnchorFrame(sourceArchive, patch.leftAnchor, budget);
        if (!leftFrame) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '左侧相邻合法帧锚点见证与源归档不符');
        }
        if (leftFrame.endOffset !== patch.gapStartOffset) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '左侧锚点帧的结束偏移未紧邻补丁缺口起点');
        }
    }
    // 右侧锚点见证
    if (patch.rightAnchor.kind === constants_1.PATCH_ANCHOR_RIGHT_CONTAINER_TAIL) {
        if (patch.gapEndOffset !== sourceArchive.byteLength) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '容器尾锚点补丁的缺口必须紧邻归档末字节');
        }
        if ((0, checksum_1.sha256Hex)(Buffer.alloc(0)) !== patch.rightAnchor.rawSha256) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧容器尾锚点见证摘要非法');
        }
    }
    else {
        const rightFrame = findAnchorFrame(sourceArchive, patch.rightAnchor, budget);
        if (!rightFrame) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧相邻合法帧锚点见证与源归档不符');
        }
        if (rightFrame.startOffset !== patch.gapEndOffset) {
            throw new constants_1.WireCodecError('PATCH_ANCHOR_WITNESS_MISMATCH', '右侧锚点帧的起始偏移未紧邻补丁缺口终点');
        }
    }
    const extraction = extractFramesFromPatchPayloadDetailed(patch.payload, budget);
    const recoveredFrames = extraction.frames;
    const gaps = patch.gapEndOffset - patch.gapStartOffset;
    return {
        package: patch,
        recoveredFrames,
        payloadBadBytesSkipped: extraction.badBytesSkipped,
        payloadByteLength: extraction.payloadByteLength,
        gapSkippedBytes: gaps,
        idempotencyKey: `${patch.gapStartOffset}:${patch.gapEndOffset}:${patch.packageSha256}`,
        joinWorkingBufferBytes: extraction.payloadByteLength,
    };
}
