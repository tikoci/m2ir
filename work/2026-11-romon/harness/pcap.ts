/**
 * Read a classic pcap file (what QEMU's filter-dump writes, one per NIC per
 * start; quickchr `capture=on`). Every record keeps its exact bytes. A file
 * that ends inside a record is normal while the VM runs, so the unread tail
 * is reported, not thrown; any other malformation throws.
 */
export interface PcapFrame {
	/** 1-based record number, as Wireshark numbers it. */
	no: number;
	/** Seconds since the epoch, from the VM's clock (see quickchr MANUAL). */
	t: number;
	bytes: Uint8Array;
	/** Length on the wire; larger than bytes.length when the capture cut it. */
	wireLength: number;
}

export interface Pcap {
	frames: PcapFrame[];
	/** Bytes after the last complete record (0 when the file is complete). */
	truncatedTail: number;
}

const LINKTYPE_ETHERNET = 1;

export function parsePcap(file: Uint8Array): Pcap {
	if (file.length < 24) throw new Error(`pcap: ${file.length} B, no header`);
	const v = new DataView(file.buffer, file.byteOffset, file.length);
	const magic = v.getUint32(0, true);
	const formats: Record<number, { le: boolean; perSecond: number }> = {
		2712847316: { le: true, perSecond: 1e6 },
		2712812621: { le: true, perSecond: 1e9 },
		3569595041: { le: false, perSecond: 1e6 },
		1295823521: { le: false, perSecond: 1e9 },
	};
	const format = formats[magic];
	if (!format) throw new Error(`pcap: bad magic 0x${magic.toString(16)}`);
	const { le, perSecond } = format;
	const linkType = v.getUint32(20, le);
	if (linkType !== LINKTYPE_ETHERNET)
		throw new Error(`pcap: link type ${linkType}, want Ethernet (1)`);
	const frames: PcapFrame[] = [];
	let o = 24;
	while (o + 16 <= file.length) {
		const captured = v.getUint32(o + 8, le);
		if (o + 16 + captured > file.length) break;
		frames.push({
			no: frames.length + 1,
			t: v.getUint32(o, le) + v.getUint32(o + 4, le) / perSecond,
			bytes: file.subarray(o + 16, o + 16 + captured),
			wireLength: v.getUint32(o + 12, le),
		});
		o += 16 + captured;
	}
	return { frames, truncatedTail: file.length - o };
}

/**
 * Where the next record will start. Take a checkpoint in a growing file with
 * this and not with its size, which can lie inside a half-written record.
 */
export function pcapEnd(file: Uint8Array): number {
	return file.length - parsePcap(file).truncatedTail;
}

/** The records from a checkpoint on; `no` counts from there. */
export function framesFrom(file: Uint8Array, checkpoint: number): PcapFrame[] {
	return parsePcap(
		Buffer.concat([file.subarray(0, 24), file.subarray(checkpoint)]),
	).frames;
}
