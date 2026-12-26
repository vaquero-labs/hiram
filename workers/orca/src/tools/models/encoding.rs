//! The approved inputs pin every byte, including ZIP metadata and PNG block boundaries.
//! Only writes small, uncompressed entries with fixed ASCII names.
fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut c = n as u32;
            let mut i = 0;
            while i < 8 {
                c = (c >> 1) ^ if c & 1 != 0 { 0xedb88320 } else { 0 };
                i += 1;
            }
            table[n] = c;
            n += 1;
        }
        table
    };
    let mut crc = !0u32;
    for &b in data {
        crc = TABLE[(crc as u8 ^ b) as usize] ^ (crc >> 8);
    }
    !crc
}

pub(super) fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        out.extend(b"PK\x03\x04");
        // ZIP 2.0, stored, 1980-01-01 at midnight, no extra fields.
        out.extend([20, 0, 0, 0, 0, 0, 0, 0, 33, 0]);
        out.extend(crc32(data).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes().repeat(2));
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0; 2]);

        directory.extend(b"PK\x01\x02\x14\x03");
        directory.extend(&out[offset as usize + 4..]);
        directory.extend([0; 6]);
        directory.extend((0o100644u32 << 16).to_le_bytes());
        directory.extend(offset.to_le_bytes());
        directory.extend(name.as_bytes());
        out.extend(name.as_bytes());
        out.extend(data);
    }
    let start = out.len() as u32;
    out.extend(&directory);
    out.extend(b"PK\x05\x06");
    out.extend([0; 4]);
    out.extend((entries.len() as u16).to_le_bytes().repeat(2));
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0; 2]);
    out
}

fn chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend(tag);
    out.extend(data);
    out.extend(crc32(&out[start..]).to_be_bytes());
}

pub(super) const WIDTH: usize = 180;

pub(super) fn png(mask: &[bool], color: [u8; 4]) -> Vec<u8> {
    let mut raw = Vec::new();
    for row in mask.chunks_exact(WIDTH) {
        raw.push(0); // PNG filter None
        for &filled in row {
            raw.extend(if filled { color } else { [0; 4] });
        }
    }
    let mut data = vec![0x78, 0x01];
    let mut blocks = raw.chunks(u16::MAX as usize);
    while let Some(block) = blocks.next() {
        let len = block.len() as u16;
        data.push(u8::from(blocks.len() == 0));
        data.extend(len.to_le_bytes());
        data.extend((!len).to_le_bytes());
        data.extend(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in raw {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    data.extend(((b << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = (WIDTH as u32).to_be_bytes().repeat(2);
    header.extend([8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &data);
    chunk(&mut out, b"IEND", &[]);
    out
}
