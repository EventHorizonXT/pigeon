//! IEEE 802.3 CRC32 (reflected polynomial `0xEDB88320`).
//!
//! Exact parity with `src/lib/crc32.ts`: `crc32_hex` emits uppercase 8-character hex
//! (e.g. `"CBF43926"` for `"123456789"`), matching `BEGIN PIGEON MESSAGE` envelope `CRC:` headers.

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut n = 0usize;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// Compute standard IEEE 802.3 CRC32 checksum.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Format CRC32 as an uppercase 8-character hexadecimal string, matching `crc32Hex` in `src/lib/crc32.ts`.
pub fn crc32_hex(bytes: &[u8]) -> String {
    format!("{:08X}", crc32(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_vectors() {
        assert_eq!(crc32_hex(b"123456789"), "CBF43926");
        assert_eq!(crc32_hex(b""), "00000000");
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
        assert_ne!(crc32(&[1]), crc32(&[2]));
    }
}
