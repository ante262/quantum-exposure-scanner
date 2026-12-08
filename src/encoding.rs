//! Bitcoin Core serialization primitives used by the UTXO snapshot format.

use anyhow::{bail, Result};
use std::io::Read;

pub fn read_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

pub fn read_array<R: Read, const N: usize>(r: &mut R) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

pub fn read_u16_le<R: Read>(r: &mut R) -> Result<u16> {
    Ok(u16::from_le_bytes(read_array(r)?))
}

pub fn read_u32_le<R: Read>(r: &mut R) -> Result<u32> {
    Ok(u32::from_le_bytes(read_array(r)?))
}

pub fn read_u64_le<R: Read>(r: &mut R) -> Result<u64> {
    Ok(u64::from_le_bytes(read_array(r)?))
}

/// Bitcoin's CompactSize (the length prefix used in the P2P protocol).
pub fn read_compact_size<R: Read>(r: &mut R) -> Result<u64> {
    Ok(match read_u8(r)? {
        0xfd => read_u16_le(r)? as u64,
        0xfe => read_u32_le(r)? as u64,
        0xff => read_u64_le(r)?,
        n => n as u64,
    })
}

/// Bitcoin Core's VARINT: MSB base-128 where every continuation byte adds one,
/// so each value has exactly one encoding (`serialize.h`, `ReadVarInt`).
pub fn read_varint<R: Read>(r: &mut R) -> Result<u64> {
    let mut n: u64 = 0;
    loop {
        let b = read_u8(r)?;
        if n > (u64::MAX >> 7) {
            bail!("VARINT overflow");
        }
        n = (n << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Ok(n);
        }
        if n == u64::MAX {
            bail!("VARINT overflow");
        }
        n += 1;
    }
}

/// Inverse of Core's `CompressAmount` (`compressor.cpp`).
pub fn decompress_amount(mut x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    x -= 1;
    let mut e = x % 10;
    x /= 10;
    let mut n = if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        x * 10 + d
    } else {
        x + 1
    };
    while e > 0 {
        n *= 10;
        e -= 1;
    }
    n
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn write_varint(out: &mut Vec<u8>, mut n: u64) {
        let mut tmp = Vec::new();
        let mut first = true;
        loop {
            tmp.push((n & 0x7f) as u8 | if first { 0 } else { 0x80 });
            if n <= 0x7f {
                break;
            }
            n = (n >> 7) - 1;
            first = false;
        }
        out.extend(tmp.iter().rev());
    }

    pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
        match n {
            0..=0xfc => out.push(n as u8),
            0xfd..=0xffff => {
                out.push(0xfd);
                out.extend((n as u16).to_le_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(0xfe);
                out.extend((n as u32).to_le_bytes());
            }
            _ => {
                out.push(0xff);
                out.extend(n.to_le_bytes());
            }
        }
    }

    pub fn compress_amount(mut n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        let mut e = 0;
        while n.is_multiple_of(10) && e < 9 {
            n /= 10;
            e += 1;
        }
        if e < 9 {
            let d = n % 10;
            n /= 10;
            1 + (n * 9 + d - 1) * 10 + e
        } else {
            1 + (n - 1) * 10 + 9
        }
    }

    #[test]
    fn varint_roundtrip() {
        for n in [
            0,
            1,
            127,
            128,
            255,
            256,
            16383,
            16384,
            1 << 32,
            u64::MAX >> 1,
        ] {
            let mut buf = Vec::new();
            write_varint(&mut buf, n);
            assert_eq!(read_varint(&mut buf.as_slice()).unwrap(), n, "n={n}");
        }
    }

    #[test]
    fn varint_known_encodings() {
        // Values from Bitcoin Core's serialize.h comment.
        assert_eq!(read_varint(&mut [0x80u8, 0x00].as_slice()).unwrap(), 128);
        assert_eq!(read_varint(&mut [0xFEu8, 0x7F].as_slice()).unwrap(), 16383);
        assert_eq!(
            read_varint(&mut [0x82u8, 0xFE, 0x7F].as_slice()).unwrap(),
            65535
        );
    }

    #[test]
    fn compact_size_roundtrip() {
        for n in [0, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000] {
            let mut buf = Vec::new();
            write_compact_size(&mut buf, n);
            assert_eq!(read_compact_size(&mut buf.as_slice()).unwrap(), n);
        }
    }

    #[test]
    fn amount_known_values() {
        // Bitcoin Core compress_tests.cpp
        const COIN: u64 = 100_000_000;
        assert_eq!(compress_amount(0), 0);
        assert_eq!(compress_amount(1), 1);
        assert_eq!(compress_amount(1_000_000), 7);
        assert_eq!(compress_amount(COIN), 9);
        assert_eq!(compress_amount(50 * COIN), 50);
        assert_eq!(compress_amount(21_000_000 * COIN), 21_000_000);
    }

    #[test]
    fn amount_roundtrip() {
        for n in [
            0,
            1,
            7,
            546,
            1_000,
            12_345_678,
            100_000_000,
            5_000_000_000,
            2_100_000_000_000_000,
        ] {
            assert_eq!(decompress_amount(compress_amount(n)), n, "n={n}");
        }
    }
}
