//! Minimal script helpers for finding public keys in spends.

/// Iterates over the data pushes of a script, skipping other opcodes.
/// Stops at the first malformed push.
pub fn pushes(script: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < script.len() {
            let op = script[i];
            i += 1;
            let (len, hdr) = match op {
                0x01..=0x4b => (op as usize, 0),
                0x4c => (*script.get(i)? as usize, 1),
                0x4d => (
                    u16::from_le_bytes(script.get(i..i + 2)?.try_into().ok()?) as usize,
                    2,
                ),
                0x4e => (
                    u32::from_le_bytes(script.get(i..i + 4)?.try_into().ok()?) as usize,
                    4,
                ),
                _ => continue,
            };
            let start = i + hdr;
            let data = script.get(start..start.checked_add(len)?)?;
            i = start + len;
            return Some(data);
        }
        None
    })
}

/// Looks like a serialized secp256k1 public key (compressed, uncompressed or hybrid).
pub fn is_pubkey(p: &[u8]) -> bool {
    match p.len() {
        33 => matches!(p[0], 0x02 | 0x03),
        65 => matches!(p[0], 0x04 | 0x06 | 0x07),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterates_pushes() {
        let mut s = vec![
            0x00, 0x02, 0xaa, 0xbb, 0x76, 0x4c, 0x01, 0xcc, 0x4d, 0x02, 0x00,
        ];
        s.extend([0xdd, 0xee, 0xac]);
        let p: Vec<&[u8]> = pushes(&s).collect();
        assert_eq!(p, vec![&[0xaa, 0xbb][..], &[0xcc][..], &[0xdd, 0xee][..]]);
    }

    #[test]
    fn truncated_push_stops() {
        let s = [0x02, 0xaa, 0x05, 0x01];
        let p: Vec<&[u8]> = pushes(&s).collect();
        assert_eq!(p, vec![&[0xaa, 0x05][..]]);
        assert_eq!(pushes(&[0x4d, 0xff]).count(), 0);
    }

    #[test]
    fn pubkey_shape() {
        let mut k = vec![0x02; 33];
        assert!(is_pubkey(&k));
        k[0] = 0x05;
        assert!(!is_pubkey(&k));
        let mut u = vec![0x04; 65];
        assert!(is_pubkey(&u));
        u.pop();
        assert!(!is_pubkey(&u));
    }
}
