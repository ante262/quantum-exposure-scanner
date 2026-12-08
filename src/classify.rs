//! Classifies output scripts by whether a quantum attacker can see the public key.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum ScriptType {
    P2pkCompressed,
    P2pkUncompressed,
    BareMultisig,
    P2tr,
    P2pkh,
    P2wpkh,
    P2sh,
    P2wsh,
    Anchor,
    FutureWitness,
    OpReturn,
    NonStandard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Exposure {
    /// The public key is in the output script itself.
    Exposed,
    /// Hashed output whose key or script was already revealed on chain.
    ExposedByReuse,
    /// Only a hash is visible; exposed only if the same script was spent before.
    HashedNeedsHistory,
    /// No signature key involved (unspendable or anyone-can-spend).
    NoKey,
    Unknown,
}

impl ScriptType {
    pub fn label(self) -> &'static str {
        match self {
            Self::P2pkCompressed => "P2PK (compressed)",
            Self::P2pkUncompressed => "P2PK (uncompressed)",
            Self::BareMultisig => "Bare multisig",
            Self::P2tr => "P2TR (Taproot)",
            Self::P2pkh => "P2PKH",
            Self::P2wpkh => "P2WPKH",
            Self::P2sh => "P2SH",
            Self::P2wsh => "P2WSH",
            Self::Anchor => "P2A (anchor)",
            Self::FutureWitness => "Future witness version",
            Self::OpReturn => "OP_RETURN",
            Self::NonStandard => "Non-standard",
        }
    }

    pub fn exposure(self) -> Exposure {
        match self {
            Self::P2pkCompressed | Self::P2pkUncompressed | Self::BareMultisig | Self::P2tr => {
                Exposure::Exposed
            }
            Self::P2pkh | Self::P2wpkh | Self::P2sh | Self::P2wsh => Exposure::HashedNeedsHistory,
            Self::Anchor | Self::OpReturn => Exposure::NoKey,
            Self::FutureWitness | Self::NonStandard => Exposure::Unknown,
        }
    }
}

impl Exposure {
    pub fn label(self) -> &'static str {
        match self {
            Self::Exposed => "Exposed public key",
            Self::ExposedByReuse => "Exposed by reuse",
            Self::HashedNeedsHistory => "Hashed (safe unless reused)",
            Self::NoKey => "No key",
            Self::Unknown => "Unknown",
        }
    }
}

/// Hash spaces of hashed outputs. P2PKH and P2WPKH commit to the same
/// HASH160(pubkey), so they share one space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum Space {
    KeyHash = 0,
    ScriptHash = 1,
    WitnessScriptHash = 2,
}

pub const SPACES: [Space; 3] = [Space::KeyHash, Space::ScriptHash, Space::WitnessScriptHash];

/// A hashed output, identified by the first 8 bytes of its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub space: Space,
    pub prefix: u64,
}

pub fn prefix(hash: &[u8]) -> u64 {
    u64::from_le_bytes(hash[..8].try_into().expect("hash shorter than 8 bytes"))
}

/// The hash a P2PKH/P2WPKH/P2SH/P2WSH script commits to.
pub fn hash_target(t: ScriptType, s: &[u8]) -> Option<Target> {
    let (space, hash) = match t {
        ScriptType::P2pkh => (Space::KeyHash, &s[3..23]),
        ScriptType::P2wpkh => (Space::KeyHash, &s[2..22]),
        ScriptType::P2sh => (Space::ScriptHash, &s[2..22]),
        ScriptType::P2wsh => (Space::WitnessScriptHash, &s[2..34]),
        _ => return None,
    };
    Some(Target {
        space,
        prefix: prefix(hash),
    })
}

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_RETURN: u8 = 0x6a;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;

/// Classifies a full (decompressed) scriptPubKey.
pub fn classify_script(s: &[u8]) -> ScriptType {
    match s {
        [OP_DUP, OP_HASH160, 20, .., OP_EQUALVERIFY, OP_CHECKSIG] if s.len() == 25 => {
            ScriptType::P2pkh
        }
        [OP_HASH160, 20, .., OP_EQUAL] if s.len() == 23 => ScriptType::P2sh,
        [OP_0, 20, ..] if s.len() == 22 => ScriptType::P2wpkh,
        [OP_0, 32, ..] if s.len() == 34 => ScriptType::P2wsh,
        [OP_1, 32, ..] if s.len() == 34 => ScriptType::P2tr,
        [OP_1, 2, 0x4e, 0x73] => ScriptType::Anchor,
        [v, len, ..]
            if (OP_1..=OP_16).contains(v)
                && (2..=40).contains(len)
                && s.len() == 2 + *len as usize =>
        {
            ScriptType::FutureWitness
        }
        [33, .., OP_CHECKSIG] if s.len() == 35 => ScriptType::P2pkCompressed,
        [65, .., OP_CHECKSIG] if s.len() == 67 => ScriptType::P2pkUncompressed,
        [OP_RETURN, ..] => ScriptType::OpReturn,
        _ if is_bare_multisig(s) => ScriptType::BareMultisig,
        _ => ScriptType::NonStandard,
    }
}

/// `OP_m <pubkey>... OP_n OP_CHECKMULTISIG`
fn is_bare_multisig(s: &[u8]) -> bool {
    let [m, body @ .., n, OP_CHECKMULTISIG] = s else {
        return false;
    };
    if !(OP_1..=OP_16).contains(m) || !(OP_1..=OP_16).contains(n) || m > n {
        return false;
    }
    let mut keys = 0;
    let mut rest = body;
    while let [len @ (33 | 65), tail @ ..] = rest {
        let len = *len as usize;
        if tail.len() < len {
            return false;
        }
        rest = &tail[len..];
        keys += 1;
    }
    rest.is_empty() && keys == (n - OP_1 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(prefix: &[u8], fill: usize, suffix: &[u8]) -> Vec<u8> {
        let mut v = prefix.to_vec();
        v.extend(std::iter::repeat_n(0x02, fill));
        v.extend_from_slice(suffix);
        v
    }

    #[test]
    fn standard_types() {
        assert_eq!(
            classify_script(&with(&[0x76, 0xa9, 20], 20, &[0x88, 0xac])),
            ScriptType::P2pkh
        );
        assert_eq!(
            classify_script(&with(&[0xa9, 20], 20, &[0x87])),
            ScriptType::P2sh
        );
        assert_eq!(
            classify_script(&with(&[0x00, 20], 20, &[])),
            ScriptType::P2wpkh
        );
        assert_eq!(
            classify_script(&with(&[0x00, 32], 32, &[])),
            ScriptType::P2wsh
        );
        assert_eq!(
            classify_script(&with(&[0x51, 32], 32, &[])),
            ScriptType::P2tr
        );
        assert_eq!(classify_script(&[0x51, 2, 0x4e, 0x73]), ScriptType::Anchor);
        assert_eq!(
            classify_script(&with(&[0x52, 32], 32, &[])),
            ScriptType::FutureWitness
        );
        assert_eq!(
            classify_script(&with(&[33], 33, &[0xac])),
            ScriptType::P2pkCompressed
        );
        assert_eq!(
            classify_script(&with(&[65], 65, &[0xac])),
            ScriptType::P2pkUncompressed
        );
        assert_eq!(
            classify_script(&[0x6a, 4, 1, 2, 3, 4]),
            ScriptType::OpReturn
        );
        assert_eq!(classify_script(&[0xff, 0x00]), ScriptType::NonStandard);
    }

    #[test]
    fn multisig() {
        // 1-of-2: OP_1 <33> <65> OP_2 OP_CHECKMULTISIG
        let mut s = vec![0x51, 33];
        s.extend([2u8; 33]);
        s.push(65);
        s.extend([4u8; 65]);
        s.extend([0x52, 0xae]);
        assert_eq!(classify_script(&s), ScriptType::BareMultisig);

        // Key count does not match n.
        let n = s.len() - 2;
        s[n] = 0x53;
        assert_eq!(classify_script(&s), ScriptType::NonStandard);
    }

    #[test]
    fn exposure_mapping() {
        assert_eq!(ScriptType::P2tr.exposure(), Exposure::Exposed);
        assert_eq!(ScriptType::P2wpkh.exposure(), Exposure::HashedNeedsHistory);
        assert_eq!(ScriptType::OpReturn.exposure(), Exposure::NoKey);
    }
}
