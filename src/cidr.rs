//! Strict IPv4/IPv6 CIDR parser (rejects non-zero host bits).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A canonical IPv4 or IPv6 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl Cidr {
    /// Parses `<ip>/<prefix>`, rejecting malformed addresses, out-of-range prefixes,
    /// and non-zero host bits.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_s, pfx_s) = s
            .split_once('/')
            .ok_or_else(|| format!("missing '/' in CIDR '{s}'"))?;
        if pfx_s.is_empty() || (pfx_s.len() > 1 && pfx_s.starts_with('0')) {
            return Err(format!("non-canonical prefix length in CIDR '{s}'"));
        }
        let ip: IpAddr = addr_s
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR '{s}'"))?;
        let prefix: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid prefix length in CIDR '{s}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 prefix > 32 in '{s}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let bits = u32::from(v4);
                if bits & !mask != 0 {
                    return Err(format!("non-zero host bits in IPv4 CIDR '{s}'"));
                }
                Ok(Self::V4 {
                    net: bits,
                    mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 prefix > 128 in '{s}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let bits = u128::from(v6);
                if bits & !mask != 0 {
                    return Err(format!("non-zero host bits in IPv6 CIDR '{s}'"));
                }
                Ok(Self::V6 {
                    net: bits,
                    mask,
                    prefix,
                })
            }
        }
    }

    /// Prefix length in bits (for longest-prefix-match ordering).
    pub fn prefix_len(&self) -> u8 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => *prefix,
        }
    }

    /// Returns `true` when `ip` falls inside this prefix (including IPv4-mapped IPv6).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            other => other,
        };
        match (*self, canonical) {
            (Self::V4 { net, mask, .. }, IpAddr::V4(Ipv4Addr { .. })) => {
                if let IpAddr::V4(v4) = canonical {
                    (u32::from(v4) & mask) == net
                } else {
                    false
                }
            }
            (Self::V6 { net, mask, .. }, IpAddr::V6(Ipv6Addr { .. })) => {
                if let IpAddr::V6(v6) = canonical {
                    (u128::from(v6) & mask) == net
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}
