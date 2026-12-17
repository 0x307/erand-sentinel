//! Per-CIDR connection and forward-secrecy offer budget overrides (shared NAT / datacenter egress).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::cidr::Cidr;

/// Operator configuration for a single CIDR override rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpOverrideCfg {
    pub cidr: String,
    pub max_connections_per_ip: Option<usize>,
    pub max_offers_per_ip: Option<usize>,
}

#[derive(Debug, Clone)]
struct Rule {
    cidr: Cidr,
    max_connections_per_ip: Option<usize>,
    max_offers_per_ip: Option<usize>,
}

/// Compiled longest-prefix-match table of per-IP limit overrides.
#[derive(Debug, Clone, Default)]
pub struct IpOverrides {
    rules: Vec<Rule>,
}

impl IpOverrides {
    /// Compiles and validates CIDR rules, sorting most-specific prefixes first.
    pub fn build(cfgs: &[IpOverrideCfg]) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(cfgs.len());
        for c in cfgs {
            if c.max_connections_per_ip == Some(0) || c.max_offers_per_ip == Some(0) {
                return Err(format!("zero limit in CIDR override '{}'", c.cidr));
            }
            let cidr = Cidr::parse(&c.cidr)?;
            rules.push(Rule {
                cidr,
                max_connections_per_ip: c.max_connections_per_ip,
                max_offers_per_ip: c.max_offers_per_ip,
            });
        }
        rules.sort_by_key(|r| std::cmp::Reverse(r.cidr.prefix_len()));
        Ok(Self { rules })
    }

    /// Effective per-IP concurrent connection cap for `ip`.
    pub fn max_connections_for(&self, ip: IpAddr, default_cap: usize) -> usize {
        for r in &self.rules {
            if r.cidr.contains(ip) {
                if let Some(v) = r.max_connections_per_ip {
                    return v;
                }
            }
        }
        default_cap
    }

    /// Effective per-IP outstanding ephemeral offer cap for `ip`.
    pub fn max_offers_for(&self, ip: IpAddr, default_cap: usize) -> usize {
        for r in &self.rules {
            if r.cidr.contains(ip) {
                if let Some(v) = r.max_offers_per_ip {
                    return v;
                }
            }
        }
        default_cap
    }
}
