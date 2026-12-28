//! Configuration from environment variables.

use std::{env, net::IpAddr};

use anyhow::{Context as _, Result, bail};
use rsmontraff_common::Addr;

use crate::addr::from_ip;

pub const HELP: &str = "\
Usage of rsmontraff:

Options:
  -h, --help      Show this help message and exit
  -v, --version   Show version information and exit

Environment Variables:
  MONITOR_INTERFACE   Target network interface to hook (default: \"bond0\")
  MONITOR_SUBNETS     Comma-separated IPv4/IPv6 subnets to track (default: \"172.16.0.0/16,192.168.1.0/24\")
  EXCLUDE_SUBNETS     Comma-separated peer subnets that are not counted (default: none)
  MAX_IPS             Maximum number of IPs tracked at the same time (default: 65536)
  EXPORTER_BIND_ADDR  Prometheus HTTP listener binding address (default: \"0.0.0.0\")
  EXPORTER_PORT       Prometheus HTTP listener port (default: \"8000\")
";

/// A subnet in the 128-bit form used by the kernel maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subnet {
    pub prefix_len: u32,
    pub addr: Addr,
}

#[derive(Debug)]
pub struct Config {
    pub interface: String,
    pub monitored: Vec<Subnet>,
    pub excluded: Vec<Subnet>,
    pub max_ips: u32,
    pub bind_addr: String,
    pub port: u16,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| match env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(env::VarError::NotPresent) => Ok(None),
            Err(err) => Err(err).with_context(|| key.to_owned()),
        })
    }

    fn from_lookup(lookup: impl Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let get = |key, default: &str| -> Result<String> {
            Ok(lookup(key)?.unwrap_or_else(|| default.to_owned()))
        };

        let max_ips = get("MAX_IPS", "65536")?;
        let max_ips = match max_ips.parse() {
            Ok(n) if n > 0 => n,
            _ => bail!("MAX_IPS must be a positive number, got {max_ips:?}"),
        };
        let port = get("EXPORTER_PORT", "8000")?;
        let port = port
            .parse()
            .with_context(|| format!("EXPORTER_PORT must be a port number, got {port:?}"))?;
        let monitored = parse_subnets(&get("MONITOR_SUBNETS", "172.16.0.0/16,192.168.1.0/24")?)
            .context("MONITOR_SUBNETS")?;
        if monitored.is_empty() {
            bail!("MONITOR_SUBNETS is empty");
        }
        let excluded = parse_subnets(&get("EXCLUDE_SUBNETS", "")?).context("EXCLUDE_SUBNETS")?;

        Ok(Self {
            interface: get("MONITOR_INTERFACE", "bond0")?,
            monitored,
            excluded,
            max_ips,
            bind_addr: get("EXPORTER_BIND_ADDR", "0.0.0.0")?,
            port,
        })
    }
}

/// Parses a comma-separated CIDR list. Any invalid entry is an error: skipping
/// it would silently skew the accounting.
fn parse_subnets(list: &str) -> Result<Vec<Subnet>> {
    list.split(',')
        .map(str::trim)
        .filter(|cidr| !cidr.is_empty())
        .map(|cidr| parse_subnet(cidr).with_context(|| format!("invalid CIDR {cidr:?}")))
        .collect()
}

fn parse_subnet(cidr: &str) -> Result<Subnet> {
    let (ip, bits) = cidr.split_once('/').context("no '/'")?;
    let ip: IpAddr = ip.parse()?;
    if !bits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("bad prefix length");
    }
    let bits: u32 = bits.parse().context("bad prefix length")?;
    let (max, offset) = match ip {
        IpAddr::V4(_) => (32, 96), // IPv4-mapped IPv6
        IpAddr::V6(_) => (128, 0),
    };
    if bits > max {
        bail!("prefix length is larger than {max}");
    }

    let prefix_len = bits + offset;
    let mask = u128::MAX.checked_shl(128 - prefix_len).unwrap_or(0);
    let ip = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    Ok(Subnet {
        prefix_len,
        addr: from_ip((u128::from(ip) & mask).into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::to_ip;

    fn config(vars: &[(&str, &str)]) -> Result<Config> {
        Config::from_lookup(|key| {
            Ok(vars
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string()))
        })
    }

    fn subnets(list: &str) -> Vec<(String, u32)> {
        parse_subnets(list)
            .unwrap()
            .iter()
            .map(|s| (to_ip(s.addr).to_string(), s.prefix_len))
            .collect()
    }

    #[test]
    fn defaults() {
        let c = config(&[]).unwrap();
        assert_eq!(c.interface, "bond0");
        assert_eq!(c.monitored.len(), 2);
        assert!(c.excluded.is_empty());
        assert_eq!((c.max_ips, c.port), (65536, 8000));
        assert_eq!(c.bind_addr, "0.0.0.0");
    }

    #[test]
    fn subnets_are_masked_and_mapped() {
        assert_eq!(
            subnets(" 10.1.2.3/8 ,, 2001:db8::1/32,192.168.1.7/32,0.0.0.0/0,::/0"),
            [
                ("10.0.0.0".into(), 104),
                ("2001:db8::".into(), 32),
                ("192.168.1.7".into(), 128),
                ("0.0.0.0".into(), 96),
                ("::".into(), 0),
            ]
        );
        assert_eq!(subnets(" , "), []);
    }

    #[test]
    fn invalid_subnets_are_errors() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0/8",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "\"10.0.0.0/8\"",
            "10.0.0.0/8,x",
            "10.0.0.0/8/8",
        ] {
            assert!(parse_subnets(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn invalid_settings_are_errors() {
        for (key, value) in [
            ("MAX_IPS", "0"),
            ("MAX_IPS", "-1"),
            ("MAX_IPS", "many"),
            ("MAX_IPS", "4294967296"),
            ("EXPORTER_PORT", "65536"),
            ("EXPORTER_PORT", ""),
            ("MONITOR_SUBNETS", ""),
            ("MONITOR_SUBNETS", "x"),
            ("EXCLUDE_SUBNETS", "x"),
        ] {
            let err = config(&[(key, value)]).unwrap_err();
            assert!(format!("{err:#}").contains(key), "{key}={value}: {err:#}");
        }
    }
}
