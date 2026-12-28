//! Conversion between kernel map keys and IP addresses.

use std::net::{IpAddr, Ipv6Addr};

use rsmontraff_common::Addr;

pub fn from_ip(ip: Ipv6Addr) -> Addr {
    let bytes = ip.octets();
    std::array::from_fn(|i| u32::from_ne_bytes(std::array::from_fn(|j| bytes[i * 4 + j])))
}

/// IPv4-mapped addresses come back as IPv4.
pub fn to_ip(addr: Addr) -> IpAddr {
    let mut bytes = [0; 16];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(addr) {
        *chunk = word.to_ne_bytes();
    }
    Ipv6Addr::from(bytes).to_canonical()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsmontraff_common::addr_from_v4;

    #[test]
    fn round_trip() {
        let v6: Ipv6Addr = "2001:db8::15".parse().unwrap();
        assert_eq!(to_ip(from_ip(v6)), v6);
        let v4 = addr_from_v4(u32::from_ne_bytes([10, 0, 0, 15]));
        assert_eq!(to_ip(v4).to_string(), "10.0.0.15");
    }
}
