//! Reads the kernel maps and renders them in the Prometheus text format.

use std::{fmt::Write as _, net::IpAddr, time::Instant};

use anyhow::Result;
use aya::maps::{MapData, MapError, PerCpuArray, PerCpuHashMap};
use rsmontraff_common::{Addr, Stats};

use crate::{
    addr::to_ip,
    deltas::{Change, Deltas},
};

/// Publishes, on each scrape, the bytes counted since the previous one.
pub struct Exporter {
    traffic: PerCpuHashMap<MapData, Addr, Stats>,
    dropped: PerCpuArray<MapData, u64>,
    interface: String,
    deltas: Deltas,
    last_dropped: u64,
    last_scrape: Instant,
}

impl Exporter {
    pub fn new(
        traffic: PerCpuHashMap<MapData, Addr, Stats>,
        dropped: PerCpuArray<MapData, u64>,
        interface: &str,
    ) -> Self {
        Self {
            traffic,
            dropped,
            interface: escape_label(interface),
            deltas: Deltas::default(),
            last_dropped: 0,
            last_scrape: Instant::now(),
        }
    }

    /// Consumes the traffic counted since the previous call.
    pub fn scrape(&mut self) -> String {
        let now = Instant::now();
        let window = now.duration_since(self.last_scrape).as_secs_f64();
        self.last_scrape = now;

        let samples = self.collect();
        let dropped = match self.read_dropped() {
            Ok(total) => {
                if total > self.last_dropped {
                    let new = total - self.last_dropped;
                    eprintln!(
                        "Warning: traffic map is full, {new} packets were not counted. Increase MAX_IPS."
                    );
                    self.last_dropped = total;
                }
                Some(total)
            }
            Err(err) => {
                eprintln!("Error reading the dropped packet counter: {err}");
                None
            }
        };
        render(&self.interface, &samples, window, dropped)
    }

    /// Active entries are never deleted, so no bytes are lost between a read
    /// and a delete. After a read error the samples read so far are still
    /// returned: their totals are already consumed.
    fn collect(&mut self) -> Vec<(IpAddr, Stats)> {
        let mut samples = Vec::new();
        let mut stale = Vec::new();

        for entry in self.traffic.iter() {
            let (addr, per_cpu) = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    eprintln!("Error reading traffic map: {err}");
                    break;
                }
            };
            let total = per_cpu.iter().fold(Stats::default(), |sum, cpu| Stats {
                rx_bytes: sum.rx_bytes.wrapping_add(cpu.rx_bytes),
                tx_bytes: sum.tx_bytes.wrapping_add(cpu.tx_bytes),
            });
            match self.deltas.update(addr, total) {
                Change::Traffic(delta) => samples.push((to_ip(addr), delta)),
                Change::Idle => {}
                Change::Stale => stale.push(addr),
            }
        }

        for addr in stale {
            match self.traffic.remove(&addr) {
                Ok(()) | Err(MapError::KeyNotFound) => self.deltas.forget(&addr),
                Err(err) => eprintln!("Error deleting idle entry: {err}"),
            }
        }

        samples.sort_unstable_by_key(|(ip, _)| *ip);
        samples
    }

    fn read_dropped(&self) -> Result<u64, MapError> {
        Ok(self.dropped.get(&0, 0)?.iter().sum())
    }
}

/// `interface` must already be escaped.
fn render(
    interface: &str,
    samples: &[(IpAddr, Stats)],
    window: f64,
    dropped: Option<u64>,
) -> String {
    let mut out = String::with_capacity(512 + samples.len() * 160);

    if !samples.is_empty() {
        out.push_str(
            "# HELP traffic_bytes Network traffic delta in bytes since the previous scrape\n",
        );
        out.push_str("# TYPE traffic_bytes gauge\n");
    }
    // Writing to a String cannot fail.
    for (ip, stats) in samples {
        for (direction, bytes) in [("rx", stats.rx_bytes), ("tx", stats.tx_bytes)] {
            let _ = writeln!(
                out,
                "traffic_bytes{{direction=\"{direction}\",interface=\"{interface}\",ip=\"{ip}\"}} {bytes}"
            );
        }
    }

    if let Some(dropped) = dropped {
        out.push_str("# HELP traffic_map_full_packets_total Packets not counted because the kernel traffic map was full\n");
        out.push_str("# TYPE traffic_map_full_packets_total counter\n");
        let _ = writeln!(out, "traffic_map_full_packets_total {dropped}");
    }

    out.push_str("# HELP traffic_window_seconds Seconds covered by the traffic_bytes samples of this scrape\n");
    out.push_str("# TYPE traffic_window_seconds gauge\n");
    let _ = writeln!(
        out,
        "traffic_window_seconds{{interface=\"{interface}\"}} {window}"
    );
    out
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_prometheus_text_format() {
        let samples = [
            (
                "10.0.0.15".parse().unwrap(),
                Stats {
                    rx_bytes: 410294,
                    tx_bytes: 0,
                },
            ),
            (
                "2001:db8::15".parse().unwrap(),
                Stats {
                    rx_bytes: u64::MAX,
                    tx_bytes: 7,
                },
            ),
        ];
        assert_eq!(
            render("eth0", &samples, 60.002, Some(3)),
            "\
# HELP traffic_bytes Network traffic delta in bytes since the previous scrape
# TYPE traffic_bytes gauge
traffic_bytes{direction=\"rx\",interface=\"eth0\",ip=\"10.0.0.15\"} 410294
traffic_bytes{direction=\"tx\",interface=\"eth0\",ip=\"10.0.0.15\"} 0
traffic_bytes{direction=\"rx\",interface=\"eth0\",ip=\"2001:db8::15\"} 18446744073709551615
traffic_bytes{direction=\"tx\",interface=\"eth0\",ip=\"2001:db8::15\"} 7
# HELP traffic_map_full_packets_total Packets not counted because the kernel traffic map was full
# TYPE traffic_map_full_packets_total counter
traffic_map_full_packets_total 3
# HELP traffic_window_seconds Seconds covered by the traffic_bytes samples of this scrape
# TYPE traffic_window_seconds gauge
traffic_window_seconds{interface=\"eth0\"} 60.002
"
        );
    }

    #[test]
    fn omits_what_is_not_known() {
        let text = render("eth0", &[], 1.0, None);
        assert!(!text.contains("traffic_bytes{"));
        assert!(!text.contains("traffic_map_full"));
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
