//! Turns cumulative kernel totals into per-scrape deltas.

use std::collections::HashMap;

use rsmontraff_common::{Addr, Stats};

/// An IP with no traffic for this many scrapes is removed from the kernel map.
const IDLE_SCRAPES: u32 = 10;

#[derive(Default)]
struct State {
    total: Stats,
    idle: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// Bytes counted since the previous scrape.
    Traffic(Stats),
    /// No traffic since the previous scrape.
    Idle,
    /// No traffic for a long time: the entry should be removed.
    Stale,
}

#[derive(Default)]
pub struct Deltas {
    seen: HashMap<Addr, State>,
}

impl Deltas {
    /// Records the current total of an IP and returns what changed.
    pub fn update(&mut self, addr: Addr, total: Stats) -> Change {
        let state = self.seen.entry(addr).or_default();
        let delta = Stats {
            rx_bytes: total.rx_bytes.wrapping_sub(state.total.rx_bytes),
            tx_bytes: total.tx_bytes.wrapping_sub(state.total.tx_bytes),
        };
        state.total = total;

        if delta != Stats::default() {
            state.idle = 0;
            return Change::Traffic(delta);
        }
        state.idle += 1;
        if state.idle >= IDLE_SCRAPES {
            Change::Stale
        } else {
            Change::Idle
        }
    }

    /// Forgets an IP whose kernel entry was removed: its total restarts at zero.
    pub fn forget(&mut self, addr: &Addr) {
        self.seen.remove(addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Addr = [1, 2, 3, 4];

    fn stats(rx_bytes: u64, tx_bytes: u64) -> Stats {
        Stats { rx_bytes, tx_bytes }
    }

    #[test]
    fn reports_the_difference_since_the_previous_scrape() {
        let mut d = Deltas::default();
        assert_eq!(d.update(IP, stats(100, 5)), Change::Traffic(stats(100, 5)));
        assert_eq!(d.update(IP, stats(150, 5)), Change::Traffic(stats(50, 0)));
        assert_eq!(d.update(IP, stats(150, 5)), Change::Idle);
        assert_eq!(d.update([0; 4], stats(7, 0)), Change::Traffic(stats(7, 0)));
    }

    #[test]
    fn stale_after_ten_idle_scrapes_in_a_row() {
        let mut d = Deltas::default();
        d.update(IP, stats(1, 0));
        for _ in 0..9 {
            assert_eq!(d.update(IP, stats(1, 0)), Change::Idle);
        }
        // Traffic resets the count.
        assert_eq!(d.update(IP, stats(2, 0)), Change::Traffic(stats(1, 0)));
        for _ in 0..9 {
            assert_eq!(d.update(IP, stats(2, 0)), Change::Idle);
        }
        assert_eq!(d.update(IP, stats(2, 0)), Change::Stale);
        // Still stale if the removal failed.
        assert_eq!(d.update(IP, stats(2, 0)), Change::Stale);

        d.forget(&IP);
        assert_eq!(d.update(IP, stats(3, 0)), Change::Traffic(stats(3, 0)));
    }
}
