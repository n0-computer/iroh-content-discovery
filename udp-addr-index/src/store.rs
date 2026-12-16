//! In-memory store mapping a `SocketAddrV4` to opaque bytes.

use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddrV4},
};

use crate::Limits;

/// Rejection of a local put.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PutError {
    /// The opaque value exceeds the server's configured limit.
    TooLarge,
    /// The server reached its entry limit and holds nothing it can evict.
    Full,
}

impl std::fmt::Display for PutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "value is too large"),
            Self::Full => write!(f, "address index is full"),
        }
    }
}

impl std::error::Error for PutError {}

#[derive(Debug)]
struct Entry {
    value: Vec<u8>,
    expires_at: u64,
}

/// In-memory address-index state.
#[derive(Debug, Default)]
pub struct Store {
    entries: HashMap<SocketAddrV4, Entry>,
    expirations: BTreeSet<(u64, SocketAddrV4)>,
    /// Ports with an entry, per address.
    ///
    /// Capping them stops one host from claiming the whole store by publishing
    /// from many source ports.
    per_ip: HashMap<Ipv4Addr, Vec<u16>>,
}

impl Store {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of retained entries, including entries pending collection.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the store contains no retained entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or replaces one value, using server receipt time for expiry.
    pub fn put(
        &mut self,
        addr: SocketAddrV4,
        value: Vec<u8>,
        now: u64,
        limits: &Limits,
    ) -> Result<(), PutError> {
        self.gc(now);
        if value.len() > limits.max_value_len || value.len() > udp_addr_index_proto::MAX_VALUE_LEN {
            return Err(PutError::TooLarge);
        }
        let fresh = !self.entries.contains_key(&addr);
        if fresh {
            // A host at its quota loses its own entry nearest to expiry, as a
            // full store does: refusing would lock out every new socket of
            // that host (a restarted publisher, another device behind the
            // same NAT) for a whole TTL, while sockets that are gone keep
            // their entries. A host can still only displace its own entries.
            // The quota is small, so a scan of the host's ports is cheap.
            if let Some(held) = self.per_ip.get(addr.ip())
                && held.len() >= limits.max_entries_per_ip
                && let Some((_, port)) = held
                    .iter()
                    .filter_map(|&port| {
                        let entry = self.entries.get(&SocketAddrV4::new(*addr.ip(), port))?;
                        Some((entry.expires_at, port))
                    })
                    .min()
            {
                self.remove_entry(SocketAddrV4::new(*addr.ip(), port));
            }
            // Evicting the entry nearest to expiry keeps the store useful under
            // pressure, where refusing new publishers would freeze it for a TTL.
            if self.entries.len() >= limits.max_entries {
                let Some(&(_, oldest)) = self.expirations.first() else {
                    return Err(PutError::Full);
                };
                self.remove_entry(oldest);
            }
        }
        let expires_at = now.saturating_add(limits.value_ttl_secs);
        match self.entries.insert(addr, Entry { value, expires_at }) {
            Some(previous) => {
                self.expirations.remove(&(previous.expires_at, addr));
            }
            None => self.per_ip.entry(*addr.ip()).or_default().push(addr.port()),
        }
        self.expirations.insert((expires_at, addr));
        Ok(())
    }

    /// Clones the live value stored under `addr`.
    pub fn get(&mut self, addr: SocketAddrV4, now: u64) -> Option<Vec<u8>> {
        self.gc(now);
        self.entries.get(&addr).map(|entry| entry.value.clone())
    }

    /// Removes expired entries in expiry order without scanning live entries.
    pub fn gc(&mut self, now: u64) {
        while let Some(&(expires_at, addr)) = self.expirations.first() {
            if expires_at > now {
                break;
            }
            self.expirations.pop_first();
            self.remove_entry(addr);
        }
    }

    /// Drops one entry with its expiry and its place in the per-address quota.
    fn remove_entry(&mut self, addr: SocketAddrV4) {
        let Some(entry) = self.entries.remove(&addr) else {
            return;
        };
        self.expirations.remove(&(entry.expires_at, addr));
        if let Some(held) = self.per_ip.get_mut(addr.ip()) {
            held.retain(|&port| port != addr.port());
            if held.is_empty() {
                self.per_ip.remove(addr.ip());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_and_expire() {
        let limits = Limits {
            value_ttl_secs: 10,
            ..Limits::for_tests()
        };
        let addr = "203.0.113.9:6881".parse().unwrap();
        let mut store = Store::new();
        store.put(addr, b"a".to_vec(), 10, &limits).unwrap();
        store.put(addr, b"b".to_vec(), 11, &limits).unwrap();
        assert_eq!(store.get(addr, 20).unwrap(), b"b");
        assert!(store.get(addr, 21).is_none());
    }

    #[test]
    fn caps_value_size() {
        let limits = Limits {
            max_value_len: 1,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let addr = "203.0.113.9:1".parse().unwrap();
        assert_eq!(
            store.put(addr, vec![0, 1], 0, &limits),
            Err(PutError::TooLarge)
        );
        store.put(addr, vec![0], 0, &limits).unwrap();
    }

    #[test]
    fn a_full_store_evicts_the_nearest_expiry() {
        let limits = Limits {
            max_entries: 1,
            value_ttl_secs: 10,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let a = "203.0.113.9:1".parse().unwrap();
        let b = "203.0.113.9:2".parse().unwrap();
        store.put(a, vec![0], 0, &limits).unwrap();
        // Refusing here would freeze the store for a whole TTL.
        store.put(b, vec![1], 1, &limits).unwrap();
        assert_eq!(store.get(a, 1), None);
        assert_eq!(store.get(b, 1), Some(vec![1]));
        assert_eq!(store.len(), 1);
        assert_eq!(store.expirations.len(), 1);
    }

    #[test]
    fn caps_entries_per_address() {
        let limits = Limits {
            max_entries_per_ip: 1,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let one = "203.0.113.9:1".parse().unwrap();
        let two = "203.0.113.9:2".parse().unwrap();
        let other_host = "203.0.113.10:1".parse().unwrap();
        store.put(one, vec![0], 0, &limits).unwrap();
        // Refreshing an address it already holds stays within the quota.
        store.put(one, vec![1], 1, &limits).unwrap();
        assert_eq!(store.get(one, 1), Some(vec![1]));
        // Another host has its own quota.
        store.put(other_host, vec![0], 1, &limits).unwrap();
        // A new socket of a host at its quota displaces that host's entry
        // nearest to expiry, never another host's.
        store.put(two, vec![2], 2, &limits).unwrap();
        assert_eq!(store.get(one, 2), None);
        assert_eq!(store.get(two, 2), Some(vec![2]));
        assert_eq!(store.get(other_host, 2), Some(vec![0]));
        assert_eq!(store.len(), 2);
        assert_eq!(store.expirations.len(), 2);
        assert_eq!(store.per_ip.values().map(Vec::len).sum::<usize>(), 2);
    }

    #[test]
    fn a_host_at_its_quota_in_a_full_store_displaces_its_own_entry() {
        let limits = Limits {
            max_entries: 2,
            max_entries_per_ip: 1,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let other_host = "203.0.113.10:1".parse().unwrap();
        let one = "203.0.113.9:1".parse().unwrap();
        let two = "203.0.113.9:2".parse().unwrap();
        store.put(other_host, vec![0], 0, &limits).unwrap();
        store.put(one, vec![1], 1, &limits).unwrap();
        store.put(two, vec![2], 2, &limits).unwrap();
        assert_eq!(store.get(other_host, 2), Some(vec![0]));
        assert_eq!(store.get(one, 2), None);
        assert_eq!(store.get(two, 2), Some(vec![2]));
        assert_eq!(store.len(), 2);
        assert_eq!(store.expirations.len(), 2);
        assert_eq!(store.per_ip.values().map(Vec::len).sum::<usize>(), 2);
    }

    #[test]
    fn a_quota_of_zero_counts_as_one() {
        let limits = Limits {
            max_entries_per_ip: 0,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let one = "203.0.113.9:1".parse().unwrap();
        let two = "203.0.113.9:2".parse().unwrap();
        store.put(one, vec![1], 0, &limits).unwrap();
        store.put(two, vec![2], 1, &limits).unwrap();
        assert_eq!(store.get(one, 1), None);
        assert_eq!(store.get(two, 1), Some(vec![2]));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_host_at_its_quota_keeps_its_freshest_entries() {
        let limits = Limits {
            max_entries_per_ip: 2,
            value_ttl_secs: 10,
            ..Limits::for_tests()
        };
        let mut store = Store::new();
        let [a, b, c]: [SocketAddrV4; 3] =
            ["203.0.113.9:1", "203.0.113.9:2", "203.0.113.9:3"].map(|s| s.parse().unwrap());
        store.put(a, vec![0], 0, &limits).unwrap();
        store.put(b, vec![0], 1, &limits).unwrap();
        // `a` is refreshed, so `b` is now nearest to expiry.
        store.put(a, vec![1], 2, &limits).unwrap();
        store.put(c, vec![0], 3, &limits).unwrap();
        assert_eq!(store.get(a, 3), Some(vec![1]));
        assert_eq!(store.get(b, 3), None);
        assert_eq!(store.get(c, 3), Some(vec![0]));
        assert_eq!(store.per_ip.values().map(Vec::len).sum::<usize>(), 2);
        // Expiry returns the quota.
        store.gc(u64::MAX);
        assert!(store.is_empty());
        assert!(store.per_ip.is_empty());
    }

    #[test]
    fn refresh_keeps_one_expiration_and_reclaims_capacity() {
        let limits = Limits {
            value_ttl_secs: 10,
            max_entries: 2,
            ..Limits::for_tests()
        };
        let a = "203.0.113.9:1".parse().unwrap();
        let b = "203.0.113.9:2".parse().unwrap();
        let c = "203.0.113.9:3".parse().unwrap();
        let mut store = Store::new();
        store.put(a, vec![1], 0, &limits).unwrap();
        store.put(b, vec![2], 0, &limits).unwrap();
        for now in 1..10 {
            store.put(a, vec![3], now, &limits).unwrap();
            assert_eq!(store.expirations.len(), 2);
        }
        // The original deadline removes b, but not the refreshed a.
        store.put(c, vec![4], 10, &limits).unwrap();
        assert_eq!(store.get(a, 10), Some(vec![3]));
        assert_eq!(store.get(b, 10), None);
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(a, 19), None);
        assert_eq!(store.get(c, 19), Some(vec![4]));
        store.gc(20);
        assert!(store.is_empty());
        assert!(store.expirations.is_empty());
    }

    #[test]
    fn expiration_order_does_not_require_monotonic_deadlines() {
        let mut limits = Limits {
            value_ttl_secs: 100,
            ..Limits::for_tests()
        };
        let a = "203.0.113.9:1".parse().unwrap();
        let b = "203.0.113.9:2".parse().unwrap();
        let mut store = Store::new();
        store.put(a, vec![1], 0, &limits).unwrap();
        limits.value_ttl_secs = 5;
        store.put(b, vec![2], 1, &limits).unwrap();
        assert_eq!(store.get(b, 6), None);
        assert_eq!(store.get(a, 6), Some(vec![1]));
        assert_eq!(store.expirations.len(), 1);
    }
}
