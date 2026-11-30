//! The state of a cache in memory.
//!
//! Every change happens under one lock and without an await, so a dropped
//! future cannot leave the state half changed.

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iroh_blobs::{Hash, HashAndFormat, store::ProtectOutcome};

use crate::{GroupUsage, Stats, Usage};

/// Group id of an entry that no use named a group for.
pub(crate) const NO_GROUP: u32 = 0;
/// Number of evicted hashes kept to count refetches.
///
/// 4096 hashes take 128 KiB plus the index.
const EVICTED_RING: usize = 4096;

/// A blob in the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Last use, in milliseconds since the Unix epoch.
    pub(crate) last_used_ms: u64,
    /// Number of uses, up to 255.
    pub(crate) uses: u8,
    /// Group of the last use that named one, or [`NO_GROUP`].
    pub(crate) group: u32,
    /// Bytes that evicting the entry frees, as the last pass measured them.
    pub(crate) bytes: u64,
    /// Bytes the blob takes in the store's database, if it is stored there.
    ///
    /// Known only for complete blobs, which do not change.
    pub(crate) inline: Option<u64>,
}

impl Entry {
    /// Returns an entry first used at `last_used_ms`.
    pub(crate) fn new(last_used_ms: u64) -> Self {
        Self {
            last_used_ms,
            uses: 1,
            group: NO_GROUP,
            bytes: 0,
            inline: None,
        }
    }
}

/// Group names, interned to small ids.
#[derive(Debug, Default)]
pub(crate) struct Groups {
    ids: HashMap<String, u32>,
    names: HashMap<u32, String>,
    /// The largest id in use, or [`NO_GROUP`].
    last: u32,
}

impl Groups {
    /// Adds a group read from disk.
    pub(crate) fn insert(&mut self, id: u32, name: String) {
        self.last = self.last.max(id);
        self.ids.insert(name.clone(), id);
        self.names.insert(id, name);
    }

    /// Returns the name of group `id`.
    pub(crate) fn name(&self, id: u32) -> Option<&str> {
        self.names.get(&id).map(String::as_str)
    }

    /// Returns the id of `name`, and whether it is new.
    ///
    /// Returns `None` once every id is taken. Ids are not reused until
    /// [`Self::clear`], so that a removed group's entries do not move to
    /// another group.
    fn intern(&mut self, name: &str) -> Option<(u32, bool)> {
        if let Some(id) = self.ids.get(name) {
            return Some((*id, false));
        }
        let id = self.last.checked_add(1)?;
        self.insert(id, name.to_owned());
        Some((id, true))
    }

    /// Removes group `name`, and returns its id.
    fn remove(&mut self, name: &str) -> Option<u32> {
        let id = self.ids.remove(name)?;
        self.names.remove(&id);
        Some(id)
    }

    /// Removes the groups whose id is not in `used`, and returns their ids.
    fn retain(&mut self, used: &HashSet<u32>) -> Vec<u32> {
        let unused: Vec<u32> = self
            .names
            .keys()
            .filter(|id| !used.contains(id))
            .copied()
            .collect();
        for id in &unused {
            if let Some(name) = self.names.remove(id) {
                self.ids.remove(&name);
            }
        }
        unused
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// What the store's named tags keep, as a pass last measured it.
#[derive(Debug, Default)]
pub(crate) struct Tagged {
    /// The content the tags name.
    pub(crate) roots: HashSet<HashAndFormat>,
    /// Every tagged blob, with its size if it is complete.
    ///
    /// These are the roots and the children of hash sequence roots.
    pub(crate) hashes: HashMap<Hash, Option<u64>>,
    /// Whether every tagged blob was complete, so that the set cannot grow.
    pub(crate) complete: bool,
    /// When the tags were measured, or `None` before the first time.
    pub(crate) measured_at: Option<Instant>,
}

/// A blob that eviction released, and garbage collection has not deleted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reclaim {
    /// Bytes deleting it frees.
    pub(crate) bytes: u64,
    /// Garbage collection runs that started their sweep since the release.
    ///
    /// The first of them keeps the blob, see [`State::protect`].
    pub(crate) gc_runs: u8,
}

/// The hashes of the last [`EVICTED_RING`] evicted blobs.
///
/// A use of one of them is a refetch: the blob was evicted too early. This is
/// the ghost queue of S3-FIFO, used only for counting.
#[derive(Debug, Default)]
pub(crate) struct Evicted {
    /// Evictions in order, each with its sequence number.
    order: VecDeque<(u64, Hash)>,
    /// The sequence number of the last eviction of each hash in `order`.
    ///
    /// A hash that was used again is not here, even while `order` still
    /// lists it.
    last: HashMap<Hash, u64>,
    next: u64,
}

impl Evicted {
    /// Adds `hash`, and drops the oldest eviction if the ring is full.
    fn push(&mut self, hash: Hash) {
        if self.order.len() == EVICTED_RING
            && let Some((seq, old)) = self.order.pop_front()
            && self.last.get(&old) == Some(&seq)
        {
            self.last.remove(&old);
        }
        self.order.push_back((self.next, hash));
        self.last.insert(hash, self.next);
        self.next += 1;
    }

    /// Removes `hash`, and returns whether it was there.
    fn take(&mut self, hash: &Hash) -> bool {
        self.last.remove(hash).is_some()
    }
}

/// An entry that eviction may remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Candidate {
    pub(crate) last_used_ms: u64,
    pub(crate) hash: Hash,
    pub(crate) bytes: u64,
}

/// The entries that eviction may remove, in two segments.
///
/// An entry used once is on probation. A second use moves it to the main
/// segment. This is the segmented LRU of SLRU, 2Q and S3-FIFO: content that
/// is used once, such as a single visit to a large site, does not push out
/// content that is used again.
#[derive(Debug, Default)]
pub(crate) struct Candidates {
    pub(crate) probation: Vec<Candidate>,
    pub(crate) main: Vec<Candidate>,
}

impl Candidates {
    /// Returns the candidates in the order eviction removes them.
    ///
    /// While the entries on probation take more than `allowance` bytes, the
    /// least recently used of them go first. The main segment follows, least
    /// recently used first, and then the rest of probation. This sorts, so
    /// call it without the state lock.
    pub(crate) fn into_order(self, allowance: u64) -> Vec<Candidate> {
        let Self {
            mut probation,
            mut main,
        } = self;
        probation.sort_unstable();
        main.sort_unstable();
        let mut probation_bytes: u64 = probation.iter().map(|candidate| candidate.bytes).sum();
        let mut first = 0;
        for candidate in &probation {
            if probation_bytes <= allowance {
                break;
            }
            probation_bytes -= candidate.bytes;
            first += 1;
        }
        let rest = probation.split_off(first);
        probation.extend(main);
        probation.extend(rest);
        probation
    }
}

/// Changes not yet written to the state database.
#[derive(Debug, Default)]
pub(crate) struct Changes {
    pub(crate) entries: HashSet<Hash>,
    pub(crate) groups: HashSet<u32>,
    /// Whether every entry and group was removed before the changes above.
    pub(crate) cleared: bool,
}

/// One write to the state database.
#[derive(Debug, Default)]
pub(crate) struct Batch {
    pub(crate) cleared: bool,
    /// Entries to write, or to remove if `None`.
    pub(crate) entries: Vec<(Hash, Option<Entry>)>,
    /// Groups to write, or to remove if `None`.
    pub(crate) groups: Vec<(u32, Option<String>)>,
}

impl Batch {
    pub(crate) fn is_empty(&self) -> bool {
        !self.cleared && self.entries.is_empty() && self.groups.is_empty()
    }
}

/// The state of a cache, behind one lock.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// Whether the entries are loaded, so that garbage collection may run.
    pub(crate) loaded: bool,
    pub(crate) entries: HashMap<Hash, Entry>,
    pub(crate) groups: Groups,
    /// Number of temp protections per blob.
    pub(crate) temp_protected: HashMap<Hash, usize>,
    pub(crate) tagged: Tagged,
    pub(crate) reclaiming: HashMap<Hash, Reclaim>,
    pub(crate) changes: Changes,
    /// The time of the last use, which every use moves forward.
    clock_ms: u64,
    /// The state after the last pass, kept up to date by removals.
    pub(crate) usage: Usage,
    /// When garbage collection last started a sweep.
    pub(crate) last_gc: Option<Instant>,
    /// Counters since the cache was loaded.
    pub(crate) stats: Stats,
    pub(crate) evicted: Evicted,
}

impl State {
    /// Takes the entries and groups read from disk.
    ///
    /// `changed` lists the entries that are not on disk yet.
    pub(crate) fn load(
        &mut self,
        entries: HashMap<Hash, Entry>,
        groups: Vec<(u32, String)>,
        changed: impl IntoIterator<Item = Hash>,
    ) {
        self.clock_ms = entries
            .values()
            .map(|entry| entry.last_used_ms)
            .max()
            .unwrap_or(0);
        self.entries = entries;
        for (id, name) in groups {
            self.groups.insert(id, name);
        }
        self.changes.entries.extend(changed);
        self.loaded = true;
    }

    /// Records a use of `hash` under `group`, adding an entry if there is none.
    pub(crate) fn touch(&mut self, hash: Hash, group: Option<&str>) {
        // Strictly increasing, so that uses keep their order even within one
        // millisecond or when the clock steps back. Wall clock time, since
        // the order has to survive restarts.
        self.clock_ms = now_ms().max(self.clock_ms + 1);
        let group = group.and_then(|name| {
            let (id, new) = self.groups.intern(name)?;
            if new {
                self.changes.groups.insert(id);
            }
            Some(id)
        });
        match self.entries.entry(hash) {
            hash_map::Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                entry.last_used_ms = self.clock_ms;
                entry.uses = entry.uses.saturating_add(1);
                if let Some(group) = group {
                    entry.group = group;
                }
            }
            hash_map::Entry::Vacant(vacant) => {
                let mut entry = Entry::new(self.clock_ms);
                entry.group = group.unwrap_or(NO_GROUP);
                vacant.insert(entry);
                self.usage.entries += 1;
                if self.evicted.take(&hash) {
                    self.stats.refetched += 1;
                }
                // Back in the cache, so garbage collection keeps it.
                if let Some(reclaim) = self.reclaiming.remove(&hash) {
                    self.usage.reclaiming = self.usage.reclaiming.saturating_sub(reclaim.bytes);
                }
            }
        }
        self.changes.entries.insert(hash);
    }

    /// Counts a new temp protection of `hash`.
    pub(crate) fn add_temp_protection(&mut self, hash: Hash) {
        *self.temp_protected.entry(hash).or_default() += 1;
    }

    /// Counts a temp protection of `hash` as gone.
    pub(crate) fn remove_temp_protection(&mut self, hash: Hash) {
        if let hash_map::Entry::Occupied(mut count) = self.temp_protected.entry(hash) {
            *count.get_mut() -= 1;
            if *count.get() == 0 {
                count.remove();
            }
        }
    }

    /// Returns whether eviction leaves `hash` alone: tagged or temp-protected.
    pub(crate) fn is_protected(&self, hash: &Hash) -> bool {
        self.tagged.hashes.contains_key(hash) || self.temp_protected.contains_key(hash)
    }

    /// Removes the entry of `hash`, and returns it.
    ///
    /// Unless something else holds the blob, it then waits for garbage
    /// collection, and counts as reclaiming.
    pub(crate) fn remove(&mut self, hash: Hash) -> Option<Entry> {
        let entry = self.entries.remove(&hash)?;
        self.changes.entries.insert(hash);
        self.usage.entries = self.usage.entries.saturating_sub(1);
        if !self.is_protected(&hash) {
            self.usage.cached = self.usage.cached.saturating_sub(entry.bytes);
            self.usage.reclaiming += entry.bytes;
            self.reclaiming.insert(
                hash,
                Reclaim {
                    bytes: entry.bytes,
                    gc_runs: 0,
                },
            );
        }
        Some(entry)
    }

    /// Removes the entry of `hash` to free space, and counts the eviction.
    ///
    /// Returns the bytes the entry counted.
    pub(crate) fn evict(&mut self, hash: Hash) -> Option<u64> {
        let entry = self.remove(hash)?;
        self.stats.evicted += 1;
        self.stats.evicted_bytes += entry.bytes;
        self.evicted.push(hash);
        Some(entry.bytes)
    }

    /// Returns the entries that eviction may remove: not tagged or temp-protected.
    pub(crate) fn candidates(&self) -> Candidates {
        let mut candidates = Candidates::default();
        for (hash, entry) in &self.entries {
            if self.is_protected(hash) {
                continue;
            }
            let candidate = Candidate {
                last_used_ms: entry.last_used_ms,
                hash: *hash,
                bytes: entry.bytes,
            };
            if entry.uses > 1 {
                candidates.main.push(candidate);
            } else {
                candidates.probation.push(candidate);
            }
        }
        candidates
    }

    /// Removes the groups that no entry is in anymore.
    ///
    /// Group names are a browsing history, so they do not stay longer than
    /// their entries.
    pub(crate) fn drop_unused_groups(&mut self) {
        let used: HashSet<u32> = self.entries.values().map(|entry| entry.group).collect();
        let unused = self.groups.retain(&used);
        self.changes.groups.extend(unused);
    }

    /// Returns every group with its entries, bytes, and last use.
    pub(crate) fn group_usages(&self) -> Vec<GroupUsage> {
        let mut usages: HashMap<u32, GroupUsage> = HashMap::new();
        for entry in self.entries.values() {
            let Some(name) = self.groups.name(entry.group) else {
                continue;
            };
            let last_used = UNIX_EPOCH + Duration::from_millis(entry.last_used_ms);
            let usage = usages.entry(entry.group).or_insert_with(|| GroupUsage {
                name: name.to_owned(),
                entries: 0,
                bytes: 0,
                last_used,
            });
            usage.entries += 1;
            usage.bytes += entry.bytes;
            usage.last_used = usage.last_used.max(last_used);
        }
        let mut usages: Vec<GroupUsage> = usages.into_values().collect();
        usages.sort_unstable_by(|a, b| b.last_used.cmp(&a.last_used).then(a.name.cmp(&b.name)));
        usages
    }

    /// Removes the entries whose last use was in group `name`, and the group.
    ///
    /// Returns the bytes the removed entries counted as cached.
    pub(crate) fn forget(&mut self, name: &str) -> u64 {
        let Some(id) = self.groups.remove(name) else {
            return 0;
        };
        self.changes.groups.insert(id);
        let hashes: Vec<Hash> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.group == id)
            .map(|(hash, _)| *hash)
            .collect();
        let mut bytes = 0;
        for hash in hashes {
            if let Some(entry) = self.remove(hash)
                && !self.is_protected(&hash)
            {
                bytes += entry.bytes;
            }
        }
        bytes
    }

    /// Removes every entry and group.
    pub(crate) fn clear(&mut self) {
        let hashes: Vec<Hash> = self.entries.keys().copied().collect();
        for hash in hashes {
            self.remove(hash);
        }
        self.groups.clear();
        // Hashes of evicted content are a browsing history too.
        self.evicted = Evicted::default();
        self.changes = Changes {
            cleared: true,
            ..Changes::default()
        };
        self.usage.cached = 0;
    }

    /// Adds what the cache holds to the live set of a garbage collection run.
    ///
    /// This is the store's protect callback. It runs after the mark phase,
    /// right before the sweep, so it also tells the cache that a sweep starts.
    ///
    /// A blob that left the cache since the last run is kept for this run
    /// too. The mark phase may have listed the tags before a tag was set on
    /// the blob, and the entry was the only thing that kept it then. The
    /// next run lists the tags after the removal, so it sees such a tag.
    pub(crate) fn protect(&mut self, live: &mut HashSet<Hash>) -> ProtectOutcome {
        if !self.loaded {
            // Without the entries, the sweep would delete the whole cache.
            return ProtectOutcome::Abort;
        }
        live.extend(self.entries.keys());
        live.extend(self.temp_protected.keys());
        for (hash, reclaim) in &mut self.reclaiming {
            if reclaim.gc_runs == 0 {
                live.insert(*hash);
            }
            reclaim.gc_runs = reclaim.gc_runs.saturating_add(1);
        }
        self.last_gc = Some(Instant::now());
        ProtectOutcome::Continue
    }

    /// Takes the changes since the last write.
    pub(crate) fn take_changes(&mut self) -> Batch {
        let changes = std::mem::take(&mut self.changes);
        Batch {
            cleared: changes.cleared,
            entries: changes
                .entries
                .into_iter()
                .map(|hash| (hash, self.entries.get(&hash).copied()))
                .collect(),
            groups: changes
                .groups
                .into_iter()
                .map(|id| (id, self.groups.name(id).map(str::to_owned)))
                .collect(),
        }
    }

    /// Marks the changes of a batch that could not be written as not written.
    ///
    /// The next write takes their values from the state as it is then.
    pub(crate) fn restore_changes(&mut self, batch: Batch) {
        self.changes.cleared |= batch.cleared;
        self.changes
            .entries
            .extend(batch.entries.into_iter().map(|(hash, _)| hash));
        self.changes
            .groups
            .extend(batch.groups.into_iter().map(|(id, _)| id));
    }
}

/// Returns the time in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: u8) -> Hash {
        Hash::new([seed])
    }

    fn loaded() -> State {
        let mut state = State::default();
        state.load(HashMap::new(), Vec::new(), []);
        state
    }

    #[test]
    fn uses_keep_their_order_within_one_millisecond() {
        let mut state = loaded();
        for seed in 0..100 {
            state.touch(hash(seed), None);
        }
        let mut order: Vec<(u64, u8)> = (0..100)
            .map(|seed| (state.entries[&hash(seed)].last_used_ms, seed))
            .collect();
        order.sort_unstable();
        let seeds: Vec<u8> = order.into_iter().map(|(_, seed)| seed).collect();
        assert_eq!(seeds, (0..100).collect::<Vec<u8>>());
    }

    #[test]
    fn gc_is_aborted_before_the_entries_are_loaded() {
        let mut state = State::default();
        state.temp_protected.insert(hash(1), 1);
        let mut live = HashSet::new();
        assert!(matches!(state.protect(&mut live), ProtectOutcome::Abort));
    }

    #[test]
    fn gc_protects_entries_and_temp_protections() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.add_temp_protection(hash(2));
        let mut live = HashSet::new();
        assert!(matches!(state.protect(&mut live), ProtectOutcome::Continue));
        assert_eq!(live, HashSet::from([hash(1), hash(2)]));
        state.remove_temp_protection(hash(2));
        let mut live = HashSet::new();
        state.protect(&mut live);
        assert_eq!(live, HashSet::from([hash(1)]));
    }

    #[test]
    fn a_removed_entry_is_kept_through_the_next_gc_run() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.remove(hash(1));
        let mut live = HashSet::new();
        state.protect(&mut live);
        assert_eq!(live, HashSet::from([hash(1)]));
        let mut live = HashSet::new();
        state.protect(&mut live);
        assert!(live.is_empty());
    }

    #[test]
    fn a_removed_entry_is_reclaiming_until_used_again() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.entries.get_mut(&hash(1)).unwrap().bytes = 100;
        state.usage.cached = 100;
        state.remove(hash(1));
        assert_eq!(state.usage.reclaiming, 100);
        assert_eq!(state.usage.cached, 0);
        state.touch(hash(1), None);
        assert_eq!(state.usage.reclaiming, 0);
        assert!(state.reclaiming.is_empty());
    }

    #[test]
    fn a_protected_entry_is_not_reclaiming_when_removed() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.add_temp_protection(hash(1));
        state.remove(hash(1));
        assert!(state.reclaiming.is_empty());
    }

    #[test]
    fn groups_are_interned_once() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(3), Some("b"));
        state.touch(hash(3), None);
        let a = state.entries[&hash(1)].group;
        assert_ne!(a, NO_GROUP);
        assert_eq!(state.entries[&hash(2)].group, a);
        let b = state.entries[&hash(3)].group;
        assert_ne!(b, a);
        assert_eq!(state.groups.name(b), Some("b"));
        let batch = state.take_changes();
        assert_eq!(batch.groups.len(), 2);
        assert_eq!(batch.entries.len(), 3);
    }

    #[test]
    fn forget_removes_the_entries_last_used_in_a_group() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(2), Some("b"));
        state.touch(hash(3), None);
        state.forget("a");
        assert_eq!(state.entries.len(), 2);
        assert!(!state.entries.contains_key(&hash(1)));
        assert_eq!(state.forget("a"), 0);
        let batch = state.take_changes();
        assert!(batch.groups.contains(&(1, None)));
    }

    #[test]
    fn failed_writes_are_written_again() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        let batch = state.take_changes();
        assert!(state.take_changes().is_empty());
        state.restore_changes(batch);
        let batch = state.take_changes();
        assert_eq!(batch.entries.len(), 1);
        assert_eq!(batch.groups.len(), 1);
    }

    #[test]
    fn clear_removes_entries_and_groups() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        state.clear();
        assert!(state.entries.is_empty());
        assert_eq!(state.groups.name(1), None);
        let batch = state.take_changes();
        assert!(batch.cleared);
        assert!(batch.entries.is_empty());
        assert!(state.reclaiming.contains_key(&hash(1)));
    }

    fn candidate(last_used_ms: u64, bytes: u64) -> Candidate {
        Candidate {
            last_used_ms,
            hash: hash(u8::try_from(last_used_ms).unwrap()),
            bytes,
        }
    }

    fn times(order: &[Candidate]) -> Vec<u64> {
        order
            .iter()
            .map(|candidate| candidate.last_used_ms)
            .collect()
    }

    #[test]
    fn probation_goes_first_while_above_its_allowance() {
        let candidates = Candidates {
            probation: vec![candidate(5, 10), candidate(2, 10), candidate(8, 10)],
            main: vec![candidate(4, 10), candidate(1, 10)],
        };
        // 30 bytes on probation, 15 allowed: two go first.
        let order = candidates.into_order(15);
        assert_eq!(times(&order), vec![2, 5, 1, 4, 8]);
    }

    #[test]
    fn probation_within_its_allowance_goes_after_the_main_segment() {
        let candidates = Candidates {
            probation: vec![candidate(3, 10)],
            main: vec![candidate(4, 10), candidate(1, 10)],
        };
        let order = candidates.into_order(10);
        assert_eq!(times(&order), vec![1, 4, 3]);
    }

    #[test]
    fn a_second_use_leaves_probation() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.touch(hash(2), None);
        state.touch(hash(2), None);
        let candidates = state.candidates();
        assert_eq!(candidates.probation.len(), 1);
        assert_eq!(candidates.probation[0].hash, hash(1));
        assert_eq!(candidates.main.len(), 1);
        assert_eq!(candidates.main[0].hash, hash(2));
    }

    #[test]
    fn protected_entries_are_no_candidates() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.add_temp_protection(hash(1));
        let candidates = state.candidates();
        assert!(candidates.probation.is_empty() && candidates.main.is_empty());
    }

    #[test]
    fn a_use_after_eviction_is_a_refetch() {
        let mut state = loaded();
        state.touch(hash(1), None);
        state.entries.get_mut(&hash(1)).unwrap().bytes = 100;
        assert_eq!(state.evict(hash(1)), Some(100));
        assert_eq!(state.stats.evicted, 1);
        assert_eq!(state.stats.evicted_bytes, 100);
        state.touch(hash(1), None);
        state.touch(hash(1), None);
        assert_eq!(state.stats.refetched, 1);
    }

    #[test]
    fn the_evicted_ring_forgets_the_oldest() {
        let mut evicted = Evicted::default();
        let first = Hash::new(b"first");
        evicted.push(first);
        for index in 0..EVICTED_RING {
            evicted.push(Hash::new(index.to_le_bytes()));
        }
        assert!(!evicted.take(&first));
        assert!(evicted.take(&Hash::new(0usize.to_le_bytes())));
        assert_eq!(evicted.last.len(), EVICTED_RING - 1);
    }

    #[test]
    fn an_eviction_again_is_counted_again() {
        let mut evicted = Evicted::default();
        let again = Hash::new(b"again");
        evicted.push(again);
        assert!(evicted.take(&again));
        evicted.push(again);
        // The first push leaves the ring, and must not remove the second.
        for index in 0..EVICTED_RING - 1 {
            evicted.push(Hash::new(index.to_le_bytes()));
        }
        assert!(evicted.take(&again));
    }

    #[test]
    fn groups_without_entries_are_dropped() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("b"));
        state.take_changes();
        state.remove(hash(1));
        state.drop_unused_groups();
        let names: Vec<String> = state
            .group_usages()
            .into_iter()
            .map(|usage| usage.name)
            .collect();
        assert_eq!(names, vec!["b".to_owned()]);
        let batch = state.take_changes();
        assert!(batch.groups.contains(&(1, None)));
    }

    #[test]
    fn group_usages_sum_their_entries() {
        let mut state = loaded();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(3), Some("b"));
        state.touch(hash(4), None);
        for (seed, bytes) in [(1, 10), (2, 20), (3, 5), (4, 7)] {
            state.entries.get_mut(&hash(seed)).unwrap().bytes = bytes;
        }
        let usages = state.group_usages();
        // Most recently used first.
        assert_eq!(usages.len(), 2);
        assert_eq!(usages[0].name, "b");
        assert_eq!((usages[0].entries, usages[0].bytes), (1, 5));
        assert_eq!(usages[1].name, "a");
        assert_eq!((usages[1].entries, usages[1].bytes), (2, 30));
        let last = state.entries[&hash(2)].last_used_ms;
        assert_eq!(
            usages[1].last_used,
            UNIX_EPOCH + Duration::from_millis(last)
        );
    }
}
