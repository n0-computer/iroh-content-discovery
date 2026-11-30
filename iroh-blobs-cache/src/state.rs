//! The state of a cache in memory.
//!
//! Every change happens under one lock and without an await, so a dropped
//! future cannot leave the state half changed. Changes to the membership
//! tags are queued here in the same step, and applied in order afterwards.
//! A dropped future leaves them queued, and the next flush applies them.

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iroh_blobs::{Hash, HashAndFormat, api::Tag};

use crate::{
    GroupUsage, Stats, Usage,
    tags::{self, TagOp},
};

/// Group id of the membership of a blob used without a group.
pub(crate) const NO_GROUP: u32 = 0;
/// Number of evicted hashes kept to count refetches.
///
/// 4096 hashes take 128 KiB plus the index.
const EVICTED_RING: usize = 4096;

/// A group that a blob was used in, and so has a membership tag for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Membership {
    /// The group id, or [`NO_GROUP`].
    pub(crate) group: u32,
    /// Last use in this group, in milliseconds since the Unix epoch.
    pub(crate) last_used_ms: u64,
}

/// A blob in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Last use in any group, in milliseconds since the Unix epoch.
    ///
    /// Zero for an entry that only its tag told the cache about.
    pub(crate) last_used_ms: u64,
    /// Number of uses, up to 255.
    pub(crate) uses: u8,
    /// Bytes that evicting the entry frees, as the last pass measured them.
    pub(crate) bytes: u64,
    /// Size of the blob once it is complete, after which it does not change.
    pub(crate) size: Option<u64>,
    /// The groups of the entry, one per membership tag. Never empty.
    pub(crate) groups: Vec<Membership>,
    /// Whether the last pass found the blob missing from the store.
    ///
    /// A blob can be missing while its first fetch runs, so an entry is
    /// only dropped when two passes in a row find it missing.
    pub(crate) missing: bool,
}

impl Entry {
    /// Returns an entry first used at `last_used_ms` in `group`.
    pub(crate) fn new(last_used_ms: u64, group: u32) -> Self {
        Self {
            last_used_ms,
            uses: 1,
            bytes: 0,
            size: None,
            groups: vec![Membership {
                group,
                last_used_ms,
            }],
            missing: false,
        }
    }

    fn membership(&mut self, group: u32) -> Option<&mut Membership> {
        self.groups
            .iter_mut()
            .find(|membership| membership.group == group)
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
    /// Returns the name of group `id`, or `None` for [`NO_GROUP`].
    pub(crate) fn name(&self, id: u32) -> Option<&str> {
        self.names.get(&id).map(String::as_str)
    }

    /// Returns the id of `name`, if it has one.
    fn id(&self, name: &str) -> Option<u32> {
        self.ids.get(name).copied()
    }

    /// Returns the id of `name`, and gives it one if it has none.
    ///
    /// Returns `None` once every id is taken. Ids are not reused until
    /// [`Self::clear`], so that a removed group's entries do not move to
    /// another group.
    fn intern(&mut self, name: &str) -> Option<u32> {
        if let Some(id) = self.ids.get(name) {
            return Some(*id);
        }
        let id = self.last.checked_add(1)?;
        self.last = id;
        self.ids.insert(name.to_owned(), id);
        self.names.insert(id, name.to_owned());
        Some(id)
    }

    /// Removes group `name`, and returns its id.
    fn remove(&mut self, name: &str) -> Option<u32> {
        let id = self.ids.remove(name)?;
        self.names.remove(&id);
        Some(id)
    }

    /// Removes the groups whose id is not in `used`.
    fn retain(&mut self, used: &HashSet<u32>) {
        self.names.retain(|id, _| used.contains(id));
        self.ids.retain(|_, id| used.contains(id));
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// What the store's named tags keep, as a pass last measured it.
///
/// Membership tags do not count here.
#[derive(Debug, Default)]
pub(crate) struct Tagged {
    /// The content the tags name.
    pub(crate) roots: HashSet<HashAndFormat>,
    /// Every tagged blob, with the bytes it takes and whether it is complete.
    ///
    /// These are the roots and the children of hash sequence roots.
    pub(crate) hashes: HashMap<Hash, (u64, bool)>,
    /// Whether every tagged blob was complete, so that the set cannot grow.
    pub(crate) complete: bool,
    /// Whether the tags were measured at all.
    pub(crate) measured: bool,
}

/// A blob that left the cache, and garbage collection has not deleted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reclaim {
    /// Bytes deleting it frees.
    pub(crate) bytes: u64,
    /// When it left the cache.
    pub(crate) since: Instant,
}

impl Reclaim {
    fn new(bytes: u64) -> Self {
        Self {
            bytes,
            since: Instant::now(),
        }
    }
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

/// The membership tags in the store, by blob.
pub(crate) type Observed = HashMap<Hash, Vec<Option<String>>>;

/// The state of a cache, behind one lock.
#[derive(Debug, Default)]
pub(crate) struct State {
    pub(crate) entries: HashMap<Hash, Entry>,
    pub(crate) groups: Groups,
    /// Number of temp protections per blob.
    pub(crate) temp_protected: HashMap<Hash, usize>,
    pub(crate) tagged: Tagged,
    pub(crate) reclaiming: HashMap<Hash, Reclaim>,
    /// Membership tag changes not applied to the store yet, oldest first.
    ops: VecDeque<TagOp>,
    /// The time of the last use, which every use moves forward.
    clock_ms: u64,
    /// The state after the last pass, kept up to date by removals.
    pub(crate) usage: Usage,
    /// Counters since the cache was loaded.
    pub(crate) stats: Stats,
    evicted: Evicted,
}

impl State {
    /// Records a use of an entry that needs no new membership tag.
    ///
    /// Returns `false`, and changes nothing, if `hash` has no entry or no
    /// membership in `group`, or if tag changes are queued. Then call
    /// [`Self::touch`] and apply the queue: the entry's tag may be one of
    /// them, and a touch returns only once its tag is in the store.
    pub(crate) fn touch_existing(&mut self, hash: Hash, group: Option<&str>) -> bool {
        if !self.ops.is_empty() {
            return false;
        }
        let group = match group {
            Some(name) => match self.groups.id(name) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        let Some(entry) = self.entries.get(&hash) else {
            return false;
        };
        if group.is_some_and(|id| !entry.groups.iter().any(|m| m.group == id)) {
            return false;
        }
        let now = self.tick();
        let entry = self.entries.get_mut(&hash).expect("checked above");
        entry.last_used_ms = now;
        entry.uses = entry.uses.saturating_add(1);
        if let Some(membership) = group.and_then(|id| entry.membership(id)) {
            membership.last_used_ms = now;
        }
        true
    }

    /// Records a use of `hash` in `group`, adding an entry or a membership.
    ///
    /// A new membership queues its tag. A use without a group adds no
    /// membership to an entry that has one.
    pub(crate) fn touch(&mut self, hash: Hash, group: Option<&str>) {
        let now = self.tick();
        // Once every id is taken, a use counts without a group.
        let group = group.and_then(|name| self.groups.intern(name));
        let added = match self.entries.entry(hash) {
            hash_map::Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                entry.last_used_ms = now;
                entry.uses = entry.uses.saturating_add(1);
                match group {
                    Some(id) => {
                        if let Some(membership) = entry.membership(id) {
                            membership.last_used_ms = now;
                            None
                        } else {
                            entry.groups.push(Membership {
                                group: id,
                                last_used_ms: now,
                            });
                            Some(id)
                        }
                    }
                    None => None,
                }
            }
            hash_map::Entry::Vacant(vacant) => {
                let id = group.unwrap_or(NO_GROUP);
                vacant.insert(Entry::new(now, id));
                self.usage.entries += 1;
                if self.evicted.take(&hash) {
                    self.stats.refetched += 1;
                }
                // Back in the cache, so no longer waiting for collection.
                if let Some(reclaim) = self.reclaiming.remove(&hash) {
                    self.usage.reclaiming = self.usage.reclaiming.saturating_sub(reclaim.bytes);
                }
                Some(id)
            }
        };
        if let Some(id) = added {
            let name = self.tag_name(id, hash);
            self.ops.push_back(TagOp::Set(name, hash));
        }
    }

    /// Returns the time of a new use.
    ///
    /// Strictly increasing, so that uses keep their order even within one
    /// millisecond or when the clock steps back. Wall clock time, since the
    /// order has to survive restarts.
    fn tick(&mut self) -> u64 {
        self.clock_ms = now_ms().max(self.clock_ms + 1);
        self.clock_ms
    }

    /// Returns the membership tag of `hash` in group `id`.
    fn tag_name(&self, id: u32, hash: Hash) -> Tag {
        tags::name(self.groups.name(id), hash)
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

    /// Removes the entry of `hash` from memory, without touching its tags.
    ///
    /// Unless something else keeps the blob, it then waits for garbage
    /// collection, and counts as reclaiming.
    fn drop_entry(&mut self, hash: Hash) -> Option<Entry> {
        let entry = self.entries.remove(&hash)?;
        self.usage.entries = self.usage.entries.saturating_sub(1);
        if !self.is_protected(&hash) {
            self.usage.cached = self.usage.cached.saturating_sub(entry.bytes);
            self.usage.reclaiming += entry.bytes;
            self.reclaiming.insert(hash, Reclaim::new(entry.bytes));
        }
        Some(entry)
    }

    /// Removes the entry of `hash`, and queues the removal of its tags.
    pub(crate) fn remove(&mut self, hash: Hash) -> Option<Entry> {
        let entry = self.drop_entry(hash)?;
        for membership in &entry.groups {
            let name = self.tag_name(membership.group, hash);
            self.ops.push_back(TagOp::Delete(name));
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
        let used: HashSet<u32> = self
            .entries
            .values()
            .flat_map(|entry| entry.groups.iter().map(|membership| membership.group))
            .collect();
        self.groups.retain(&used);
    }

    /// Returns every group with its entries, bytes, and last use.
    pub(crate) fn group_usages(&self) -> Vec<GroupUsage> {
        let mut usages: HashMap<u32, GroupUsage> = HashMap::new();
        for entry in self.entries.values() {
            for membership in &entry.groups {
                let Some(name) = self.groups.name(membership.group) else {
                    continue;
                };
                let last_used = UNIX_EPOCH + Duration::from_millis(membership.last_used_ms);
                let usage = usages
                    .entry(membership.group)
                    .or_insert_with(|| GroupUsage {
                        name: name.to_owned(),
                        entries: 0,
                        bytes: 0,
                        last_used,
                    });
                usage.entries += 1;
                usage.bytes += entry.bytes;
                usage.last_used = usage.last_used.max(last_used);
            }
        }
        let mut usages: Vec<GroupUsage> = usages.into_values().collect();
        usages.sort_unstable_by(|a, b| b.last_used.cmp(&a.last_used).then(a.name.cmp(&b.name)));
        usages
    }

    /// Removes group `name`, its memberships, and the entries left without one.
    ///
    /// Returns the bytes the removed entries counted as cached.
    pub(crate) fn forget(&mut self, name: &str) -> u64 {
        let Some(id) = self.groups.remove(name) else {
            return 0;
        };
        self.ops
            .push_back(TagOp::DeletePrefix(tags::group_prefix(name)));
        let mut emptied = Vec::new();
        for (hash, entry) in &mut self.entries {
            entry.groups.retain(|membership| membership.group != id);
            if entry.groups.is_empty() {
                emptied.push(*hash);
            }
        }
        let mut bytes = 0;
        for hash in emptied {
            let protected = self.is_protected(&hash);
            if let Some(entry) = self.drop_entry(hash)
                && !protected
            {
                bytes += entry.bytes;
            }
        }
        bytes
    }

    /// Removes every entry and group, and queues the removal of every tag.
    pub(crate) fn clear(&mut self) {
        self.ops
            .push_back(TagOp::DeletePrefix(tags::PREFIX.as_bytes().to_vec()));
        let hashes: Vec<Hash> = self.entries.keys().copied().collect();
        for hash in hashes {
            self.drop_entry(hash);
        }
        self.groups.clear();
        // Hashes of evicted content are a browsing history too.
        self.evicted = Evicted::default();
        self.usage.cached = 0;
    }

    /// Makes the entries match the membership tags in the store.
    ///
    /// Tags without an entry become entries with no known use, which go
    /// first. Memberships without a tag go, and so do entries left without
    /// one. Call it only while no tag change is queued or running. Returns
    /// the number of entries added and removed.
    pub(crate) fn reconcile(&mut self, observed: Observed) -> (usize, usize) {
        let mut tagged: HashMap<Hash, HashSet<u32>> = HashMap::new();
        for (hash, groups) in observed {
            let ids = tagged.entry(hash).or_default();
            for group in groups {
                let id = match group {
                    Some(name) => match self.groups.intern(&name) {
                        Some(id) => id,
                        None => continue,
                    },
                    None => NO_GROUP,
                };
                ids.insert(id);
            }
        }
        let mut emptied = Vec::new();
        for (hash, entry) in &mut self.entries {
            let ids = tagged.remove(hash).unwrap_or_default();
            entry
                .groups
                .retain(|membership| ids.contains(&membership.group));
            for id in ids {
                if !entry.groups.iter().any(|membership| membership.group == id) {
                    entry.groups.push(Membership {
                        group: id,
                        last_used_ms: 0,
                    });
                }
            }
            if entry.groups.is_empty() {
                emptied.push(*hash);
            }
        }
        let removed = emptied.len();
        for hash in emptied {
            self.drop_entry(hash);
        }
        let added = tagged.len();
        for (hash, ids) in tagged {
            let mut ids = ids.into_iter();
            let Some(first) = ids.next() else {
                continue;
            };
            let mut entry = Entry::new(0, first);
            entry.groups.extend(ids.map(|group| Membership {
                group,
                last_used_ms: 0,
            }));
            self.entries.insert(hash, entry);
            self.usage.entries += 1;
        }
        (added, removed)
    }

    /// Removes the entry of a blob that is not in the store.
    ///
    /// Its tags go too. There is nothing to reclaim.
    pub(crate) fn remove_missing(&mut self, hash: Hash) {
        if self.remove(hash).is_some()
            && let Some(reclaim) = self.reclaiming.remove(&hash)
        {
            self.usage.reclaiming = self.usage.reclaiming.saturating_sub(reclaim.bytes);
        }
    }

    /// Gives entries that were not used since the start their saved use.
    ///
    /// `saved` maps a hash to its last use and its number of uses.
    pub(crate) fn seed_uses(&mut self, saved: &HashMap<Hash, (u64, u8)>) {
        for (hash, entry) in &mut self.entries {
            let Some(&(last_used_ms, uses)) = saved.get(hash) else {
                continue;
            };
            if entry.last_used_ms != 0 {
                continue;
            }
            entry.last_used_ms = last_used_ms;
            entry.uses = entry.uses.max(uses);
            // The use per group is not saved. The last use of all is the
            // closest guess.
            for membership in &mut entry.groups {
                membership.last_used_ms = membership.last_used_ms.max(last_used_ms);
            }
            self.clock_ms = self.clock_ms.max(last_used_ms);
        }
    }

    /// Returns the last use and the number of uses of every entry.
    pub(crate) fn uses(&self) -> Vec<(Hash, u64, u8)> {
        self.entries
            .iter()
            .map(|(hash, entry)| (*hash, entry.last_used_ms, entry.uses))
            .collect()
    }

    /// Returns the oldest queued tag change.
    pub(crate) fn next_op(&self) -> Option<TagOp> {
        self.ops.front().cloned()
    }

    /// Removes the oldest queued tag change, once it is applied.
    pub(crate) fn op_done(&mut self) {
        self.ops.pop_front();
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

    /// Returns the queued tag changes, and applies them.
    fn drain_ops(state: &mut State) -> Vec<TagOp> {
        let mut ops = Vec::new();
        while let Some(op) = state.next_op() {
            ops.push(op);
            state.op_done();
        }
        ops
    }

    fn observed(tags: &[(u8, Option<&str>)]) -> Observed {
        let mut observed = Observed::new();
        for (seed, group) in tags {
            observed
                .entry(hash(*seed))
                .or_default()
                .push(group.map(str::to_owned));
        }
        observed
    }

    #[test]
    fn uses_keep_their_order_within_one_millisecond() {
        let mut state = State::default();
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
    fn a_new_membership_queues_its_tag() {
        let mut state = State::default();
        state.touch(hash(1), None);
        assert_eq!(
            drain_ops(&mut state),
            vec![TagOp::Set(tags::name(None, hash(1)), hash(1))]
        );
        assert!(state.touch_existing(hash(1), None));
        assert!(!state.touch_existing(hash(1), Some("a")));
        state.touch(hash(1), Some("a"));
        // The fast path waits until the queued tag is in the store.
        assert!(!state.touch_existing(hash(1), Some("a")));
        assert_eq!(
            drain_ops(&mut state),
            vec![TagOp::Set(tags::name(Some("a"), hash(1)), hash(1))]
        );
        assert!(state.touch_existing(hash(1), Some("a")));
        assert!(!state.touch_existing(hash(2), None));
        assert_eq!(state.entries[&hash(1)].uses, 4);
    }

    #[test]
    fn a_use_without_a_group_adds_no_membership() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(1), None);
        assert_eq!(state.entries[&hash(1)].groups.len(), 1);
        assert_eq!(drain_ops(&mut state).len(), 1);
    }

    #[test]
    fn a_removed_entry_queues_the_removal_of_its_tags() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(1), Some("b"));
        drain_ops(&mut state);
        state.remove(hash(1));
        assert_eq!(
            drain_ops(&mut state),
            vec![
                TagOp::Delete(tags::name(Some("a"), hash(1))),
                TagOp::Delete(tags::name(Some("b"), hash(1))),
            ]
        );
    }

    #[test]
    fn a_removed_entry_is_reclaiming_until_used_again() {
        let mut state = State::default();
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
        let mut state = State::default();
        state.touch(hash(1), None);
        state.add_temp_protection(hash(1));
        state.remove(hash(1));
        assert!(state.reclaiming.is_empty());
    }

    #[test]
    fn groups_are_interned_once() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(3), Some("b"));
        state.touch(hash(3), None);
        let a = state.entries[&hash(1)].groups[0].group;
        assert_ne!(a, NO_GROUP);
        assert_eq!(state.entries[&hash(2)].groups[0].group, a);
        let b = state.entries[&hash(3)].groups[0].group;
        assert_ne!(b, a);
        assert_eq!(state.groups.name(b), Some("b"));
    }

    #[test]
    fn forget_removes_a_group_and_the_entries_only_it_kept() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(2), Some("b"));
        state.touch(hash(3), None);
        drain_ops(&mut state);
        state.forget("a");
        assert_eq!(state.entries.len(), 2);
        assert!(!state.entries.contains_key(&hash(1)));
        assert_eq!(state.entries[&hash(2)].groups.len(), 1);
        assert_eq!(
            drain_ops(&mut state),
            vec![TagOp::DeletePrefix(tags::group_prefix("a"))]
        );
        assert_eq!(state.forget("a"), 0);
        assert_eq!(state.groups.id("a"), None);
    }

    #[test]
    fn clear_removes_entries_groups_and_tags() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        drain_ops(&mut state);
        state.clear();
        assert!(state.entries.is_empty());
        assert_eq!(state.groups.name(1), None);
        assert_eq!(
            drain_ops(&mut state),
            vec![TagOp::DeletePrefix(b"cache/".to_vec())]
        );
        assert!(state.reclaiming.contains_key(&hash(1)));
    }

    #[test]
    fn saved_uses_apply_to_entries_not_used_since() {
        let mut state = State::default();
        state.reconcile(observed(&[(1, Some("a")), (2, None)]));
        state.touch(hash(2), None);
        let saved = HashMap::from([(hash(1), (5, 3)), (hash(2), (7, 9))]);
        state.seed_uses(&saved);
        let one = &state.entries[&hash(1)];
        assert_eq!(
            (one.last_used_ms, one.uses, one.groups[0].last_used_ms),
            (5, 3, 5)
        );
        // Used since the start: the newer use stays.
        assert_ne!(state.entries[&hash(2)].last_used_ms, 7);
    }

    #[test]
    fn reconcile_follows_the_tags() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(1), Some("b"));
        state.touch(hash(2), None);
        drain_ops(&mut state);
        // Blob 1 lost its tag in "b", blob 2 lost its only tag, blob 3 is new.
        let (added, removed) = state.reconcile(observed(&[(1, Some("a")), (3, Some("c"))]));
        assert_eq!((added, removed), (1, 1));
        let groups = |seed| -> Vec<Option<&str>> {
            state.entries[&hash(seed)]
                .groups
                .iter()
                .map(|membership| state.groups.name(membership.group))
                .collect()
        };
        assert_eq!(groups(1), vec![Some("a")]);
        assert_eq!(groups(3), vec![Some("c")]);
        assert!(!state.entries.contains_key(&hash(2)));
        // Unknown blobs count as the oldest, so they go first.
        assert_eq!(state.entries[&hash(3)].last_used_ms, 0);
        assert_eq!(state.usage.entries, 2);
        assert!(state.next_op().is_none());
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
        let mut state = State::default();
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
        let mut state = State::default();
        state.touch(hash(1), None);
        state.add_temp_protection(hash(1));
        let candidates = state.candidates();
        assert!(candidates.probation.is_empty() && candidates.main.is_empty());
    }

    #[test]
    fn a_use_after_eviction_is_a_refetch() {
        let mut state = State::default();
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
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("b"));
        state.remove(hash(1));
        state.drop_unused_groups();
        let names: Vec<String> = state
            .group_usages()
            .into_iter()
            .map(|usage| usage.name)
            .collect();
        assert_eq!(names, vec!["b".to_owned()]);
        assert_eq!(state.groups.id("a"), None);
    }

    #[test]
    fn group_usages_count_each_membership() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(3), Some("b"));
        state.touch(hash(2), Some("b"));
        state.touch(hash(4), None);
        for (seed, bytes) in [(1, 10), (2, 20), (3, 5), (4, 7)] {
            state.entries.get_mut(&hash(seed)).unwrap().bytes = bytes;
        }
        let usages = state.group_usages();
        // Most recently used first.
        assert_eq!(usages.len(), 2);
        assert_eq!(usages[0].name, "b");
        assert_eq!((usages[0].entries, usages[0].bytes), (2, 25));
        assert_eq!(usages[1].name, "a");
        assert_eq!((usages[1].entries, usages[1].bytes), (2, 30));
        // The last use of blob 2 in "a", not its later use in "b".
        let a = state.groups.id("a").unwrap();
        let mut entry = state.entries[&hash(2)].clone();
        let last = entry.membership(a).unwrap().last_used_ms;
        assert_eq!(
            usages[1].last_used,
            UNIX_EPOCH + Duration::from_millis(last)
        );
    }
}
