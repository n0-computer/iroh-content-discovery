//! The state of a cache in memory, and the membership tags it queues.
//!
//! Every change happens under one lock and without an await, so a dropped
//! future cannot leave the state half changed. Tag changes are queued in the
//! same step, and applied in order afterwards.

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iroh_blobs::{Hash, HashAndFormat, api::Tag};

use crate::{GroupUsage, Stats, Usage};

/// Number of evicted hashes kept to count refetches, 128 KiB.
const EVICTED_RING: usize = 4096;

/// A change to the membership tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TagOp {
    /// Sets the tag to the raw blob.
    Set(Tag, Hash),
    Delete(Tag),
    /// Deletes every tag that starts with these bytes.
    DeletePrefix(Vec<u8>),
}

/// The prefix of every membership tag of a cache, such as `cache/`.
///
/// It is one name segment and a `/`, so the prefixes of two caches are never
/// prefixes of one another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Prefix(String);

impl Prefix {
    /// Returns the prefix, or `None` if it is not one segment followed by `/`.
    pub(crate) fn new(prefix: &str) -> Option<Self> {
        let name = prefix.strip_suffix('/')?;
        (!name.is_empty() && !name.contains('/')).then(|| Self(prefix.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the first tag name after every name that starts with the prefix.
    pub(crate) fn end(&self) -> String {
        // `0` follows `/` in ASCII.
        format!("{}0", &self.0[..self.0.len() - 1])
    }

    /// Returns the membership tag of `hash` in `group`, or without a group.
    ///
    /// `%` and `/` in group names are escaped, so a group never reads as a
    /// hash or as another group.
    pub(crate) fn tag_name(&self, group: Option<&str>, hash: Hash) -> Tag {
        match group {
            Some(group) => Tag::from(format!("{}{}/{hash}", self.0, escape(group))),
            None => Tag::from(format!("{}{hash}", self.0)),
        }
    }

    /// Returns the prefix of every membership tag of `group`.
    fn group_prefix(&self, group: &str) -> Vec<u8> {
        format!("{}{}/", self.0, escape(group)).into_bytes()
    }

    /// Returns the group of a membership tag, `None` for no group, or `Err` if it is none.
    pub(crate) fn group_of(&self, name: &Tag) -> Result<Option<String>, ()> {
        let rest = name.0.strip_prefix(self.0.as_bytes()).ok_or(())?;
        let rest = std::str::from_utf8(rest).map_err(|_| ())?;
        match rest.rsplit_once('/') {
            Some((group, _)) => unescape(group).map(Some),
            None => Ok(None),
        }
    }
}

impl Default for Prefix {
    fn default() -> Self {
        Self(crate::DEFAULT_TAG_PREFIX.to_owned())
    }
}

fn escape(group: &str) -> String {
    group.replace('%', "%25").replace('/', "%2F")
}

fn unescape(group: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(group.len());
    let mut rest = group;
    while let Some(index) = rest.find('%') {
        out.push_str(&rest[..index]);
        match rest.get(index..index + 3) {
            Some("%25") => out.push('%'),
            Some("%2F") => out.push('/'),
            _ => return Err(()),
        }
        rest = &rest[index + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A group that a blob was used in, and so has a membership tag for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Membership {
    /// The group, or `None` for a use without a group.
    pub(crate) group: Option<String>,
    /// Last use in this group, in milliseconds since the Unix epoch.
    pub(crate) last_used_ms: u64,
}

/// A blob in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Last use in any group, in milliseconds since the Unix epoch.
    ///
    /// Zero for an entry that only its tag told the cache about, after the start.
    pub(crate) last_used_ms: u64,
    /// Number of uses at least the use gap apart, up to 255.
    pub(crate) uses: u8,
    /// Bytes that evicting the entry frees, as the last pass measured them, at least the minimum.
    pub(crate) bytes: u64,
    /// Size of the blob once it is complete, after which it does not change.
    pub(crate) size: Option<u64>,
    /// The groups of the entry, one per membership tag. Never empty.
    pub(crate) groups: Vec<Membership>,
    /// Whether the last pass found the blob missing from the store.
    pub(crate) missing: bool,
}

impl Entry {
    fn new(last_used_ms: u64, groups: impl IntoIterator<Item = Option<String>>) -> Self {
        Self {
            last_used_ms,
            uses: 1,
            bytes: 0,
            size: None,
            groups: groups
                .into_iter()
                .map(|group| Membership {
                    group,
                    last_used_ms,
                })
                .collect(),
            missing: false,
        }
    }

    fn membership(&mut self, group: Option<&str>) -> Option<&mut Membership> {
        self.groups.iter_mut().find(|m| m.group.as_deref() == group)
    }

    /// Returns the last use in `group`, or in any group for `None`.
    pub(crate) fn last_used_in(&self, group: Option<&str>) -> Option<u64> {
        let Some(group) = group else {
            return Some(self.last_used_ms);
        };
        let membership = (self.groups.iter()).find(|m| m.group.as_deref() == Some(group))?;
        Some(membership.last_used_ms)
    }

    fn has(&self, group: Option<&str>) -> bool {
        self.groups.iter().any(|m| m.group.as_deref() == group)
    }
}

/// What the store's named tags keep, as a pass last measured it.
#[derive(Debug, Default)]
pub(crate) struct Tagged {
    /// The content the tags name.
    pub(crate) roots: HashSet<HashAndFormat>,
    /// Every tagged blob, roots and children, with its bytes and whether it is complete.
    pub(crate) hashes: HashMap<Hash, (u64, bool)>,
    /// Whether every tagged blob was complete, so that the set cannot grow.
    pub(crate) complete: bool,
    /// Whether the tags were measured at all.
    pub(crate) measured: bool,
}

/// A blob that left the cache, and garbage collection has not deleted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reclaim {
    pub(crate) bytes: u64,
    /// When it left the cache.
    pub(crate) since: Instant,
}

impl Reclaim {
    pub(crate) fn new(bytes: u64) -> Self {
        let since = Instant::now();
        Self { bytes, since }
    }
}

/// The hashes of the last [`EVICTED_RING`] evicted blobs, the ghost queue of S3-FIFO.
#[derive(Debug, Default)]
struct Evicted {
    /// Evictions in order, each with its sequence number.
    order: VecDeque<(u64, Hash)>,
    /// The sequence number of the last eviction of each hash not used since.
    last: HashMap<Hash, u64>,
    next: u64,
}

impl Evicted {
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

/// The entries that eviction may remove: on probation (used once), and the rest.
#[derive(Debug, Default)]
pub(crate) struct Candidates {
    probation: Vec<Candidate>,
    main: Vec<Candidate>,
}

impl Candidates {
    /// Returns the bytes that the candidates count.
    pub(crate) fn bytes(&self) -> u64 {
        (self.probation.iter().chain(&self.main))
            .map(|candidate| candidate.bytes)
            .sum()
    }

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
        let mut probation_bytes: u64 = probation.iter().map(|c| c.bytes).sum();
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
    pub(crate) prefix: Prefix,
    pub(crate) entries: HashMap<Hash, Entry>,
    /// Every blob that temp tags kept at the last pass, roots and children.
    pub(crate) temp_tagged: HashSet<Hash>,
    pub(crate) tagged: Tagged,
    pub(crate) reclaiming: HashMap<Hash, Reclaim>,
    /// Membership tag changes not applied to the store yet, oldest first.
    ops: VecDeque<TagOp>,
    /// The time of the last use, which every use moves forward.
    clock_ms: u64,
    /// [`crate::CacheConfig::use_gap`] in milliseconds.
    use_gap_ms: u64,
    /// The state after the last pass, kept up to date by removals.
    pub(crate) usage: Usage,
    pub(crate) stats: Stats,
    evicted: Evicted,
}

impl State {
    pub(crate) fn new(prefix: Prefix, use_gap: Duration) -> Self {
        Self {
            prefix,
            use_gap_ms: u64::try_from(use_gap.as_millis()).unwrap_or(u64::MAX),
            ..Self::default()
        }
    }

    /// Records a use of `hash` if that needs no new membership tag, and returns whether it did.
    ///
    /// Returns `false` while tag changes are queued, since the entry's tag
    /// may be one of them: a touch returns only once its tag is in the store.
    pub(crate) fn touch_existing(&mut self, hash: Hash, group: Option<&str>) -> bool {
        let known = self.ops.is_empty()
            && (self.entries.get(&hash)).is_some_and(|entry| group.is_none() || entry.has(group));
        if known {
            self.touch(hash, group);
        }
        known
    }

    /// Records a use of `hash` in `group`, adding an entry or a membership.
    ///
    /// A new membership queues its tag. A use without a group adds no
    /// membership to an entry that has one.
    pub(crate) fn touch(&mut self, hash: Hash, group: Option<&str>) {
        // Strictly increasing, so uses keep their order within one
        // millisecond and when the clock steps back. Wall clock time, since
        // the order survives restarts.
        let now = now_ms().max(self.clock_ms + 1);
        self.clock_ms = now;
        match self.entries.entry(hash) {
            hash_map::Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                if now.saturating_sub(entry.last_used_ms) >= self.use_gap_ms {
                    entry.uses = entry.uses.saturating_add(1);
                }
                entry.last_used_ms = now;
                if group.is_none() {
                    return;
                }
                if let Some(membership) = entry.membership(group) {
                    membership.last_used_ms = now;
                    return;
                }
                let group = group.map(str::to_owned);
                let last_used_ms = now;
                entry.groups.push(Membership {
                    group,
                    last_used_ms,
                });
            }
            hash_map::Entry::Vacant(vacant) => {
                vacant.insert(Entry::new(now, [group.map(str::to_owned)]));
                self.usage.entries += 1;
                if self.evicted.take(&hash) {
                    self.stats.refetched += 1;
                }
                if let Some(reclaim) = self.reclaiming.remove(&hash) {
                    self.usage.reclaiming = self.usage.reclaiming.saturating_sub(reclaim.bytes);
                }
            }
        }
        let name = self.prefix.tag_name(group, hash);
        self.ops.push_back(TagOp::Set(name, hash));
    }

    /// Returns whether something else keeps `hash`: another named tag or a temp tag.
    ///
    /// Evicting the entry of such a blob frees nothing, so it does not count
    /// and eviction leaves it alone.
    pub(crate) fn is_protected(&self, hash: &Hash) -> bool {
        self.tagged.hashes.contains_key(hash) || self.temp_tagged.contains(hash)
    }

    /// Removes the entry of `hash` without touching its tags.
    ///
    /// Unless something else keeps the blob, it counts as reclaiming.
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
            let name = self.prefix.tag_name(membership.group.as_deref(), hash);
            self.ops.push_back(TagOp::Delete(name));
        }
        Some(entry)
    }

    /// Removes the entry of `hash` to free space, counts it, and returns its bytes.
    pub(crate) fn evict(&mut self, hash: Hash) -> Option<u64> {
        let entry = self.remove(hash)?;
        self.stats.evicted += 1;
        self.stats.evicted_bytes += entry.bytes;
        self.evicted.push(hash);
        Some(entry.bytes)
    }

    /// Removes `hash` from `group` to free the group's space, and returns the bytes it counted there.
    ///
    /// The blob is evicted with its last group. Else only the group's tag goes.
    pub(crate) fn leave(&mut self, hash: Hash, group: &str) -> Option<u64> {
        let entry = self.entries.get_mut(&hash)?;
        if !entry.has(Some(group)) {
            return None;
        }
        if entry.groups.len() == 1 {
            return self.evict(hash);
        }
        entry.groups.retain(|m| m.group.as_deref() != Some(group));
        let bytes = entry.bytes;
        let name = self.prefix.tag_name(Some(group), hash);
        self.ops.push_back(TagOp::Delete(name));
        Some(bytes)
    }

    /// Removes the entry of a blob that is not in the store, with its tags.
    pub(crate) fn remove_missing(&mut self, hash: Hash) {
        if self.remove(hash).is_some()
            && let Some(reclaim) = self.reclaiming.remove(&hash)
        {
            self.usage.reclaiming = self.usage.reclaiming.saturating_sub(reclaim.bytes);
        }
    }

    /// Returns the entries that eviction may remove: the ones nothing else keeps.
    ///
    /// With `group`, returns only its entries, with their last use in it.
    pub(crate) fn candidates(&self, group: Option<&str>) -> Candidates {
        let mut candidates = Candidates::default();
        for (hash, entry) in &self.entries {
            if self.is_protected(hash) {
                continue;
            }
            let Some(last_used_ms) = entry.last_used_in(group) else {
                continue;
            };
            let candidate = Candidate {
                last_used_ms,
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

    /// Returns every group with its entries, bytes, and last use, most recent first.
    pub(crate) fn group_usages(&self) -> Vec<GroupUsage> {
        let mut usages: HashMap<&str, GroupUsage> = HashMap::new();
        for entry in self.entries.values() {
            for membership in &entry.groups {
                let Some(name) = membership.group.as_deref() else {
                    continue;
                };
                let last_used = UNIX_EPOCH + Duration::from_millis(membership.last_used_ms);
                let usage = usages.entry(name).or_insert_with(|| GroupUsage {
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

    /// Removes group `name` and the entries left without a group.
    ///
    /// Returns the bytes the removed entries counted as cached.
    pub(crate) fn forget(&mut self, name: &str) -> u64 {
        let mut found = false;
        let mut emptied = Vec::new();
        for (hash, entry) in &mut self.entries {
            let before = entry.groups.len();
            entry.groups.retain(|m| m.group.as_deref() != Some(name));
            found |= entry.groups.len() != before;
            if entry.groups.is_empty() {
                emptied.push(*hash);
            }
        }
        if !found {
            return 0;
        }
        self.ops
            .push_back(TagOp::DeletePrefix(self.prefix.group_prefix(name)));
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
        let prefix = self.prefix.as_str().as_bytes().to_vec();
        self.ops.push_back(TagOp::DeletePrefix(prefix));
        let hashes: Vec<Hash> = self.entries.keys().copied().collect();
        for hash in hashes {
            self.drop_entry(hash);
        }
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
        let mut tagged: HashMap<Hash, HashSet<Option<String>>> = HashMap::new();
        for (hash, groups) in observed {
            tagged.entry(hash).or_default().extend(groups);
        }
        let mut emptied = Vec::new();
        for (hash, entry) in &mut self.entries {
            let groups = tagged.remove(hash).unwrap_or_default();
            entry.groups.retain(|m| groups.contains(&m.group));
            for group in groups {
                if !entry.has(group.as_deref()) {
                    let last_used_ms = 0;
                    entry.groups.push(Membership {
                        group,
                        last_used_ms,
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
        for (hash, groups) in tagged {
            self.entries.insert(hash, Entry::new(0, groups));
            self.usage.entries += 1;
        }
        (added, removed)
    }

    /// Gives entries not used since the start their saved last use and use count.
    ///
    /// Entries without a saved use get `unknown_ms` as their last use, and
    /// stay on probation.
    pub(crate) fn seed_uses(&mut self, saved: &HashMap<Hash, (u64, u8)>, unknown_ms: u64) {
        for (hash, entry) in &mut self.entries {
            if entry.last_used_ms != 0 {
                continue;
            }
            let (last_used_ms, uses) = saved.get(hash).copied().unwrap_or((unknown_ms, 1));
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
        let uses = self.entries.iter();
        uses.map(|(hash, entry)| (*hash, entry.last_used_ms, entry.uses))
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
pub(crate) fn now_ms() -> u64 {
    time_ms(SystemTime::now())
}

/// Returns `time` in milliseconds since the Unix epoch.
pub(crate) fn time_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: u8) -> Hash {
        Hash::new([seed])
    }

    fn tag_name(group: Option<&str>, hash: Hash) -> Tag {
        Prefix::default().tag_name(group, hash)
    }

    /// Returns the queued tag changes, and applies them.
    fn drain_ops(state: &mut State) -> Vec<TagOp> {
        std::iter::from_fn(|| state.ops.pop_front()).collect()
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
            vec![TagOp::Set(tag_name(None, hash(1)), hash(1))]
        );
        assert!(state.touch_existing(hash(1), None));
        assert!(!state.touch_existing(hash(1), Some("a")));
        state.touch(hash(1), Some("a"));
        // The fast path waits until the queued tag is in the store.
        assert!(!state.touch_existing(hash(1), Some("a")));
        assert_eq!(
            drain_ops(&mut state),
            vec![TagOp::Set(tag_name(Some("a"), hash(1)), hash(1))]
        );
        assert!(state.touch_existing(hash(1), Some("a")));
        assert!(!state.touch_existing(hash(2), None));
        assert_eq!(state.entries[&hash(1)].uses, 4);
        // A use without a group adds no membership.
        state.touch(hash(1), None);
        assert_eq!(state.entries[&hash(1)].groups.len(), 2);
        assert_eq!(drain_ops(&mut state), []);
    }

    #[test]
    fn uses_within_the_gap_count_once() {
        let mut state = State::new(Prefix::default(), Duration::from_secs(60));
        for _ in 0..40 {
            state.touch(hash(1), None);
        }
        assert_eq!(state.entries[&hash(1)].uses, 1);
        state.entries.get_mut(&hash(1)).unwrap().last_used_ms -= 60_000;
        state.touch(hash(1), None);
        assert_eq!(state.entries[&hash(1)].uses, 2);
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
                TagOp::Delete(tag_name(Some("a"), hash(1))),
                TagOp::Delete(tag_name(Some("b"), hash(1))),
            ]
        );
    }

    #[test]
    fn a_removed_entry_is_reclaiming_until_used_again_unless_protected() {
        let mut state = State::default();
        state.touch(hash(1), None);
        state.entries.get_mut(&hash(1)).unwrap().bytes = 100;
        state.usage.cached = 100;
        state.remove(hash(1));
        assert_eq!((state.usage.reclaiming, state.usage.cached), (100, 0));
        state.touch(hash(1), None);
        assert_eq!(state.usage.reclaiming, 0);
        assert!(state.reclaiming.is_empty());
        state.temp_tagged.insert(hash(1));
        state.remove(hash(1));
        assert!(state.reclaiming.is_empty());
    }

    #[test]
    fn saved_uses_apply_to_entries_not_used_since() {
        let mut state = State::default();
        let observed = Observed::from([(hash(1), vec![Some("a".into())]), (hash(2), vec![None])]);
        state.reconcile(observed);
        state.touch(hash(2), None);
        state.seed_uses(&HashMap::from([(hash(1), (5, 3)), (hash(2), (7, 9))]), 1);
        let one = &state.entries[&hash(1)];
        assert_eq!(
            (one.last_used_ms, one.uses, one.groups[0].last_used_ms),
            (5, 3, 5)
        );
        // Used since the start: the newer use stays.
        assert_ne!(state.entries[&hash(2)].last_used_ms, 7);
    }

    #[test]
    fn entries_without_a_saved_use_get_the_time_of_the_save() {
        let mut state = State::default();
        state.reconcile(Observed::from([(hash(1), vec![None])]));
        state.seed_uses(&HashMap::new(), 9);
        let entry = &state.entries[&hash(1)];
        assert_eq!((entry.last_used_ms, entry.uses), (9, 1));
    }

    #[test]
    fn probation_goes_first_only_while_above_its_allowance() {
        let candidate = |last_used_ms: u64| Candidate {
            last_used_ms,
            hash: hash(u8::try_from(last_used_ms).unwrap()),
            bytes: 10,
        };
        let candidates = || Candidates {
            probation: vec![candidate(5), candidate(2), candidate(8)],
            main: vec![candidate(4), candidate(1)],
        };
        let times = |allowance| -> Vec<u64> {
            let order = candidates().into_order(allowance);
            order.iter().map(|c| c.last_used_ms).collect()
        };
        // 30 bytes on probation, 15 allowed: two go first.
        assert_eq!(times(15), vec![2, 5, 1, 4, 8]);
        // Within the allowance, least recently used first after the main segment.
        assert_eq!(times(30), vec![1, 4, 2, 5, 8]);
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
    fn a_blob_in_two_groups_counts_in_each_with_its_own_last_use() {
        let mut state = State::default();
        state.touch(hash(1), Some("a"));
        state.touch(hash(2), Some("a"));
        state.touch(hash(3), Some("b"));
        state.touch(hash(2), Some("b"));
        for (seed, bytes) in [(1, 10), (2, 20), (3, 5)] {
            state.entries.get_mut(&hash(seed)).unwrap().bytes = bytes;
        }
        let usages = state.group_usages();
        let summary: Vec<_> = usages
            .iter()
            .map(|u| (u.name.as_str(), u.entries, u.bytes))
            .collect();
        assert_eq!(summary, vec![("b", 2, 25), ("a", 2, 30)]);
        // The last use of blob 2 in "a", not its later use in "b".
        let entry = state.entries.get_mut(&hash(2)).unwrap();
        let last = entry.membership(Some("a")).unwrap().last_used_ms;
        assert_eq!(
            usages[1].last_used,
            UNIX_EPOCH + Duration::from_millis(last)
        );
    }

    #[test]
    fn group_names_are_escaped_in_tags() {
        let prefix = Prefix::default();
        let hash = hash(1);
        for group in ["a/b", "100%", "%2F", "", "/"] {
            let tag = prefix.tag_name(Some(group), hash);
            assert_eq!(prefix.group_of(&tag), Ok(Some(group.to_owned())), "{tag:?}");
            assert!(tag.0.starts_with(&prefix.group_prefix(group)));
        }
        assert_eq!(prefix.group_of(&prefix.tag_name(None, hash)), Ok(None));
        assert_eq!(prefix.group_of(&Tag::from("offline/x")), Err(()));
        // A group prefix does not match a group that starts the same.
        let a = prefix.group_prefix("a");
        assert!(!prefix.tag_name(Some("ab"), hash).0.starts_with(&a));
        assert!(!prefix.tag_name(None, hash).0.starts_with(&a));
    }

    #[test]
    fn a_prefix_is_one_segment_and_a_slash() {
        for valid in ["cache/", "c/", "media-cache/"] {
            let prefix = Prefix::new(valid).unwrap();
            let end = prefix.end();
            assert!(valid < end.as_str() && !end.starts_with(valid), "{end}");
        }
        for invalid in ["", "/", "cache", "a/cache/", "cache//", "/cache/"] {
            assert_eq!(Prefix::new(invalid), None, "{invalid:?}");
        }
        // Another cache's tags are never this cache's.
        let other = Prefix::new("cache2/").unwrap().tag_name(Some("a"), hash(1));
        assert_eq!(Prefix::default().group_of(&other), Err(()));
    }
}
