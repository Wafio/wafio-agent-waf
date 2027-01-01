//! The in-memory index of one app's stored answers: what is on disk (by the SHA-256 that names the
//! file), which `Vary` names each primary key leads to, the copies that are also held in memory,
//! and the two segmented LRUs (disk and memory) that decide what goes when a limit is passed.
//! What the index itself holds has a limit too ([`INDEX_BYTES_MAX`]), and the indexes of all apps
//! share a [`Pool`].

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::format::{Loaded, Times};
use super::key::{FileId, PrimaryId, parse_primary};
use super::purge::Matcher;
use super::slru::Slru;
use crate::response::OutboundResponse;

/// The most entries an app's index holds; the oldest go past it.
pub(crate) const MAX_ENTRIES: usize = 200_000;
/// The most bytes an app's index holds, as [`Index::index_bytes`] counts them; the oldest entries
/// go past it. [`MAX_ENTRIES`] entries fit when their host, target and `Vary` names average 300
/// bytes, so only long addresses bring it into play.
pub(crate) const INDEX_BYTES_MAX: u64 = 192 << 20;
/// What an entry takes in the maps and the LRU, its host, target and `Vary` names left out.
const ENTRY_WEIGHT: u64 = 700;
/// What a `Vary` name takes besides its bytes.
const NAME_WEIGHT: u64 = 40;
/// The biggest copy the memory tier holds.
pub(crate) const MEMORY_COPY_MAX: u64 = 256 << 10;
/// The biggest answer of a static file the memory tier holds.
pub(crate) const STATIC_COPY_MAX: u64 = 1 << 20;
/// What the head of a static answer weighs in the memory tier, besides its body.
const STATIC_HEAD_WEIGHT: u64 = 512;

pub(crate) struct Entry {
    primary: PrimaryId,
    pub size: u64,
    pub times: Times,
    pub hits: u32,
    mem: Option<Arc<Loaded>>,
}

/// A primary key: the `Vary` names its latest answer has, and the files of its variants.
struct Primary {
    names: Vec<Vec<u8>>,
    ids: Vec<FileId>,
    /// The host and the request target the key holds, which a purge by address compares with.
    /// `None` for a key this agent did not make.
    address: Option<Address>,
}

/// The host and the request target of a primary key.
type Address = (Box<[u8]>, Box<[u8]>);

/// The bytes a primary key holds that grow with the request and the answer.
fn held_by(address: Option<&Address>, names: &[Vec<u8>]) -> u64 {
    let address = address.map_or(0, |(host, target)| host.len() + target.len());
    let names: u64 = names.iter().map(|n| n.len() as u64 + NAME_WEIGHT).sum();
    address as u64 + names
}

/// An entry a request found.
pub(crate) struct Found {
    pub id: FileId,
    /// The whole key (primary and variant), which the file must hold.
    pub key: Vec<u8>,
    pub size: u64,
    /// The times the entry had when it was found; with the size, they tell the entry from one a
    /// store put in its place.
    pub times: Times,
    /// The hits of the entry, this one included.
    pub hits: u32,
    pub mem: Option<Arc<Loaded>>,
}

/// What the indexes of all apps may take together, and what they take.
pub(crate) struct Pool {
    pub limit: AtomicU64,
    used: AtomicU64,
}

impl Default for Pool {
    fn default() -> Pool {
        Pool {
            limit: AtomicU64::new(u64::MAX),
            used: AtomicU64::new(0),
        }
    }
}

pub(crate) struct Index {
    entries: HashMap<FileId, Entry>,
    primaries: HashMap<PrimaryId, Primary>,
    /// Answers of static files kept in memory, by the key of the file as it was when read. They
    /// share the memory tier's limit and its LRU with the copies of `entries`.
    statics: HashMap<FileId, OutboundResponse>,
    disk: Slru<FileId>,
    mem: Slru<FileId>,
    disk_limit: u64,
    mem_limit: u64,
    /// The sum of [`held_by`] over `primaries`.
    held: u64,
    bytes_limit: u64,
    pool: Arc<Pool>,
    /// What the index may hold of the pool whatever the others take.
    part: u64,
    /// What the index has counted into the pool.
    counted: u64,
    /// Entries the limits pushed out, since the last [`Index::take_evicted`].
    evicted: u64,
}

impl Default for Index {
    /// No limit on disk until the settings are applied: what a scan finds stays until they are.
    fn default() -> Index {
        Index::bounded(INDEX_BYTES_MAX)
    }
}

impl Index {
    /// An empty index that holds at most `bytes_limit` ([`INDEX_BYTES_MAX`] but in tests).
    pub fn bounded(bytes_limit: u64) -> Index {
        Index::sharing(bytes_limit, Arc::default())
    }

    /// [`Index::bounded`] that takes its bytes from `pool`.
    pub fn sharing(bytes_limit: u64, pool: Arc<Pool>) -> Index {
        Index {
            entries: HashMap::new(),
            primaries: HashMap::new(),
            statics: HashMap::new(),
            disk: Slru::sharing(bytes_limit),
            mem: Slru::default(),
            disk_limit: u64::MAX,
            mem_limit: 0,
            held: 0,
            bytes_limit,
            pool,
            part: bytes_limit,
            counted: 0,
            evicted: 0,
        }
    }

    /// Changes the part of the pool this index always has; the next [`Index::set_limits`] trims
    /// to it.
    pub fn set_part(&mut self, part: u64) {
        self.part = part;
    }

    #[cfg(test)]
    pub fn part(&self) -> u64 {
        self.part
    }

    /// The most bytes this index may hold now: its part, or what the other indexes leave of the
    /// pool when that is more, up to its own limit.
    pub fn room(&self) -> u64 {
        let used = self.pool.used.load(Ordering::Relaxed);
        let others = used.saturating_sub(self.counted);
        let left = self
            .pool
            .limit
            .load(Ordering::Relaxed)
            .saturating_sub(others);
        left.max(self.part).min(self.bytes_limit)
    }

    /// Brings the pool up to date with what the index holds.
    fn count(&mut self) {
        let now = self.index_bytes();
        // Wraps to a subtraction when the index has shrunk.
        let change = now.wrapping_sub(self.counted);
        self.pool.used.fetch_add(change, Ordering::Relaxed);
        self.counted = now;
    }

    /// What the entries, their addresses and their `Vary` names take.
    pub fn index_bytes(&self) -> u64 {
        self.entries.len() as u64 * ENTRY_WEIGHT + self.held
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk.bytes()
    }

    pub fn memory_bytes(&self) -> u64 {
        self.mem.bytes()
    }

    /// How many entries the limits pushed out since the last call.
    pub fn take_evicted(&mut self) -> u64 {
        std::mem::take(&mut self.evicted)
    }

    #[cfg(test)]
    pub fn contains(&self, id: &FileId) -> bool {
        self.entries.contains_key(id)
    }

    /// Whether the entry of `id` is still the one with this size and these times, and not one a
    /// store put in its place.
    pub fn holds(&self, id: &FileId, size: u64, times: Times) -> bool {
        self.entries
            .get(id)
            .is_some_and(|e| e.size == size && e.times == times)
    }

    /// The `Vary` names of a primary key, when it has an entry.
    #[cfg(test)]
    pub fn names(&self, primary: &PrimaryId) -> Option<&[Vec<u8>]> {
        self.primaries.get(primary).map(|p| p.names.as_slice())
    }

    /// Forgets everything but the limits.
    pub fn clear(&mut self) {
        let mut empty = Index::sharing(self.bytes_limit, self.pool.clone());
        empty.disk_limit = self.disk_limit;
        empty.mem_limit = self.mem_limit;
        empty.part = self.part;
        *self = empty;
    }

    /// Changes the limits. The files of the entries that no longer fit are returned, oldest
    /// first; a memory copy that no longer fits is just dropped.
    pub fn set_limits(&mut self, disk: u64, mem: u64) -> Vec<FileId> {
        self.disk_limit = disk;
        self.mem_limit = mem;
        self.trim_memory();
        self.trim_disk()
    }

    /// Looks the key up. `variant_of` builds the variant from the names the primary key leads to.
    /// An entry that is still fresh at `now` counts a hit and moves in the LRUs; an entry that is
    /// not is returned as it is, for the caller to treat as a miss.
    pub fn find(
        &mut self,
        primary_id: &PrimaryId,
        primary: &[u8],
        variant_of: impl FnOnce(&[Vec<u8>]) -> Vec<u8>,
        now: u64,
    ) -> Option<(Found, bool)> {
        let names = &self.primaries.get(primary_id)?.names;
        let mut key = primary.to_vec();
        key.extend_from_slice(&variant_of(names));
        let id = super::key::file_id(&key, b"");
        let entry = self.entries.get_mut(&id)?;
        let fresh = now < entry.times.fresh_until;
        if fresh {
            entry.hits = entry.hits.saturating_add(1);
            let promote = entry.hits >= 2;
            let in_memory = entry.mem.is_some();
            self.disk.touch(&id, promote, self.disk_limit);
            if in_memory {
                self.mem.touch(&id, true, self.mem_limit);
            }
        }
        let entry = &self.entries[&id];
        Some((
            Found {
                id,
                key,
                size: entry.size,
                times: entry.times,
                hits: entry.hits,
                mem: entry.mem.clone(),
            },
            fresh,
        ))
    }

    /// Adds the file of `id`, which holds the answer with these `names` to the primary key
    /// (`primary_key` is its bytes, from which a purge by address reads the host and the target).
    /// A primary key whose answer now varies by other names loses its other files, which no
    /// request can reach any more. The files to delete are returned: those, and the entries pushed
    /// out by the limits (the new entry may be one when it alone does not fit).
    pub fn insert(
        &mut self,
        id: FileId,
        primary: PrimaryId,
        primary_key: &[u8],
        names: Vec<Vec<u8>>,
        size: u64,
        times: Times,
    ) -> Vec<FileId> {
        let mut gone = Vec::new();
        self.remove(&id);
        if self
            .primaries
            .get(&primary)
            .is_some_and(|p| p.names != names)
        {
            for old in self.take_primary(&primary) {
                if self.remove_entry(&old) {
                    gone.push(old);
                }
            }
        }
        let held = &mut self.held;
        let kept = self.primaries.entry(primary).or_insert_with(|| {
            let address =
                parse_primary(primary_key).map(|(_, host, target)| (host.into(), target.into()));
            *held += held_by(address.as_ref(), &names);
            Primary {
                names,
                ids: Vec::new(),
                address,
            }
        });
        kept.ids.push(id);
        // What the entry takes of the index's two limits, bytes and count: the larger share.
        let share = (ENTRY_WEIGHT + held_by(kept.address.as_ref(), &kept.names))
            .max(self.bytes_limit / MAX_ENTRIES as u64);
        self.entries.insert(
            id,
            Entry {
                primary,
                size,
                times,
                hits: 0,
                mem: None,
            },
        );
        self.disk.insert_sharing(id, size, share);
        gone.extend(self.trim_disk());
        gone
    }

    /// Deletes entries, the victim of the disk LRU first, until the limits of entries, of bytes on
    /// disk and of bytes in the index hold. The entry just stored is the newest of probation, so it
    /// goes only when nothing in probation is older: a copy bigger than what the protected segment
    /// leaves does not push the protected copies out.
    fn trim_disk(&mut self) -> Vec<FileId> {
        let room = self.room();
        // A limit that shrank leaves the protected segment over its share until a key is touched.
        self.disk.set_share_cap(room);
        self.disk.demote(self.disk_limit);
        let mut gone = Vec::new();
        while self.disk.bytes() > self.disk_limit
            || self.entries.len() > MAX_ENTRIES
            || self.index_bytes() > room
        {
            let Some(victim) = self.disk.victim() else {
                break;
            };
            self.remove(&victim);
            self.evicted += 1;
            gone.push(victim);
        }
        self.count();
        gone
    }

    /// Pushes out the entry the disk LRU would lose next and returns its file and size, for the
    /// host to free space on a full file system.
    pub fn evict_one(&mut self) -> Option<(FileId, u64)> {
        let victim = self.disk.victim()?;
        let size = self.entries.get(&victim).map_or(0, |e| e.size);
        self.remove(&victim);
        self.evicted += 1;
        Some((victim, size))
    }

    fn trim_memory(&mut self) {
        while self.mem.bytes() > self.mem_limit {
            let Some(victim) = self.mem.victim() else {
                break;
            };
            self.mem.remove(&victim);
            match self.entries.get_mut(&victim) {
                Some(e) => e.mem = None,
                None => {
                    self.statics.remove(&victim);
                }
            }
        }
    }

    /// Removes the entry of `id` and the memory copy of it. Returns whether there was one.
    pub fn remove(&mut self, id: &FileId) -> bool {
        let Some(primary) = self.entries.get(id).map(|e| e.primary) else {
            return false;
        };
        if let Some(p) = self.primaries.get_mut(&primary) {
            p.ids.retain(|i| i != id);
            if p.ids.is_empty() {
                self.take_primary(&primary);
            }
        }
        self.remove_entry(id)
    }

    /// Forgets a primary key and returns the files of its variants.
    fn take_primary(&mut self, primary: &PrimaryId) -> Vec<FileId> {
        let Some(p) = self.primaries.remove(primary) else {
            return Vec::new();
        };
        self.held -= held_by(p.address.as_ref(), &p.names);
        p.ids
    }

    /// The entry and its place in both LRUs, not its primary key.
    fn remove_entry(&mut self, id: &FileId) -> bool {
        self.mem.remove(id);
        self.disk.remove(id);
        let removed = self.entries.remove(id).is_some();
        self.count();
        removed
    }

    /// Removes every entry of these primary keys (every variant of a URL in a bucket). Returns the
    /// files.
    pub fn drop_primaries(&mut self, primaries: &[PrimaryId]) -> Vec<FileId> {
        let mut gone = Vec::new();
        for primary in primaries {
            for id in self.take_primary(primary) {
                if self.remove_entry(&id) {
                    gone.push(id);
                }
            }
        }
        gone
    }

    /// Removes every entry whose key `matcher` names, in both tiers, and returns the files. A
    /// purge of everything also forgets the static answers in memory.
    pub fn purge(&mut self, matcher: &Matcher) -> Vec<FileId> {
        let named: Vec<PrimaryId> = self
            .primaries
            .iter()
            .filter(|(_, p)| {
                matcher.matches(
                    p.address
                        .as_ref()
                        .map(|(host, target)| (&host[..], &target[..])),
                )
            })
            .map(|(id, _)| *id)
            .collect();
        let gone = self.drop_primaries(&named);
        if matcher.is_all() {
            for key in std::mem::take(&mut self.statics).into_keys() {
                self.mem.remove(&key);
            }
        }
        gone
    }

    /// Keeps the answer of a static file, as it was sent, in the memory tier under `key`, when it
    /// is small enough and memory has room.
    pub fn admit_static(&mut self, key: FileId, answer: OutboundResponse) {
        let size = answer.body.len() as u64 + STATIC_HEAD_WEIGHT;
        if self.mem_limit == 0
            || answer.body.len() as u64 > STATIC_COPY_MAX
            || size > self.mem_limit
        {
            return;
        }
        self.statics.insert(key, answer);
        self.mem.insert(key, size);
        self.trim_memory();
    }

    /// The answer kept for `key`, which counts as a use of it.
    pub fn static_copy(&mut self, key: &FileId) -> Option<OutboundResponse> {
        let answer = self.statics.get(key)?.clone();
        self.mem.touch(key, true, self.mem_limit);
        Some(answer)
    }

    /// Gives the entry of `id` a copy in memory, when it is still the file that was read, the copy
    /// is small enough and memory has room; what that pushes out loses its copy.
    pub fn admit_memory(&mut self, id: &FileId, loaded: Arc<Loaded>) {
        let Some(entry) = self.entries.get_mut(id) else {
            return;
        };
        if self.mem_limit == 0
            || loaded.size > MEMORY_COPY_MAX
            || loaded.size > self.mem_limit
            || loaded.times != entry.times
            || loaded.size != entry.size
        {
            return;
        }
        entry.mem = Some(loaded);
        let size = entry.size;
        self.mem.insert(*id, size);
        self.trim_memory();
    }

    /// The entries that are past their lifetime and the window their answer allows beyond it
    /// (`window_for` gives the larger of that and the app's own setting).
    pub fn past_window(&self, now: u64, setting_s: u64) -> Vec<FileId> {
        self.entries
            .iter()
            .filter(|(_, e)| {
                let window = u64::from(e.times.stale_window).max(setting_s);
                now >= e.times.fresh_until.saturating_add(window)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Whether the entry of `id` holds a memory copy.
    #[cfg(test)]
    pub fn in_memory(&self, id: &FileId) -> bool {
        self.entries.get(id).is_some_and(|e| e.mem.is_some())
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        self.pool.used.fetch_sub(self.counted, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::format::StoredHead;
    use crate::cache::key::{file_id, primary_id};
    use crate::response::OutboundResponse;

    const T: Times = Times {
        stored_at: 100,
        fresh_until: 200,
        initial_age: 0,
        stale_window: 0,
    };

    fn id(n: u32) -> FileId {
        file_id(&n.to_le_bytes(), b"")
    }

    fn primary(n: u32) -> PrimaryId {
        primary_id(&n.to_le_bytes())
    }

    fn loaded(size: u64) -> Arc<Loaded> {
        Arc::new(Loaded {
            times: T,
            head: StoredHead::default(),
            body: bytes::Bytes::new(),
            size,
        })
    }

    /// An entry of `size` bytes of its own primary key, whose key is the 4 bytes of `n`.
    fn put(ix: &mut Index, n: u32, size: u64) -> Vec<FileId> {
        ix.insert(id(n), primary(n), &[], Vec::new(), size, T)
    }

    #[test]
    fn an_entry_is_found_by_its_key_and_counts_its_hits_while_fresh() {
        let mut ix = Index::default();
        put(&mut ix, 1, 10);
        let key = |_: &[Vec<u8>]| Vec::new();
        // The key of the entry is the primary bytes; here the primary bytes are the 4 bytes of 1.
        let (found, fresh) = ix.find(&primary(1), &1u32.to_le_bytes(), key, 150).unwrap();
        assert!(fresh);
        assert_eq!((found.id, found.hits, found.size), (id(1), 1, 10));
        let (found, _) = ix.find(&primary(1), &1u32.to_le_bytes(), key, 199).unwrap();
        assert_eq!(found.hits, 2);
        // Past its lifetime it is returned as not fresh and no hit is counted.
        let (found, fresh) = ix.find(&primary(1), &1u32.to_le_bytes(), key, 200).unwrap();
        assert!(!fresh);
        assert_eq!(found.hits, 2);
        assert!(
            ix.find(&primary(2), &2u32.to_le_bytes(), key, 150)
                .is_none()
        );
    }

    #[test]
    fn the_variant_is_built_from_the_names_of_the_answer_and_picks_the_file() {
        let mut ix = Index::default();
        let names = vec![b"accept-language".to_vec()];
        let p = primary(9);
        let key_for = |lang: &str| {
            let mut k = 9u32.to_le_bytes().to_vec();
            k.extend_from_slice(lang.as_bytes());
            k
        };
        for lang in ["id", "en"] {
            let k = key_for(lang);
            ix.insert(file_id(&k, b""), p, &[], names.clone(), 5, T);
        }
        assert_eq!(ix.len(), 2);
        let ask = |ix: &mut Index, lang: &'static str| {
            ix.find(
                &p,
                &9u32.to_le_bytes(),
                |n| {
                    assert_eq!(n, names.as_slice());
                    lang.as_bytes().to_vec()
                },
                150,
            )
        };
        assert_eq!(
            ask(&mut ix, "id").unwrap().0.id,
            file_id(&key_for("id"), b"")
        );
        assert_eq!(
            ask(&mut ix, "en").unwrap().0.id,
            file_id(&key_for("en"), b"")
        );
        assert!(ask(&mut ix, "fr").is_none());
        // The answer now varies by other names: the old variants are unreachable and go.
        let k = key_for("x");
        let gone = ix.insert(file_id(&k, b""), p, &[], vec![b"user-agent".to_vec()], 5, T);
        assert_eq!(gone.len(), 2);
        assert_eq!(ix.len(), 1);
        assert_eq!(ix.names(&p), Some(&[b"user-agent".to_vec()][..]));
    }

    #[test]
    fn a_crawl_of_unique_urls_stays_within_the_limit_and_keeps_what_was_asked_twice() {
        let mut ix = Index::default();
        ix.set_limits(100, 0);
        for n in 0..5 {
            put(&mut ix, n, 10);
        }
        for n in 0..2 {
            for _ in 0..2 {
                ix.find(&primary(n), &n.to_le_bytes(), |_| Vec::new(), 150);
            }
        }
        let mut deleted = 0;
        for n in 100..1100 {
            deleted += put(&mut ix, n, 10).len();
            assert!(ix.disk_bytes() <= 100, "within the limit after each store");
        }
        assert!(
            ix.contains(&id(0)) && ix.contains(&id(1)),
            "asked twice: kept"
        );
        assert!(!ix.contains(&id(2)), "asked never: cycled out");
        assert!(
            deleted >= 1000 - 5,
            "every eviction is returned for its file"
        );
        // No entry holds a primary key that has no entry.
        assert_eq!(ix.primaries.len(), ix.len());
    }

    #[test]
    fn the_entry_just_stored_is_not_the_one_evicted_while_older_ones_can_go() {
        let mut ix = Index::default();
        ix.set_limits(25, 0);
        put(&mut ix, 1, 10);
        put(&mut ix, 2, 10);
        let gone = put(&mut ix, 3, 10);
        assert_eq!(gone, vec![id(1)]);
        assert!(ix.contains(&id(3)));
        // One that alone is bigger than the limit is not kept.
        let gone = put(&mut ix, 4, 30);
        assert!(gone.contains(&id(4)), "{gone:?}");
        assert!(!ix.contains(&id(4)));
        assert!(ix.disk_bytes() <= 25);
    }

    #[test]
    fn lowering_the_limits_returns_the_files_to_delete_and_drops_memory_copies() {
        let mut ix = Index::default();
        ix.set_limits(1000, 1000);
        for n in 0..4 {
            put(&mut ix, n, 100);
        }
        ix.admit_memory(&id(0), loaded(100));
        assert!(ix.in_memory(&id(0)));
        let gone = ix.set_limits(250, 50);
        assert_eq!(gone.len(), 2);
        assert!(!ix.in_memory(&id(0)), "a copy that does not fit is dropped");
        assert_eq!(ix.memory_bytes(), 0);
        assert!(ix.disk_bytes() <= 250);
    }

    #[test]
    fn the_memory_tier_takes_small_copies_that_still_match_and_evicts_the_oldest() {
        let mut ix = Index::default();
        ix.set_limits(u64::MAX, 300);
        for n in 0..4 {
            put(&mut ix, n, 100);
        }
        for n in 0..4 {
            ix.admit_memory(&id(n), loaded(100));
        }
        assert_eq!(ix.memory_bytes(), 300);
        assert!(!ix.in_memory(&id(0)) && ix.in_memory(&id(3)));
        // Too big for the tier, a size that no longer matches, and a file that is gone.
        put(&mut ix, 10, MEMORY_COPY_MAX + 1);
        ix.admit_memory(&id(10), loaded(MEMORY_COPY_MAX + 1));
        assert!(!ix.in_memory(&id(10)));
        ix.admit_memory(&id(1), loaded(99));
        ix.admit_memory(&id(77), loaded(10));
        assert_eq!(ix.memory_bytes(), 300);
        // Memory 0 holds nothing.
        ix.set_limits(u64::MAX, 0);
        ix.admit_memory(&id(2), loaded(100));
        assert_eq!(ix.memory_bytes(), 0);
    }

    #[test]
    fn dropping_a_primary_removes_every_variant_in_both_tiers() {
        let mut ix = Index::default();
        ix.set_limits(u64::MAX, 1000);
        let p = primary(5);
        let (a, b) = (id(50), id(51));
        ix.insert(a, p, &[], vec![b"accept".to_vec()], 10, T);
        ix.insert(b, p, &[], vec![b"accept".to_vec()], 10, T);
        ix.admit_memory(&a, loaded(10));
        put(&mut ix, 6, 10);
        let mut gone = ix.drop_primaries(&[p]);
        gone.sort();
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(gone, want);
        assert_eq!((ix.len(), ix.memory_bytes(), ix.disk_bytes()), (1, 0, 10));
        assert!(ix.names(&p).is_none());
        assert!(ix.drop_primaries(&[p]).is_empty());
    }

    #[test]
    fn at_most_two_hundred_thousand_entries_the_oldest_go_first() {
        let mut ix = Index::default();
        for n in 0..(MAX_ENTRIES as u32 + 3) {
            put(&mut ix, n, 1);
        }
        assert_eq!(ix.len(), MAX_ENTRIES);
        assert!(!ix.contains(&id(0)) && !ix.contains(&id(2)));
        assert!(ix.contains(&id(3)));
    }

    /// An entry whose key holds this host and target.
    fn at(ix: &mut Index, n: u32, host: &[u8], target: &[u8]) -> Vec<FileId> {
        use crate::cache::key::{Bucket, primary_key};
        let key = primary_key(false, host, target, Bucket::Identity, &[]);
        ix.insert(id(n), primary_id(&key), &key, Vec::new(), 10, T)
    }

    #[test]
    fn a_purge_removes_the_entries_an_address_names_in_both_tiers_and_all_of_them_for_the_app() {
        use crate::cache::purge::{Matcher, PurgeScope};
        let mut ix = Index::default();
        ix.set_limits(u64::MAX, 1000);
        at(&mut ix, 1, b"a.test", b"/p/1");
        at(&mut ix, 2, b"a.test", b"/p/2?x=1");
        at(&mut ix, 3, b"b.test", b"/p/1");
        put(&mut ix, 4, 10);
        for n in 1..=4 {
            ix.admit_memory(&id(n), loaded(10));
        }
        assert_eq!((ix.len(), ix.memory_bytes()), (4, 40));
        let purge = |ix: &mut Index, scope| ix.purge(&Matcher::new(scope).unwrap());
        // A path names every host; an absolute address one.
        assert_eq!(
            purge(&mut ix, PurgeScope::Url("http://b.test/p/1")),
            vec![id(3)]
        );
        assert_eq!((ix.len(), ix.memory_bytes(), ix.disk_bytes()), (3, 30, 30));
        assert!(
            purge(&mut ix, PurgeScope::Url("/p/2")).is_empty(),
            "the query is part of it"
        );
        assert_eq!(purge(&mut ix, PurgeScope::Prefix("/p/")).len(), 2);
        assert_eq!((ix.len(), ix.memory_bytes()), (1, 10));
        assert!(!ix.contains(&id(1)) && ix.contains(&id(4)));
        assert_eq!(ix.primaries.len(), 1, "no primary key outlives its entries");
        // An entry whose address is not known is named only by a purge of everything.
        assert!(purge(&mut ix, PurgeScope::Prefix("/")).is_empty());
        assert_eq!(purge(&mut ix, PurgeScope::App), vec![id(4)]);
        assert_eq!((ix.len(), ix.memory_bytes(), ix.disk_bytes()), (0, 0, 0));
    }

    fn page(body: usize) -> OutboundResponse {
        let mut r = OutboundResponse::new(200);
        r.body = vec![b'x'; body].into();
        r
    }

    #[test]
    fn a_static_answer_is_kept_in_the_memory_tier_with_the_copies_and_goes_with_them() {
        use crate::cache::purge::{Matcher, PurgeScope};
        let mut ix = Index::default();
        ix.set_limits(u64::MAX, 3 * (100 + STATIC_HEAD_WEIGHT));
        let key = |n: u8| [n; 32];
        for n in 0..3 {
            ix.admit_static(key(n), page(100));
        }
        assert_eq!(ix.memory_bytes(), 3 * (100 + STATIC_HEAD_WEIGHT));
        assert_eq!(ix.static_copy(&key(0)).unwrap().body.len(), 100);
        // A fourth pushes out the one nobody touched since, not the one that was just used.
        ix.admit_static(key(3), page(100));
        assert!(ix.static_copy(&key(0)).is_some() && ix.static_copy(&key(1)).is_none());
        // The copies of answers share the limit: one that needs the room takes it.
        put(&mut ix, 9, 10);
        ix.admit_memory(&id(9), loaded(10));
        assert!(ix.memory_bytes() <= 3 * (100 + STATIC_HEAD_WEIGHT));
        // Too big for the tier, and a tier with no memory.
        let mut roomy = Index::default();
        roomy.set_limits(u64::MAX, u64::MAX);
        roomy.admit_static(key(7), page(STATIC_COPY_MAX as usize));
        assert!(roomy.static_copy(&key(7)).is_some(), "1 MiB is the biggest");
        roomy.admit_static(key(8), page(STATIC_COPY_MAX as usize + 1));
        assert!(roomy.static_copy(&key(8)).is_none());
        let mut none = Index::default();
        none.admit_static(key(1), page(10));
        assert!(none.static_copy(&key(1)).is_none());
        // A purge of everything forgets them, a purge of an address does not touch them.
        ix.purge(&Matcher::new(PurgeScope::Url("/x")).unwrap());
        assert!(ix.static_copy(&key(0)).is_some());
        ix.purge(&Matcher::new(PurgeScope::App).unwrap());
        assert_eq!(ix.memory_bytes(), 0);
        assert!(ix.static_copy(&key(0)).is_none());
        // And the limits take memory back from them.
        ix.set_limits(u64::MAX, 1000);
        ix.admit_static(key(5), page(100));
        ix.set_limits(u64::MAX, 0);
        assert_eq!(ix.memory_bytes(), 0);
        assert!(ix.static_copy(&key(5)).is_none());
    }

    #[test]
    fn what_the_limits_push_out_is_counted_once_and_a_free_eviction_takes_the_least_used() {
        let mut ix = Index::default();
        ix.set_limits(25, 0);
        for n in 0..4 {
            put(&mut ix, n, 10);
        }
        assert_eq!(ix.take_evicted(), 2, "ten bytes each, room for two");
        assert_eq!(ix.take_evicted(), 0);
        // Asked twice: protected, so the next to go is the other.
        ix.find(&primary(2), &2u32.to_le_bytes(), |_| Vec::new(), 150);
        ix.find(&primary(2), &2u32.to_le_bytes(), |_| Vec::new(), 150);
        assert_eq!(ix.evict_one(), Some((id(3), 10)));
        assert_eq!(ix.evict_one(), Some((id(2), 10)));
        assert_eq!(ix.evict_one(), None);
        assert_eq!((ix.len(), ix.disk_bytes(), ix.take_evicted()), (0, 0, 2));
        assert!(ix.primaries.is_empty());
    }

    #[test]
    fn what_is_past_its_window_is_found_by_the_larger_of_the_two_windows() {
        let mut ix = Index::default();
        let own = Times {
            stale_window: 50,
            ..T
        };
        ix.insert(id(1), primary(1), &[], Vec::new(), 1, T);
        ix.insert(id(2), primary(2), &[], Vec::new(), 1, own);
        // fresh_until is 200: with a setting of 10 the first is past at 210, the second at 250.
        assert!(ix.past_window(209, 10).is_empty());
        assert_eq!(ix.past_window(210, 10), vec![id(1)]);
        let mut both = ix.past_window(250, 10);
        both.sort();
        let mut want = vec![id(1), id(2)];
        want.sort();
        assert_eq!(both, want);
        ix.clear();
        assert_eq!(ix.len(), 0);
    }

    /// A target of a little over 4,000 bytes, another for each `n`.
    fn long(n: u32) -> Vec<u8> {
        format!("/m.css?{n}-{}", "q".repeat(4000)).into_bytes()
    }

    /// Stores an answer under the name its key gives it and asks for it twice.
    fn asked_twice(ix: &mut Index, host: &[u8], target: &[u8]) {
        use crate::cache::key::{Bucket, primary_key};
        let key = primary_key(false, host, target, Bucket::Identity, &[]);
        let (id, primary) = (file_id(&key, b""), primary_id(&key));
        ix.insert(id, primary, &key, Vec::new(), 10, T);
        for _ in 0..2 {
            ix.find(&primary, &key, |_| Vec::new(), 150);
        }
    }

    /// [`Index::index_bytes`] counted again from what is held.
    fn counted(ix: &Index) -> u64 {
        let held: u64 = ix
            .primaries
            .values()
            .map(|p| held_by(p.address.as_ref(), &p.names))
            .sum();
        held + ix.len() as u64 * ENTRY_WEIGHT
    }

    #[test]
    fn long_addresses_do_not_take_the_index_past_its_bytes() {
        use crate::cache::purge::{Matcher, PurgeScope};
        const LIMIT: u64 = 1 << 20;
        let mut ix = Index::bounded(LIMIT);
        let mut gone = 0;
        for n in 0..2000 {
            gone += at(&mut ix, n, b"a.test", &long(n)).len();
            let addresses: usize = ix
                .primaries
                .values()
                .filter_map(|p| p.address.as_ref())
                .map(|(host, target)| host.len() + target.len())
                .sum();
            assert!(addresses as u64 + ix.len() as u64 * ENTRY_WEIGHT <= LIMIT);
            assert_eq!(ix.index_bytes(), counted(&ix));
        }
        assert!(ix.len() > 100, "{}", ix.len());
        assert_eq!(gone, 2000 - ix.len(), "every eviction returns its file");
        assert_eq!(ix.take_evicted(), gone as u64);
        assert!(ix.contains(&id(1999)) && !ix.contains(&id(0)));
        let newest = String::from_utf8(long(1999)).unwrap();
        let named = Matcher::new(PurgeScope::Url(&newest)).unwrap();
        assert_eq!(ix.purge(&named), vec![id(1999)]);
    }

    #[test]
    fn the_entry_limit_is_reached_first_with_addresses_of_300_bytes() {
        const { assert!(MAX_ENTRIES as u64 * (ENTRY_WEIGHT + 300) <= INDEX_BYTES_MAX) }
    }

    #[test]
    fn what_the_index_counts_goes_with_the_entries() {
        use crate::cache::key::{Bucket, primary_key};
        use crate::cache::purge::{Matcher, PurgeScope};
        let mut ix = Index::default();
        let key = primary_key(false, b"a.test", b"/p", Bucket::Identity, &[]);
        let p = primary_id(&key);
        let lang = vec![b"accept-language".to_vec()];
        let one = ENTRY_WEIGHT + b"a.test/p".len() as u64;
        // Two variants share the address and the names.
        ix.insert(id(1), p, &key, lang.clone(), 10, T);
        ix.insert(id(2), p, &key, lang, 10, T);
        assert_eq!(ix.index_bytes(), one + ENTRY_WEIGHT + 15 + NAME_WEIGHT);
        // Other names end both.
        ix.insert(id(3), p, &key, vec![b"accept".to_vec()], 10, T);
        assert_eq!(ix.index_bytes(), one + 6 + NAME_WEIGHT);
        ix.remove(&id(3));
        assert_eq!(ix.index_bytes(), 0);
        ix.insert(id(1), p, &key, Vec::new(), 10, T);
        ix.drop_primaries(&[p]);
        assert_eq!(ix.index_bytes(), 0);
        ix.insert(id(1), p, &key, Vec::new(), 10, T);
        ix.purge(&Matcher::new(PurgeScope::App).unwrap());
        assert_eq!(ix.index_bytes(), 0);
        ix.insert(id(1), p, &key, Vec::new(), 10, T);
        ix.evict_one();
        assert_eq!(ix.index_bytes(), 0);
        ix.insert(id(1), p, &key, Vec::new(), 10, T);
        ix.clear();
        assert_eq!(ix.index_bytes(), 0);
    }

    #[test]
    fn an_index_takes_what_the_others_leave_of_the_pool_and_never_less_than_its_part() {
        const POOL: u64 = 1 << 20;
        let pool = Arc::new(Pool::default());
        pool.limit.store(POOL, Ordering::Relaxed);
        let app = || {
            let mut ix = Index::sharing(INDEX_BYTES_MAX, pool.clone());
            ix.set_part(POOL / 4);
            ix
        };
        let (mut busy, mut other) = (app(), app());
        for n in 0..1000 {
            at(&mut busy, n, b"a.test", &long(n));
        }
        assert!(busy.index_bytes() > POOL * 9 / 10 && busy.index_bytes() <= POOL);
        // The pool is taken; the other still has its part.
        for n in 0..1000 {
            at(&mut other, n, b"b.test", &long(n));
        }
        assert!(other.index_bytes() > POOL / 5 && other.index_bytes() <= POOL / 4);
        // The first gives back what is over when it next stores.
        at(&mut busy, 1000, b"a.test", &long(1000));
        assert!(busy.index_bytes() + other.index_bytes() <= POOL);
        // What is gone is not counted.
        drop(other);
        busy.clear();
        assert_eq!(pool.used.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn entries_asked_for_twice_leave_room_for_new_ones_under_either_limit_of_the_index() {
        // The bytes of the index, with long addresses.
        let mut ix = Index::bounded(1 << 20);
        for n in 0..1000 {
            asked_twice(&mut ix, b"a.test", &long(n));
        }
        for n in 1000..1010 {
            at(&mut ix, n, b"a.test", &long(n));
        }
        assert!(ix.contains(&id(1000)), "a new copy is not the first to go");
        // A limit that shrinks, as when another app turns its cache on.
        for n in 2000..2200 {
            asked_twice(&mut ix, b"a.test", &long(n));
        }
        ix.set_part(1 << 18);
        ix.pool.limit.store(1 << 18, Ordering::Relaxed);
        ix.set_limits(u64::MAX, 0);
        at(&mut ix, 3000, b"a.test", &long(3000));
        assert!(ix.contains(&id(3000)), "a new copy is not the first to go");
        // The count of entries, with short ones.
        let mut ix = Index::default();
        for n in 0..MAX_ENTRIES as u32 {
            asked_twice(&mut ix, b"a.test", &n.to_le_bytes());
        }
        let first = MAX_ENTRIES as u32;
        for n in first..first + 10 {
            at(&mut ix, n, b"a.test", &n.to_le_bytes());
        }
        assert!(ix.contains(&id(first)), "a new copy is not the first to go");
    }

    /// The files of answers under `dir`.
    fn files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir.join("shop"))
            .unwrap()
            .flatten()
            .filter(|shard| shard.file_name() != "tmp")
            .map(|shard| std::fs::read_dir(shard.path()).unwrap().count())
            .sum()
    }

    #[test]
    fn an_index_read_back_at_a_start_keeps_to_its_bytes_and_deletes_the_other_files() {
        use crate::cache::key::{Bucket, PRIMARY_KEY_MAX, primary_key};
        use crate::cache::purge::PurgeScope;
        use crate::cache::store::{CacheHost, CacheLimits, Store};
        const LIMIT: u64 = 256 << 10;
        let dir = std::env::temp_dir().join(format!("wafio-cache-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let open = |limit| {
            let uid = nix::unistd::geteuid().as_raw();
            let host = CacheHost::open_bounded(&dir, uid, limit, u64::MAX).unwrap();
            host.commit(&[CacheLimits {
                app_id: "shop".into(),
                disk_bytes: 1 << 30,
                memory_bytes: 0,
                stale_if_error_s: 0,
            }]);
            assert!(host.wait_writable(std::time::Duration::from_secs(10)));
            host
        };
        // `store` takes any length of key, as an agent before the bound did.
        let store = |host: &CacheHost, target: &[u8]| {
            let app = host.app("shop").unwrap();
            let key = primary_key(false, b"a.test", target, Bucket::Identity, &[]);
            app.store(Store {
                purge_gen: app.purge_count(),
                id: file_id(&key, b""),
                primary: primary_id(&key),
                primary_len: key.len(),
                key,
                names: Vec::new(),
                head: StoredHead::default().encode().unwrap(),
                body: bytes::Bytes::from_static(b"x"),
                times: Times {
                    fresh_until: u64::MAX / 2,
                    ..T
                },
            })
            .unwrap();
        };
        let host = open(INDEX_BYTES_MAX);
        for n in 0..200 {
            store(&host, &long(n));
        }
        store(&host, &[b'/'; PRIMARY_KEY_MAX]);
        assert_eq!(files(&dir), 201);
        host.release();
        // A key over the bound goes at any limit.
        let host = open(INDEX_BYTES_MAX);
        assert_eq!((host.usage("shop").unwrap().0, files(&dir)), (200, 200));
        host.release();
        let mut kept = None;
        for _ in 0..2 {
            let host = open(LIMIT);
            let app = host.app("shop").unwrap();
            let (entries, bytes) = {
                let ix = app.index();
                (ix.len(), ix.index_bytes())
            };
            assert!(bytes <= LIMIT && bytes > LIMIT / 2, "{bytes}");
            assert!(entries > 0 && entries * 4000 < LIMIT as usize, "{entries}");
            assert_eq!(files(&dir), entries, "no file outlives its entry");
            assert_eq!(
                *kept.get_or_insert(entries),
                entries,
                "a start drops no more"
            );
            host.release();
        }
        let host = open(LIMIT);
        for n in 500..600 {
            store(&host, &long(n));
        }
        let app = host.app("shop").unwrap();
        assert!(app.index().index_bytes() <= LIMIT);
        assert_eq!(files(&dir), app.index().len());
        assert!(host.counters("shop").unwrap().evictions >= 100);
        host.purge("shop", PurgeScope::Prefix("/m.css")).unwrap();
        let ix = app.index();
        assert_eq!((ix.len(), ix.index_bytes()), (0, 0));
        drop(ix);
        assert_eq!(files(&dir), 0, "a purge finds everything that is stored");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
