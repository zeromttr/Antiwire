//! Bounded map whose entries each carry an expiry deadline.

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::time::Instant;

/// At most `capacity` entries, each dropped once its deadline passes.
///
/// Deadlines are kept in order beside the entries, so expiring and evicting the
/// soonest-to-expire entry are both `O(log n)`. Every entry has exactly one
/// deadline, including after it is refreshed. When the map is full, inserting
/// a new key evicts the entry closest to expiry, and of two that expire
/// together the one with the lesser key.
///
/// A deadline is any ordered value: an [`Instant`], one with a tie-break after
/// it, or a rank that only says which entry goes first.
#[derive(Debug)]
pub struct ExpiringMap<K, V, D = Instant> {
    entries: HashMap<K, (V, D)>,
    deadlines: BTreeSet<(D, K)>,
    capacity: usize,
}

impl<K: Clone + Eq + Hash + Ord, V, D: Copy + Ord> ExpiringMap<K, V, D> {
    /// A map that holds at most `capacity` entries. `usize::MAX` never evicts.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            deadlines: BTreeSet::new(),
            capacity,
        }
    }

    /// Drops every entry whose deadline is at or before `now`.
    pub fn expire(&mut self, now: D) {
        self.pop_expired(now).for_each(drop);
    }

    /// Removes and yields every entry whose deadline is at or before `now`, the
    /// soonest first. An entry the iterator is dropped before reaching stays.
    pub fn pop_expired(&mut self, now: D) -> impl Iterator<Item = (K, V)> {
        std::iter::from_fn(move || {
            let (deadline, _) = self.deadlines.first()?;
            if *deadline <= now {
                self.pop_soonest()
            } else {
                None
            }
        })
    }

    /// Removes the entry closest to its deadline, whether or not that has passed, and of two
    /// that expire together the one with the lesser key.
    pub fn pop_soonest(&mut self) -> Option<(K, V)> {
        let (_, key) = self.deadlines.pop_first()?;
        let (value, _) = self.entries.remove(&key)?;
        Some((key, value))
    }

    /// Removes and yields every entry, in no particular order.
    pub fn drain(&mut self) -> impl Iterator<Item = (K, V)> {
        self.deadlines.clear();
        self.entries.drain().map(|(key, (value, _))| (key, value))
    }

    /// Stores `value` under `key` until `expires_at`, replacing any earlier value.
    /// Returns the entry a full map evicted to make room, if it evicted one.
    pub fn insert(&mut self, key: K, value: V, expires_at: D) -> Option<(K, V)> {
        if let Some((stored, _)) = self.entries.get_mut(&key) {
            *stored = value;
            self.set_deadline(&key, expires_at);
            return None;
        }
        let evicted = if self.entries.len() >= self.capacity {
            self.pop_soonest()
        } else {
            None
        };
        self.deadlines.insert((expires_at, key.clone()));
        self.entries.insert(key, (value, expires_at));
        evicted
    }

    /// Removes `key` and its deadline.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let (key, (value, deadline)) = self.entries.remove_entry(key)?;
        self.deadlines.remove(&(deadline, key));
        Some(value)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(value, _)| value)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(value, _)| value)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// When `key` expires, if it is present.
    pub fn deadline(&self, key: &K) -> Option<D> {
        self.entries.get(key).map(|(_, deadline)| *deadline)
    }

    /// Moves `key`'s deadline to `expires_at`. Returns false when `key` is absent.
    pub fn set_deadline(&mut self, key: &K, expires_at: D) -> bool {
        let Some((_, deadline)) = self.entries.get_mut(key) else {
            return false;
        };
        let mut indexed = (std::mem::replace(deadline, expires_at), key.clone());
        self.deadlines.remove(&indexed);
        indexed.0 = expires_at;
        self.deadlines.insert(indexed);
        true
    }

    /// Keeps the entries `keep` returns true for and removes the rest, in no particular
    /// order. `keep` may change a kept entry's value and its deadline.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V, &mut D) -> bool) {
        let deadlines = &mut self.deadlines;
        self.entries.retain(|key, (value, deadline)| {
            let before = *deadline;
            let kept = keep(key, value, deadline);
            if !kept || *deadline != before {
                deadlines.remove(&(before, key.clone()));
                if kept {
                    deadlines.insert((*deadline, key.clone()));
                }
            }
            kept
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|(value, _)| value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(key, (value, _))| (key, value))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn expires_entries_at_their_deadline() {
        let now = Instant::now();
        let mut map = ExpiringMap::<u32, &str>::new(4);
        map.insert(1, "a", now + Duration::from_secs(1));
        map.insert(2, "b", now + Duration::from_secs(2));
        map.expire(now + Duration::from_secs(1));
        assert_eq!(map.get(&1), None);
        assert_eq!(map.get(&2), Some(&"b"));
        assert_eq!(map.deadlines.len(), map.len());
    }

    #[test]
    fn refreshing_keeps_one_deadline_per_entry() {
        let now = Instant::now();
        let mut map = ExpiringMap::<u32, u32>::new(4);
        map.insert(1, 10, now + Duration::from_secs(1));
        map.insert(1, 11, now + Duration::from_secs(5));
        assert!(map.set_deadline(&1, now + Duration::from_secs(3)));
        assert!(!map.set_deadline(&2, now));
        assert_eq!((map.len(), map.deadlines.len()), (1, 1));
        assert_eq!(map.get(&1), Some(&11));
        assert_eq!(map.deadline(&1), Some(now + Duration::from_secs(3)));
    }

    #[test]
    fn a_full_map_evicts_the_entry_closest_to_expiry() {
        let now = Instant::now();
        let mut map = ExpiringMap::<u32, char>::new(2);
        assert_eq!(map.insert(1, 'a', now + Duration::from_secs(9)), None);
        assert_eq!(map.insert(2, 'b', now + Duration::from_secs(1)), None);
        assert_eq!(
            map.insert(3, 'c', now + Duration::from_secs(5)),
            Some((2, 'b'))
        );
        assert!(map.contains_key(&1) && map.contains_key(&3));
        assert!(!map.contains_key(&2));
        // Replacing an existing key never evicts.
        assert_eq!(map.insert(1, 'd', now + Duration::from_secs(2)), None);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn of_entries_that_expire_together_a_full_map_evicts_the_lesser_key() {
        let mut map = ExpiringMap::<u32, (), u64>::new(3);
        for key in [7, 3, 5] {
            map.insert(key, (), 10);
        }
        map.insert(1, (), 10);
        assert!(!map.contains_key(&3));
        assert!([1, 5, 7].iter().all(|key| map.contains_key(key)));
    }

    #[test]
    fn removing_an_entry_removes_its_deadline() {
        let mut map = ExpiringMap::<u32, &str, u64>::new(4);
        map.insert(1, "a", 10);
        map.insert(2, "b", 20);
        assert_eq!(map.remove(&1), Some("a"));
        assert_eq!(map.remove(&1), None);
        assert_eq!((map.len(), map.deadlines.len()), (1, 1));
        // The removed entry's deadline expires nothing that is still there.
        map.expire(10);
        assert_eq!(map.get(&2), Some(&"b"));
    }

    #[test]
    fn pop_expired_yields_what_is_due_soonest_first_and_keeps_the_rest() {
        let mut map = ExpiringMap::<u32, &str, u64>::new(4);
        map.insert(1, "late", 30);
        map.insert(2, "due", 20);
        map.insert(3, "first", 10);
        assert_eq!(map.pop_expired(9).next(), None);
        let due: Vec<_> = map.pop_expired(20).collect();
        assert_eq!(due, [(3, "first"), (2, "due")]);
        assert_eq!((map.len(), map.deadlines.len()), (1, 1));
        assert_eq!(map.deadline(&1), Some(30));
    }

    /// What `retain` removes loses its deadline, and a kept entry it moves expires and
    /// makes room by its new one.
    #[test]
    fn retaining_removes_entries_and_moves_deadlines() {
        let mut map = ExpiringMap::<u32, &str, u64>::new(4);
        map.insert(1, "a", 10);
        map.insert(2, "b", 20);
        map.insert(3, "c", 30);
        map.retain(|key, value, deadline| {
            match key {
                1 => *deadline = 40,
                2 => return false,
                _ => *value = "C",
            }
            true
        });
        assert_eq!((map.len(), map.deadlines.len()), (2, 2));
        assert_eq!(map.get(&2), None);
        assert_eq!((map.deadline(&1), map.get(&3)), (Some(40), Some(&"C")));
        let due: Vec<_> = map.pop_expired(u64::MAX).collect();
        assert_eq!(due, [(3, "C"), (1, "a")]);
    }

    #[test]
    fn draining_yields_every_entry_and_leaves_no_deadline() {
        let mut map = ExpiringMap::<u32, &str, u64>::new(4);
        map.insert(1, "a", 30);
        map.insert(2, "b", 20);
        let mut drained: Vec<_> = map.drain().collect();
        drained.sort_unstable();
        assert_eq!(drained, [(1, "a"), (2, "b")]);
        assert_eq!((map.len(), map.deadlines.len()), (0, 0));
    }
}
