//! State fields that remember what a write changed.
//!
//! The writer keeps two copies of the [`State`](super::State): the one readers see and a spare it
//! edits next. Before editing the spare it catches up with the published copy by copying only
//! what the previous write changed (see `context/write/mod.rs`). These wrappers record that: a
//! [`TrackedMap`] the keys a write inserted, changed or removed, a [`Tracked`] value whether it
//! was written at all. Both read as their inner value through `Deref`; every mutation goes
//! through a method or `DerefMut` that records it, so a write cannot skip the record. Never
//! assign a whole tracked field (`state.x = ...` drops the record): use `assign` / `*state.x =`.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::collections::hash_map::Iter;
use std::fmt;
use std::hash::Hash;
use std::mem;
use std::ops::{Deref, DerefMut};

/// What one write changed in a [`TrackedMap`].
#[derive(Debug)]
pub struct KeyChanges<K> {
    keys: Vec<K>,
    all: bool,
}

impl<K> Default for KeyChanges<K> {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            all: false,
        }
    }
}

impl<K> KeyChanges<K> {
    /// Forgets the changes, keeping the buffer for the next write.
    fn clear(&mut self) {
        self.keys.clear();
        self.all = false;
    }
}

/// A `HashMap` that records the keys each write touches.
pub struct TrackedMap<K, V> {
    map: HashMap<K, V>,
    changes: KeyChanges<K>,
}

impl<K, V> Default for TrackedMap<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            changes: KeyChanges::default(),
        }
    }
}

/// A copy starts with no changes recorded: it is a new baseline.
impl<K: Clone, V: Clone> Clone for TrackedMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            map: self.map.clone(),
            changes: KeyChanges::default(),
        }
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TrackedMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.map.fmt(f)
    }
}

impl<K, V> Deref for TrackedMap<K, V> {
    type Target = HashMap<K, V>;

    #[inline]
    fn deref(&self) -> &HashMap<K, V> {
        &self.map
    }
}

impl<'a, K, V> IntoIterator for &'a TrackedMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: Eq + Hash + Clone, V> TrackedMap<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.changes.keys.push(key.clone());
        self.map.insert(key, value)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (key, value) = self.map.remove_entry(key)?;
        self.changes.keys.push(key);
        Some(value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let owned = self.map.get_key_value(key)?.0.clone();
        self.changes.keys.push(owned);
        self.map.get_mut(key)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let Self { map, changes } = self;
        map.retain(|key, value| {
            let kept = keep(key, value);
            if !kept {
                changes.keys.push(key.clone());
            }
            kept
        });
    }

    pub fn extend(&mut self, entries: impl IntoIterator<Item = (K, V)>) {
        for (key, value) in entries {
            self.insert(key, value);
        }
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.changes.all = true;
    }

    /// Replaces the whole content.
    pub fn assign(&mut self, map: HashMap<K, V>) {
        self.map = map;
        self.changes.all = true;
    }

    pub fn shrink_to_fit(&mut self) {
        self.map.shrink_to_fit();
    }

    /// Hands this write's changes to `into` (cleared first); this map keeps `into`'s old buffer.
    pub(crate) fn take_changes(&mut self, into: &mut KeyChanges<K>) {
        into.clear();
        mem::swap(&mut self.changes, into);
    }

    /// Makes this map equal to `from` given what changed there since both were equal.
    pub(crate) fn catch_up(&mut self, from: &Self, changes: &KeyChanges<K>)
    where
        V: Clone,
    {
        if changes.all {
            self.map.clone_from(&from.map);
            return;
        }
        for key in &changes.keys {
            match (from.map.get(key), self.map.get_mut(key)) {
                (Some(value), Some(slot)) => slot.clone_from(value),
                (Some(value), None) => {
                    self.map.insert(key.clone(), value.clone());
                }
                (None, _) => {
                    self.map.remove(key);
                }
            }
        }
    }
}

/// A value that records whether a write touched it (any `&mut` access counts).
#[derive(Default)]
pub struct Tracked<T> {
    value: T,
    written: bool,
}

/// A copy starts with no changes recorded: it is a new baseline.
impl<T: Clone> Clone for Tracked<T> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            written: false,
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Tracked<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.value.fmt(f)
    }
}

impl<T> Deref for Tracked<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Tracked<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        self.written = true;
        &mut self.value
    }
}

impl<T: Clone> Tracked<T> {
    /// Whether this write touched the value; resets the record.
    pub(crate) fn take_written(&mut self) -> bool {
        mem::take(&mut self.written)
    }

    /// Makes this value equal to `from` when it was written there.
    pub(crate) fn catch_up(&mut self, from: &Self, written: bool) {
        if written {
            self.value.clone_from(&from.value);
        }
    }
}
