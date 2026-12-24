//! Reads folder trees into memory. Links and junctions are recorded but never followed.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::UNIX_EPOCH;

use rayon::prelude::*;

use crate::places::{Places, same};

#[derive(Debug)]
pub enum Listing {
    Missing,
    /// Could not be read, so nothing can be said about its contents.
    Unreadable,
    /// Below the depth limit of a shallow root.
    Unscanned,
    Read(Vec<Entry>),
}

#[derive(Debug)]
pub struct Entry {
    pub name: OsString,
    pub node: Node,
}

#[derive(Debug)]
pub enum Node {
    File { size: u64, modified: u64 },
    Link,
    Folder(Listing),
}

pub struct Scanner<'a> {
    places: &'a Places,
    pub unreadable: AtomicU32,
}

impl<'a> Scanner<'a> {
    pub fn new(places: &'a Places) -> Self {
        Self { places, unreadable: AtomicU32::new(0) }
    }

    /// One listing per root, in root order.
    pub fn scan(&self) -> Vec<Listing> {
        self.unreadable.store(0, Ordering::Relaxed);
        self.places.roots.par_iter().map(|r| self.list(&r.path, r.shallow)).collect()
    }

    pub fn list(&self, folder: &Path, shallow: bool) -> Listing {
        let entries = match fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Listing::Missing,
            Err(_) => {
                self.unreadable.fetch_add(1, Ordering::Relaxed);
                return Listing::Unreadable;
            }
        };

        let mut found = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                self.unreadable.fetch_add(1, Ordering::Relaxed);
                return Listing::Unreadable;
            };
            let Ok(meta) = entry.metadata() else { continue };
            let node = if meta.is_symlink() {
                Node::Link
            } else if meta.is_dir() {
                Node::Folder(Listing::Unscanned)
            } else {
                Node::File { size: meta.len(), modified: modified_nanos(&meta) }
            };
            found.push(Entry { name: entry.file_name(), node });
        }

        if !shallow {
            found.retain(|e| {
                !matches!(e.node, Node::Folder(_)) || {
                    let path = folder.join(&e.name);
                    !self.places.skip.iter().any(|s| same(s, &path))
                }
            });
            found.par_iter_mut().for_each(|e| {
                if let Node::Folder(listing) = &mut e.node {
                    *listing = self.list(&folder.join(&e.name), false);
                }
            });
        }
        found.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Listing::Read(found)
    }
}

pub fn modified_nanos(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64)
}
