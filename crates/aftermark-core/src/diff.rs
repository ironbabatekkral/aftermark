//! Compares two scans of the same places.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::Path;

use crate::places::Places;
use crate::scan::{Entry, Listing, Node, Scanner};
use crate::{Change, FileChange, FileKind};

pub fn compare(places: &Places, scanner: &Scanner, before: &[Listing], after: &[Listing]) -> Vec<FileChange> {
    let mut diff = Diff { places, scanner, out: Vec::new() };
    for ((root, before), after) in places.roots.iter().zip(before).zip(after) {
        diff.listing(&root.path, before, after);
    }
    diff.out
}

struct Diff<'a> {
    places: &'a Places,
    scanner: &'a Scanner<'a>,
    out: Vec<FileChange>,
}

impl Diff<'_> {
    fn listing(&mut self, folder: &Path, before: &Listing, after: &Listing) {
        match (before, after) {
            (Listing::Read(before), Listing::Read(after)) => self.entries(folder, before, after),
            (Listing::Missing, Listing::Read(after)) => {
                self.push(Change::Added, FileKind::Folder, folder, 0, 0, 0, true);
                for e in after {
                    self.added(&folder.join(&e.name), &e.node, true);
                }
            }
            (Listing::Read(before), Listing::Missing) => {
                self.push(Change::Removed, FileKind::Folder, folder, 0, 0, 0, false);
                for e in before {
                    self.removed(&folder.join(&e.name), &e.node);
                }
            }
            // One side is unknown: reporting its contents as new or gone would be a guess.
            _ => {}
        }
    }

    fn entries(&mut self, folder: &Path, before: &[Entry], after: &[Entry]) {
        let (mut gone, mut new) = (Vec::new(), Vec::new());
        let (mut b, mut a) = (before.iter().peekable(), after.iter().peekable());
        loop {
            let order = match (b.peek(), a.peek()) {
                (Some(x), Some(y)) => x.name.cmp(&y.name),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match order {
                Ordering::Less => gone.extend(b.next()),
                Ordering::Greater => new.extend(a.next()),
                Ordering::Equal => {
                    if let (Some(x), Some(y)) = (b.next(), a.next()) {
                        self.pair(folder, x, y);
                    }
                }
            }
        }

        // A name that only changed case is still the same file on Windows.
        if cfg!(windows) && !gone.is_empty() && !new.is_empty() {
            let fold = |e: &Entry| e.name.to_string_lossy().to_lowercase();
            let mut by_name: HashMap<String, &Entry> = gone.drain(..).map(|e| (fold(e), e)).collect();
            new.retain(|y| match by_name.remove(&fold(y)) {
                Some(x) => {
                    self.pair(folder, x, y);
                    false
                }
                None => true,
            });
            gone.extend(by_name.into_values());
        }
        for e in gone {
            self.removed(&folder.join(&e.name), &e.node);
        }
        for e in new {
            self.added(&folder.join(&e.name), &e.node, false);
        }
    }

    fn pair(&mut self, folder: &Path, before: &Entry, after: &Entry) {
        match (&before.node, &after.node) {
            (Node::File { size: s0, modified: m0 }, Node::File { size, modified }) => {
                if (s0, m0) != (size, modified) {
                    let path = folder.join(&after.name);
                    self.push(Change::Modified, FileKind::File, &path, *size, *s0, *modified, false);
                }
            }
            (Node::Folder(b), Node::Folder(a)) => self.listing(&folder.join(&after.name), b, a),
            (Node::Link, Node::Link) => {}
            (b, a) => {
                let path = folder.join(&after.name);
                self.removed(&path, b);
                self.added(&path, a, false);
            }
        }
    }

    fn added(&mut self, path: &Path, node: &Node, in_new_folder: bool) {
        let ours = in_new_folder || self.places.is_named(path);
        match node {
            Node::File { size, modified } => {
                self.push(Change::Added, FileKind::File, path, *size, 0, *modified, ours);
            }
            Node::Link => self.push(Change::Added, FileKind::Link, path, 0, 0, 0, ours),
            Node::Folder(listing) => {
                self.push(Change::Added, FileKind::Folder, path, 0, 0, 0, true);
                let scanned;
                let listing = if let Listing::Unscanned = listing {
                    scanned = self.scanner.list(path, false);
                    &scanned
                } else {
                    listing
                };
                if let Listing::Read(children) = listing {
                    for e in children {
                        self.added(&path.join(&e.name), &e.node, true);
                    }
                }
            }
        }
    }

    fn removed(&mut self, path: &Path, node: &Node) {
        match node {
            Node::File { size, .. } => self.push(Change::Removed, FileKind::File, path, 0, *size, 0, false),
            Node::Link => self.push(Change::Removed, FileKind::Link, path, 0, 0, 0, false),
            Node::Folder(listing) => {
                self.push(Change::Removed, FileKind::Folder, path, 0, 0, 0, false);
                if let Listing::Read(children) = listing {
                    for e in children {
                        self.removed(&path.join(&e.name), &e.node);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        change: Change,
        kind: FileKind,
        path: &Path,
        size: u64,
        old_size: u64,
        modified: u64,
        likely_ours: bool,
    ) {
        let path = path.to_string_lossy().into_owned();
        self.out.push(FileChange { change, kind, path, size, old_size, modified, likely_ours });
    }
}
