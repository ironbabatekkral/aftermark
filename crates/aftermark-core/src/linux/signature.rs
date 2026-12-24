//! Linux has no common signature for loose executables, so there is nothing to check.

use std::path::Path;

use crate::FileChange;

pub(crate) fn unsigned(_: &Path, _: &[FileChange]) -> Vec<String> {
    Vec::new()
}
