//! Authenticode checks.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use rayon::prelude::*;
use windows::Win32::Foundation::HWND;
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE, WinVerifyTrust,
};
use windows::core::PCWSTR;

use crate::{Change, FileChange, FileKind};

const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003_u32 as i32;
/// Enough for any installer worth reading about, without hashing gigabytes for a game.
const MOST_CHECKED: usize = 200;

/// The program and the executables it added that lack a valid signature.
pub fn unsigned(program: &Path, files: &[FileChange]) -> Vec<String> {
    let mut candidates = vec![program];
    candidates.extend(
        files
            .iter()
            .filter(|f| f.change == Change::Added && f.kind == FileKind::File)
            .map(|f| Path::new(&f.path))
            .filter(|p| *p != program)
            .filter(|p| is_executable(p))
            .take(MOST_CHECKED),
    );
    candidates
        .into_par_iter()
        .filter(|p| is_executable(p) && !ships_with_windows(p) && lacks_signature(p))
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn is_executable(path: &Path) -> bool {
    path.extension().is_some_and(|e| ["exe", "msi", "sys"].iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Windows signs its own files through catalogs, which a plain file check does not see.
fn ships_with_windows(path: &Path) -> bool {
    std::env::var_os("SystemRoot").is_some_and(|w| path.ancestors().any(|a| crate::places::same(a, Path::new(&w))))
}

fn lacks_signature(path: &Path) -> bool {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        // Keeps the promise that Aftermark itself does not go online by itself.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: every pointer refers to a local that outlives both calls; the second call frees the state.
    let status = unsafe {
        let status = WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        status
    };
    // A file that cannot be opened says nothing about its signature.
    status != 0 && status != CRYPT_E_FILE_ERROR
}
