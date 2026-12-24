//! Checks that the sandbox holds, using real processes.

#![cfg(windows)]

use std::fs;
use std::path::Path;

use aftermark_core::runner::{Control, Phase};
use aftermark_core::sandbox::{Request, run};
use aftermark_core::{Receipt, undo};
use tempfile::TempDir;

fn request(folder: &Path, script: &str) -> Request {
    let bat = folder.join("test.bat");
    fs::write(&bat, format!("@echo off\r\n{script}\r\n")).unwrap();
    Request { program: bat.into(), args: Vec::new(), title: None, network: false, bring: None, child_grace: None }
}

fn isolate() {
    static HOME: std::sync::OnceLock<TempDir> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let home = TempDir::new().unwrap();
        // SAFETY: set once, before any test reads the environment through the library.
        unsafe { std::env::set_var("AFTERMARK_HOME", home.path()) };
        home
    });
}

fn run_script(folder: &Path, script: &str) -> Receipt {
    isolate();
    run(&request(folder, script), &Control::default(), |_| {}).unwrap()
}

fn wrote(r: &Receipt, name: &str) -> bool {
    r.files.iter().any(|f| f.path.ends_with(name))
}

#[test]
fn writes_inside_are_reported_and_then_deleted() {
    let temp = TempDir::new().unwrap();
    let r = run_script(temp.path(), "echo hi>made.txt\r\necho %CD%>where.txt\r\nexit /b 5");
    assert_eq!(r.exit_code, Some(5));
    assert!(r.files.iter().any(|f| f.path == r"sandbox:\Work\made.txt"), "{:?}", r.files);
    assert!(r.sandboxed);
    assert!(undo::plan(&r, true).files.is_empty());
}

#[test]
fn the_users_files_cannot_be_read_or_changed() {
    let temp = TempDir::new().unwrap();
    let secret = temp.path().join("secret.txt");
    fs::write(&secret, "secret").unwrap();
    let outside = temp.path().join("outside.txt");
    let script = format!(
        "type \"{0}\" >nul 2>nul && echo x>READ\r\necho x>\"{1}\" 2>nul\r\ndel \"{0}\" 2>nul\r\necho x>RAN",
        secret.display(),
        outside.display()
    );
    let r = run_script(temp.path(), &script);
    assert!(wrote(&r, "RAN"), "the script did not run: {:?}", r.files);
    assert!(!wrote(&r, "READ"));
    assert!(!outside.exists());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "secret");
}

#[test]
fn the_registry_and_environment_of_the_user_stay_out_of_reach() {
    let temp = TempDir::new().unwrap();
    // SAFETY: a name nothing else reads.
    unsafe { std::env::set_var("AFTERMARK_TEST_TOKEN", "secret") };
    let key = r"HKCU\Software\AftermarkSandboxTest";
    let script = format!(
        "reg add {key} /f >nul 2>nul && echo x>REGISTRY\r\nif defined AFTERMARK_TEST_TOKEN echo x>TOKEN\r\necho x>RAN"
    );
    let r = run_script(temp.path(), &script);
    let leaked = std::process::Command::new("reg").args(["query", key]).output().unwrap().status.success();
    if leaked {
        std::process::Command::new("reg").args(["delete", key, "/f"]).output().unwrap();
    }
    assert!(wrote(&r, "RAN"));
    assert!(!leaked && !wrote(&r, "TOKEN"));
}

#[test]
fn no_network_means_no_network() {
    let temp = TempDir::new().unwrap();
    let r = run_script(temp.path(), "curl -s -m 5 -o page.html http://1.1.1.1 && echo x>ONLINE\r\necho x>RAN");
    assert!(wrote(&r, "RAN"));
    assert!(!wrote(&r, "ONLINE"));
}

#[test]
fn a_brought_folder_is_a_copy() {
    isolate();
    let temp = TempDir::new().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(project.join("sub")).unwrap();
    fs::write(project.join(r"sub\data.txt"), "original").unwrap();
    let mut request = request(temp.path(), "type sub\\data.txt >copy.txt\r\necho changed>sub\\data.txt");
    request.bring = Some(project.clone());
    let r = run(&request, &Control::default(), |_| {}).unwrap();
    assert!(wrote(&r, "copy.txt") && wrote(&r, "data.txt"));
    assert_eq!(fs::read_to_string(project.join(r"sub\data.txt")).unwrap(), "original");
}

#[test]
fn finishing_early_ends_what_is_left_inside() {
    isolate();
    let temp = TempDir::new().unwrap();
    let control = Control::default();
    let mut request = request(temp.path(), "ping -n 20 127.0.0.1 >nul\r\necho x>LATE");
    request.title = Some("early".into());
    let r = run(&request, &control, |phase| {
        if phase == Phase::Running {
            control.finish();
        }
    })
    .unwrap();
    assert!(r.stopped_early && !wrote(&r, "LATE"));
}

/// A copy of a Windows program with one field of its header changed.
fn altered_program(folder: &Path, change: impl FnOnce(&mut Vec<u8>, usize)) -> std::path::PathBuf {
    let mut bytes = fs::read(r"C:\Windows\System32\whoami.exe").unwrap();
    let header = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
    change(&mut bytes, header);
    let path = folder.join("altered.exe");
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn a_program_fixed_in_memory_gets_a_clear_refusal() {
    isolate();
    let temp = TempDir::new().unwrap();
    let mut request = request(temp.path(), "");
    request.program = altered_program(temp.path(), |bytes, header| {
        // IMAGE_FILE_RELOCS_STRIPPED, and an empty relocation directory.
        bytes[header + 22] |= 1;
        bytes[header + 24 + 152..header + 24 + 160].fill(0);
    })
    .into();
    let error = run(&request, &Control::default(), |_| {}).unwrap_err().to_string();
    assert!(error.contains("fixed place in memory") && error.contains("Nothing ran"), "{error}");
}

#[test]
fn windows_own_programs_are_not_called_unsigned() {
    isolate();
    let temp = TempDir::new().unwrap();
    let mut request = request(temp.path(), "");
    request.program = "C:/Windows/System32/whoami.exe".into();
    let r = run(&request, &Control::default(), |_| {}).unwrap();
    assert!(r.unsigned.is_empty(), "{:?}", r.unsigned);
}
