//! End-to-end runs against real folders and processes.

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aftermark_core::places::Places;
use aftermark_core::runner::{Control, Phase, Request, run};
use aftermark_core::{Change, FileKind, Receipt, store, undo};
use tempfile::TempDir;

fn isolate() {
    static HOME: OnceLock<TempDir> = OnceLock::new();
    HOME.get_or_init(|| {
        let home = TempDir::new().unwrap();
        // SAFETY: set once, before any test reads the environment through the library.
        unsafe { std::env::set_var("AFTERMARK_HOME", home.path()) };
        home
    });
}

fn request(folder: &Path, script: &str) -> Request {
    let bat = folder.with_extension("bat");
    fs::write(&bat, format!("@echo off\r\n{script}\r\n")).unwrap();
    Request {
        program: bat.into(),
        args: Vec::new(),
        title: None,
        folder: Some(folder.into()),
        places: Places::only(&[folder.into()]).unwrap(),
        child_grace: None,
    }
}

fn run_script(folder: &Path, script: &str) -> Receipt {
    run(&request(folder, script), &Control::default(), |_| {}).unwrap()
}

/// A folder inside a temp dir, so the script file can sit next to it, unwatched.
fn workspace() -> (TempDir, PathBuf) {
    isolate();
    let temp = TempDir::new().unwrap();
    let folder = temp.path().join("work");
    fs::create_dir(&folder).unwrap();
    (temp, folder)
}

fn has(r: &Receipt, change: Change, kind: FileKind, path: &Path) -> bool {
    r.files.iter().any(|f| f.change == change && f.kind == kind && Path::new(&f.path) == path)
}

#[test]
fn reports_added_changed_and_removed_files() {
    let (_temp, dir) = workspace();
    fs::write(dir.join("edit.txt"), "one").unwrap();
    fs::write(dir.join("gone.txt"), "bye").unwrap();
    fs::write(dir.join("same.txt"), "same").unwrap();

    let r = run_script(
        &dir,
        "echo longer text>edit.txt\r\ndel gone.txt\r\nmkdir sub\\deep\r\necho hi>sub\\deep\\new.txt\r\nexit /b 3",
    );

    assert_eq!(r.exit_code, Some(3));
    assert!(has(&r, Change::Modified, FileKind::File, &dir.join("edit.txt")));
    assert!(has(&r, Change::Removed, FileKind::File, &dir.join("gone.txt")));
    assert!(has(&r, Change::Added, FileKind::Folder, &dir.join("sub")));
    assert!(has(&r, Change::Added, FileKind::File, &dir.join(r"sub\deep\new.txt")));
    assert!(!r.files.iter().any(|f| f.path.ends_with("same.txt")));
    assert_eq!(store::load(r.id).unwrap().files.len(), r.files.len());
}

#[test]
fn a_case_only_rename_is_not_a_new_file() {
    let (_temp, dir) = workspace();
    fs::write(dir.join("Readme.txt"), "x").unwrap();
    let r = run_script(&dir, "ren Readme.txt README.txt");
    assert!(r.files.is_empty(), "{:?}", r.files);
}

#[test]
fn undo_moves_new_files_out_and_restore_brings_them_back() {
    let (_temp, dir) = workspace();
    fs::write(dir.join("mine.txt"), "mine").unwrap();
    let r = run_script(&dir, "mkdir app\r\necho data>app\\a.txt\r\necho loose>b.txt");

    let report = undo::apply(r.id, &undo::plan(&r, false)).unwrap();
    assert_eq!((report.moved, report.failed.len()), (2, 0));
    assert!(!dir.join("app").exists());
    assert!(!dir.join("b.txt").exists());
    assert_eq!(fs::read_to_string(dir.join("mine.txt")).unwrap(), "mine");
    assert!(undo::apply(r.id, &undo::plan(&r, false)).is_err(), "a second undo must not run");

    let report = undo::restore(r.id).unwrap();
    assert_eq!((report.moved, report.failed.len()), (2, 0));
    assert_eq!(fs::read_to_string(dir.join(r"app\a.txt")).unwrap().trim(), "data");
    assert!(!undo::is_undone(r.id));
}

#[test]
fn undo_leaves_files_edited_after_the_run() {
    let (_temp, dir) = workspace();
    let r = run_script(&dir, "mkdir app\r\necho a>app\\a.txt\r\necho b>app\\b.txt");
    fs::write(dir.join(r"app\a.txt"), "my own work").unwrap();
    fs::write(dir.join(r"app\later.txt"), "added by hand").unwrap();

    let plan = undo::plan(&r, false);
    assert_eq!(plan.kept.len(), 1);
    undo::apply(r.id, &plan).unwrap();
    assert_eq!(fs::read_to_string(dir.join(r"app\a.txt")).unwrap(), "my own work");
    assert!(dir.join(r"app\later.txt").exists());
    assert!(!dir.join(r"app\b.txt").exists());
}

#[test]
fn restore_never_overwrites_a_newer_file() {
    let (_temp, dir) = workspace();
    let r = run_script(&dir, "echo old>a.txt");
    undo::apply(r.id, &undo::plan(&r, false)).unwrap();
    fs::write(dir.join("a.txt"), "newer").unwrap();

    let report = undo::restore(r.id).unwrap();
    assert_eq!((report.moved, report.failed.len()), (0, 1));
    assert_eq!(fs::read_to_string(dir.join("a.txt")).unwrap(), "newer");

    // The stored copy is still there once the way is clear.
    fs::remove_file(dir.join("a.txt")).unwrap();
    assert_eq!(undo::restore(r.id).unwrap().moved, 1);
    assert_eq!(fs::read_to_string(dir.join("a.txt")).unwrap().trim(), "old");
}

#[test]
fn loose_files_in_shared_folders_need_the_all_switch() {
    let (_temp, dir) = workspace();
    let mut r = run_script(&dir, "echo x>loose.txt");
    r.files[0].likely_ours = false;
    assert!(undo::plan(&r, false).files.is_empty());
    assert_eq!(undo::plan(&r, true).files.len(), 1);
}

#[test]
fn junctions_are_not_followed() {
    let (temp, dir) = workspace();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious.txt"), "keep").unwrap();

    let r = run_script(&dir, "mklink /J link ..\\outside >nul");
    assert!(has(&r, Change::Added, FileKind::Link, &dir.join("link")));
    assert!(!r.files.iter().any(|f| f.path.contains("precious")));
}

#[test]
fn waits_for_children_that_outlive_the_program() {
    let (_temp, dir) = workspace();
    let r = run_script(&dir, "start \"\" /b cmd /c \"ping -n 3 127.0.0.1 >nul & echo late>late.txt\"");
    assert!(has(&r, Change::Added, FileKind::File, &dir.join("late.txt")));
    assert!(!r.stopped_early);
}

#[test]
fn finishing_early_does_not_wait_for_the_program() {
    let (_temp, dir) = workspace();
    let control = Control::default();
    let clock = Instant::now();
    let r = run(&request(&dir, "ping -n 8 127.0.0.1 >nul"), &control, |phase| {
        if phase == Phase::Running {
            control.finish();
        }
    })
    .unwrap();
    assert!(r.stopped_early);
    assert_eq!(r.exit_code, None);
    assert!(clock.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_missing_program_leaves_no_receipt() {
    let (_temp, dir) = workspace();
    let mut request = request(&dir, "");
    request.program = "no-such-program-aftermark".into();
    let error = run(&request, &Control::default(), |_| {}).unwrap_err();
    assert!(error.to_string().contains("no-such-program-aftermark"));
}

#[test]
fn a_quiet_run_says_so() {
    let (_temp, dir) = workspace();
    let mut r = run_script(&dir, "rem nothing");
    r.system.clear();
    assert!(aftermark_core::render::text(&r).contains("Nothing changed"));
}
