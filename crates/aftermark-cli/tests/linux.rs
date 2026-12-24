//! End-to-end runs of the command line tool, including the sandbox, on a real Linux system.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

struct Bench {
    /// Not under /tmp, which is often a tmpfs and cannot always hold overlays.
    folder: TempDir,
}

impl Bench {
    fn new() -> Self {
        let bench = Self { folder: TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap() };
        fs::create_dir(bench.path().join("work")).unwrap();
        bench
    }

    fn path(&self) -> &Path {
        self.folder.path()
    }

    fn aftermark(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_aftermark"))
            .args(args)
            .current_dir(self.path().join("work"))
            .env("AFTERMARK_HOME", self.path().join("home"))
            .env("AFTERMARK_TEST_TOKEN", "secret")
            .output()
            .unwrap()
    }

    fn sandboxed(&self, extra: &[&str], script: &str) -> Output {
        let mut args = vec!["run", "--sandbox"];
        args.extend(extra);
        args.extend(["--", "sh", "-c", script]);
        let out = self.aftermark(&args);
        assert!(self.path().join("home/receipts/0001.json").exists(), "{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn json(&self) -> String {
        String::from_utf8(self.aftermark(&["show", "1", "--json"]).stdout).unwrap()
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().into()
}

#[test]
fn a_normal_run_reports_files_exit_code_and_can_be_undone() {
    let b = Bench::new();
    let made = b.path().join("work/dir/made");
    let out = b.aftermark(&["run", "--only", ".", "--", "sh", "-c", "mkdir dir; echo hi > dir/made; exit 7"]);
    assert_eq!(out.status.code(), Some(7), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(b.json().contains(made.to_str().unwrap()));
    assert!(b.aftermark(&["undo", "1", "--yes"]).status.success());
    assert!(!made.exists());
    assert!(b.aftermark(&["restore", "1"]).status.success());
    assert_eq!(fs::read_to_string(made).unwrap(), "hi\n");
}

#[test]
fn a_program_cannot_hide_by_detaching() {
    let b = Bench::new();
    b.aftermark(&["run", "--only", ".", "--", "sh", "-c", "setsid sh -c 'sleep 1; echo x > late' >/dev/null 2>&1 &"]);
    assert!(b.json().contains("work/late"));
}

#[test]
fn a_setuid_program_is_a_warning() {
    let b = Bench::new();
    b.aftermark(&["run", "--only", ".", "--", "sh", "-c", "cp /bin/true tool; chmod 4755 tool"]);
    assert!(stdout(&b.aftermark(&["risks", "1"])).contains("Warning: Changed who can act as root"));
}

#[test]
fn an_installer_believes_it_changed_the_system() {
    let b = Bench::new();
    let out = b.sandboxed(
        &[],
        "echo '#!/bin/sh' > /usr/local/bin/aftermark-test && chmod +x /usr/local/bin/aftermark-test \
         && mkdir -p /opt/aftermark-test /etc/systemd/system && echo x > /etc/systemd/system/aftermark-test.service \
         && aftermark-test && id -u && exit 4",
    );
    assert_eq!((stdout(&out).as_str(), out.status.code()), ("0", Some(4)));
    let json = b.json();
    assert!(json.contains("/usr/local/bin/aftermark-test") && json.contains("/opt/aftermark-test"));
    assert!(json.contains(r#""kind": "service""#), "{json}");
    assert!(!Path::new("/usr/local/bin/aftermark-test").exists());
    assert!(!Path::new("/etc/systemd/system/aftermark-test.service").exists());
    // Nothing is left on disk either.
    assert_eq!(fs::read_dir(b.path().join("home/sandbox")).unwrap().count(), 0);
}

#[test]
fn dpkg_can_install_into_the_sandbox() {
    if !Path::new("/usr/bin/dpkg-deb").exists() {
        return;
    }
    let b = Bench::new();
    let tree = b.path().join("tree");
    fs::create_dir_all(tree.join("DEBIAN")).unwrap();
    fs::create_dir_all(tree.join("usr/bin")).unwrap();
    let control =
        "Package: aftermark-test\nVersion: 1\nArchitecture: all\nMaintainer: a <a@example.com>\nDescription: a\n";
    fs::write(tree.join("DEBIAN/control"), control).unwrap();
    fs::write(tree.join("usr/bin/aftermark-test"), "x").unwrap();
    let project = b.path().join("project");
    fs::create_dir(&project).unwrap();
    let built =
        Command::new("dpkg-deb").args(["--root-owner-group", "-b"]).arg(&tree).arg(project.join("a.deb")).output();
    assert!(built.unwrap().status.success());

    let out = b.sandboxed(&["--bring", project.to_str().unwrap()], "dpkg -i a.deb");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let json = b.json();
    assert!(json.contains("/usr/bin/aftermark-test") && json.contains(r#""kind": "program""#), "{json}");
    assert!(!Path::new("/usr/bin/aftermark-test").exists());
}

#[test]
fn removing_a_system_file_is_reported_and_not_real() {
    let b = Bench::new();
    b.sandboxed(&[], "rm /etc/hostname");
    assert!(b.json().contains("/etc/hostname") && b.json().contains(r#""change": "removed""#));
    assert!(Path::new("/etc/hostname").exists());
}

#[test]
fn the_users_files_and_environment_are_out_of_reach() {
    let b = Bench::new();
    let secret = b.path().join("work/secret");
    fs::write(&secret, "secret").unwrap();
    let script =
        format!("cat {0} 2>/dev/null; echo x > {0} 2>/dev/null; echo $AFTERMARK_TEST_TOKEN; ls -A ~", secret.display());
    assert_eq!(stdout(&b.sandboxed(&[], &script)), "Work");
    assert_eq!(fs::read_to_string(secret).unwrap(), "secret");
}

#[test]
fn rights_that_could_open_the_sandbox_are_gone() {
    let b = Bench::new();
    let script = "mount -t tmpfs x /mnt 2>/dev/null && echo MOUNT; unshare -U true 2>/dev/null && echo NAMESPACE; \
        echo 1 > /proc/sys/user/max_user_namespaces 2>/dev/null && unshare -U true 2>/dev/null && echo REOPENED; \
        echo x > /bin/x 2>/dev/null; cat /etc/shadow 2>/dev/null; grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status; \
        ls /proc | grep -c '^[0-9]'";
    let out = stdout(&b.sandboxed(&[], script));
    let lines: Vec<Vec<&str>> = out.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lines[0], ["CapEff:", "00000000000000db"], "{out}");
    assert_eq!(lines[1], ["CapBnd:", "00000000000000db"]);
    assert_eq!(lines[2], ["NoNewPrivs:", "1"]);
    assert_eq!(lines[3], ["Seccomp:", "2"]);
    // Only the sandbox's own processes are visible.
    assert!(lines[4][0].parse::<u32>().unwrap() < 8, "{out}");
}

#[test]
fn no_network_leaves_only_an_inactive_loopback() {
    let b = Bench::new();
    let out = b
        .sandboxed(&["--no-network"], "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; tail -n +2 /proc/net/route");
    assert_eq!(stdout(&out), "lo");
}

#[test]
fn a_brought_folder_is_a_copy() {
    let b = Bench::new();
    let project = b.path().join("project");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("data"), "original").unwrap();
    let out = b.sandboxed(&["--bring", project.to_str().unwrap()], "cat data; echo changed > data");
    assert_eq!(stdout(&out), "original");
    assert_eq!(fs::read_to_string(project.join("data")).unwrap(), "original");
}

#[test]
fn leftovers_inside_end_with_the_sandbox() {
    let b = Bench::new();
    b.sandboxed(&["--wait", "0"], "sleep 61.5 >/dev/null 2>&1 & sleep 0.3");
    let left = Command::new("pgrep").args(["-f", "sleep 61.5"]).output().unwrap();
    assert!(!left.status.success(), "{}", stdout(&left));
}
