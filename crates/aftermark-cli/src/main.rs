use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aftermark_core::places::{Places, same};
use aftermark_core::runner::{self, Control, Phase, Request};
use aftermark_core::{Receipt, render, risk, sandbox, store, undo};
use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

/// Get a receipt for what any program changed on your PC.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a program and print its receipt. Without --sandbox the program runs for real, on this PC
    Run {
        /// Also look at this folder (repeatable)
        #[arg(long, value_name = "FOLDER")]
        watch: Vec<PathBuf>,
        /// Look at this folder only, instead of the usual install locations (repeatable)
        #[arg(long, value_name = "FOLDER", conflicts_with = "watch")]
        only: Vec<PathBuf>,
        /// Run it in a sandbox that cannot reach your files and is deleted afterwards
        #[arg(long, conflicts_with_all = ["watch", "only"])]
        sandbox: bool,
        /// Keep the sandbox offline
        #[arg(long, requires = "sandbox")]
        no_network: bool,
        /// Copy this folder into the sandbox and start there
        #[arg(long, requires = "sandbox", value_name = "FOLDER")]
        bring: Option<PathBuf>,
        /// Name shown on the receipt
        #[arg(long)]
        title: Option<String>,
        /// Save the receipt as an image too
        #[arg(long, value_name = "FILE")]
        png: Option<PathBuf>,
        /// Seconds to wait for processes the program leaves behind
        #[arg(long, default_value_t = 30, value_name = "SECONDS")]
        wait: u64,
        /// The program and its arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        program: Vec<OsString>,
    },
    /// List saved receipts
    List,
    /// Print a saved receipt
    Show {
        id: u32,
        /// List every changed file
        #[arg(long)]
        all: bool,
        /// Print the full record as JSON
        #[arg(long, conflicts_with = "all")]
        json: bool,
        /// Save the receipt as an image
        #[arg(long, value_name = "FILE")]
        png: Option<PathBuf>,
    },
    /// Explain what is worth a second look, and list every connection
    Risks {
        id: u32,
        /// Ask DNS who unnamed addresses belong to. This goes online
        #[arg(long)]
        lookup: bool,
    },
    /// Move the files a run added into quarantine. Shows a preview unless --yes is given
    Undo {
        id: u32,
        /// Move the files
        #[arg(long)]
        yes: bool,
        /// Include loose files in shared folders, which other programs may own
        #[arg(long)]
        all: bool,
        /// Go ahead even if the program registered an uninstaller, service or driver
        #[arg(long)]
        force: bool,
    },
    /// Put quarantined files back
    Restore { id: u32 },
}

fn main() -> ExitCode {
    sandbox::enter_if_asked();
    match dispatch(Cli::parse().command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aftermark: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(command: Cmd) -> Result<ExitCode> {
    match command {
        Cmd::Run { sandbox: true, no_network, bring, title, png, wait, program, .. } => {
            run_in_sandbox(!no_network, bring, title, png.as_deref(), wait, program)
        }
        Cmd::Run { watch, only, title, png, wait, program, .. } => {
            let places = if only.is_empty() {
                let mut named = watch;
                named.extend(project_folder());
                Places::standard(&named)?
            } else {
                Places::only(&only)?
            };
            if let Some(missing) = places.named.iter().find(|p| !p.is_dir()) {
                bail!("{} is not a folder", missing.display());
            }
            run(places, title, png.as_deref(), wait, program)
        }
        Cmd::List => {
            let receipts = store::list()?;
            if receipts.is_empty() {
                println!("No receipts yet. Make one with: aftermark run -- <program>");
            }
            for r in receipts {
                let undone = if undo::is_undone(r.id) { "  (undone)" } else { "" };
                println!(
                    "{:>4}  {}  {}{undone}",
                    r.id,
                    r.started.get(..16).unwrap_or(&r.started).replace('T', " "),
                    r.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Show { id, all, json, png } => {
            let receipt = store::load(id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                print!("{}", render::text(&receipt));
            }
            if all {
                println!();
                for f in &receipt.files {
                    println!("{} {}", render::mark(f.change), f.path);
                }
            }
            if let Some(path) = png {
                save_png(&receipt, &path)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Risks { id, lookup } => {
            let mut receipt = store::load(id)?;
            if lookup && receipt.activity.as_mut().is_some_and(|a| a.look_up_names() > 0) {
                store::update(&receipt)?;
            }
            print_risks(&receipt);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Undo { id, yes, all, force } => preview_or_undo(id, yes, all, force),
        Cmd::Restore { id } => {
            let report = undo::restore(id)?;
            println!("Put {} back.", render::files(report.moved));
            Ok(print_failures(&report))
        }
    }
}

/// The current folder, unless it is too broad to be a project.
fn project_folder() -> Option<PathBuf> {
    let here = std::env::current_dir().ok()?;
    let home = dirs::home_dir();
    let system = std::env::var_os("SystemRoot").map_or_else(|| "/usr".into(), PathBuf::from);
    let broad = here.parent().is_none()
        || home.is_some_and(|h| h.ancestors().any(|a| same(a, &here)))
        || here.ancestors().any(|a| same(a, &system));
    (!broad).then_some(here)
}

fn run(
    places: Places,
    title: Option<String>,
    png: Option<&Path>,
    wait: u64,
    mut program: Vec<OsString>,
) -> Result<ExitCode> {
    let (control, running) = stop_on_ctrl_c()?;
    let args = program.split_off(1);
    let request = Request {
        program: program.remove(0),
        args,
        title,
        folder: None,
        places,
        child_grace: Some(Duration::from_secs(wait)),
    };
    let receipt = runner::run(&request, &control, |phase| report_phase(phase, &running, wait))?;

    finish_run(&receipt, png)
}

fn stop_on_ctrl_c() -> Result<(Control, Arc<AtomicBool>)> {
    let control = Control::default();
    let running = Arc::new(AtomicBool::new(false));
    {
        // Ctrl+C reaches the program too. Stay alive so the receipt still gets printed.
        let (control, running) = (control.clone(), running.clone());
        ctrlc::set_handler(move || {
            if running.swap(false, Ordering::SeqCst) {
                control.finish();
            } else {
                std::process::exit(130);
            }
        })?;
    }
    Ok((control, running))
}

fn run_in_sandbox(
    network: bool,
    bring: Option<PathBuf>,
    title: Option<String>,
    png: Option<&Path>,
    wait: u64,
    mut program: Vec<OsString>,
) -> Result<ExitCode> {
    let (control, running) = stop_on_ctrl_c()?;
    let args = program.split_off(1);
    let request = sandbox::Request {
        program: program.remove(0),
        args,
        title,
        network,
        bring,
        child_grace: Some(Duration::from_secs(wait)),
    };
    let receipt = sandbox::run(&request, &control, |phase| report_phase(phase, &running, wait))?;
    finish_run(&receipt, png)
}

fn report_phase(phase: Phase, running: &AtomicBool, wait: u64) {
    running.store(matches!(phase, Phase::Running | Phase::WaitingForChildren), Ordering::SeqCst);
    match phase {
        Phase::LookingBefore => eprintln!("aftermark: looking at the starting state"),
        Phase::Running => {}
        Phase::WaitingForChildren => {
            eprintln!("aftermark: waiting up to {wait} s for processes it left running (Ctrl+C to stop waiting)");
        }
        Phase::LookingAfter => eprintln!("aftermark: looking again"),
    }
}

fn finish_run(receipt: &Receipt, png: Option<&Path>) -> Result<ExitCode> {
    // Standard output belongs to the program.
    eprintln!("\n{}", render::text(receipt));
    if let Some(path) = png {
        save_png(receipt, path)?;
    }
    let id = receipt.id;
    eprintln!("Every file: aftermark show {id} --all");
    eprintln!("Risks:      aftermark risks {id}");
    if !receipt.sandboxed {
        eprintln!("Undo:       aftermark undo {id}");
    }
    Ok(match receipt.exit_code {
        Some(0) | None => ExitCode::SUCCESS,
        Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
    })
}

fn print_risks(receipt: &Receipt) {
    let Some(activity) = &receipt.activity else {
        println!("This receipt was made before version 0.2, so risks and connections were not recorded.");
        return;
    };
    let findings = risk::findings(receipt);
    if findings.iter().all(|f| f.level == risk::Level::Info) {
        println!("{}\n", risk::NO_FINDINGS);
    }
    for f in findings {
        println!("{}: {}", f.level.label(), f.title);
        println!("  {}", f.why);
        for item in &f.items {
            println!("    {item}");
        }
        println!();
    }
    println!("Connections: {}", activity.connections.len());
    for c in &activity.connections {
        println!("  {} -> {} ({})", c.process, c.target(), c.address);
    }
    if activity.unnamed() > 0 {
        println!("  {} without a name. Try: aftermark risks {} --lookup", activity.unnamed(), receipt.id);
    }
    println!("Processes: {}", activity.processes.join(", "));
}

fn save_png(receipt: &Receipt, path: &Path) -> Result<()> {
    render::png(receipt, path)?;
    eprintln!("Saved {}", path.display());
    Ok(())
}

fn preview_or_undo(id: u32, yes: bool, all: bool, force: bool) -> Result<ExitCode> {
    const SHOWN: usize = 15;
    let receipt = store::load(id)?;
    if receipt.sandboxed {
        bail!("This ran in the sandbox, which is already gone, so there is nothing to undo");
    }
    if undo::is_undone(id) {
        bail!("Receipt {id} is already undone. Put the files back with: aftermark restore {id}");
    }
    let plan = undo::plan(&receipt, all);

    if !plan.installed.is_empty() {
        println!("This run installed: {}", plan.installed.join(", "));
        println!("Use its own uninstaller first. Moving its files would leave broken entries behind.\n");
        if yes && !force {
            bail!("Nothing was moved. Add --force to go ahead anyway");
        }
    }
    if yes {
        let report = undo::apply(id, &plan)?;
        println!("Moved {} to quarantine. To put back: aftermark restore {id}", render::files(report.moved));
        return Ok(print_failures(&report));
    }

    println!("Would move {} ({}) to quarantine:", render::files(plan.files.len()), render::size(plan.bytes));
    for path in plan.files.iter().take(SHOWN) {
        println!("  {path}");
    }
    if plan.files.len() > SHOWN {
        println!("  and {} more", plan.files.len() - SHOWN);
    }
    if !plan.kept.is_empty() {
        println!("Would leave {} alone:", render::files(plan.kept.len()));
        for (path, why) in plan.kept.iter().take(SHOWN) {
            println!("  {path} {why}");
        }
        if plan.kept.len() > SHOWN {
            println!("  and {} more", plan.kept.len() - SHOWN);
        }
    }
    println!("\nChanged and removed files, and registry entries, are not undone.");
    if !plan.files.is_empty() {
        println!("Nothing has moved yet. To go ahead: aftermark undo {id} --yes{}", if all { " --all" } else { "" });
    }
    Ok(ExitCode::SUCCESS)
}

fn print_failures(report: &undo::Report) -> ExitCode {
    for (path, why) in &report.failed {
        eprintln!("Could not move {path}: {why}");
    }
    if report.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
