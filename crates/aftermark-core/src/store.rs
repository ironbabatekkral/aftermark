//! Receipts on disk, one JSON file each.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::Receipt;

/// The part of a receipt needed for a list.
#[derive(Debug, Clone, Deserialize)]
pub struct Header {
    pub id: u32,
    pub title: String,
    pub started: String,
    #[serde(default)]
    pub sandboxed: bool,
}

/// `%LOCALAPPDATA%\Aftermark` or `~/.local/share/Aftermark`, or `AFTERMARK_HOME` when set.
pub fn home() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("AFTERMARK_HOME") {
        return Ok(home.into());
    }
    Ok(dirs::data_local_dir().context("The system did not report a data folder")?.join("Aftermark"))
}

fn receipts() -> Result<PathBuf> {
    Ok(home()?.join("receipts"))
}

pub(crate) fn save_new(receipt: &mut Receipt) -> Result<()> {
    let folder = receipts()?;
    fs::create_dir_all(&folder)?;
    let mut id = ids()?.into_iter().max().unwrap_or(0) + 1;
    let file = loop {
        // `create_new` settles the race between two runs that end together.
        match File::create_new(folder.join(format!("{id:04}.json"))) {
            Ok(file) => break file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => id += 1,
            Err(e) => return Err(e).context("Cannot save the receipt"),
        }
    };
    receipt.id = id;
    let mut out = BufWriter::new(file);
    serde_json::to_writer(&mut out, receipt)?;
    out.flush()?;
    Ok(())
}

/// Replaces a saved receipt.
pub fn update(receipt: &Receipt) -> Result<()> {
    let folder = receipts()?;
    let temporary = folder.join(format!("{:04}.tmp", receipt.id));
    fs::write(&temporary, serde_json::to_vec(receipt)?)?;
    fs::rename(&temporary, folder.join(format!("{:04}.json", receipt.id))).context("Cannot save the receipt")
}

pub fn load(id: u32) -> Result<Receipt> {
    let path = receipts()?.join(format!("{id:04}.json"));
    let file = File::open(path).with_context(|| format!("There is no receipt {id}"))?;
    serde_json::from_reader(BufReader::new(file)).with_context(|| format!("Receipt {id} is damaged"))
}

/// Newest first. Damaged files are left out.
pub fn list() -> Result<Vec<Header>> {
    let folder = receipts()?;
    let mut ids = ids()?;
    ids.sort_unstable_by(|a, b| b.cmp(a));
    Ok(ids
        .into_iter()
        .filter_map(|id| {
            let file = File::open(folder.join(format!("{id:04}.json"))).ok()?;
            serde_json::from_reader(BufReader::new(file)).ok()
        })
        .collect())
}

fn ids() -> Result<Vec<u32>> {
    match fs::read_dir(receipts()?) {
        Ok(entries) => {
            Ok(entries.flatten().filter_map(|e| e.file_name().to_str()?.strip_suffix(".json")?.parse().ok()).collect())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context("Cannot read saved receipts"),
    }
}
