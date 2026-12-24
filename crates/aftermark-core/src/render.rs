//! Lays a receipt out as lines, and draws those lines as a PNG.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ab_glyph::{Font, FontRef, PxScale, ScaleFont};
use anyhow::{Context, Result};
use image::{Rgba, RgbaImage};

use crate::risk::{self, Level};
use crate::system::SystemKind;
use crate::{Change, FileKind, Receipt};

pub const WIDTH: usize = 42;
pub const FONT: &[u8] = include_bytes!("../assets/DepartureMono-Regular.otf");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Title,
    Center,
    Body,
    /// Something that starts by itself or runs with high rights.
    Flag,
    Detail,
    Rule,
}

#[derive(Debug, Clone)]
pub struct Line {
    pub left: String,
    pub right: String,
    pub style: Style,
}

/// Every line fits in `WIDTH` columns.
pub fn lines(receipt: &Receipt) -> Vec<Line> {
    let mut out = Vec::new();
    let mut push = |style, left: &str, right: &str| {
        let room = WIDTH - if right.is_empty() { 0 } else { right.chars().count() + 1 };
        out.push(Line { left: shorten(left, room), right: right.into(), style });
    };
    let when = chrono::DateTime::parse_from_rfc3339(&receipt.started)
        .map_or_else(|_| receipt.started.clone(), |t| t.format("%Y-%m-%d %H:%M").to_string());

    push(Style::Title, "AFTERMARK", "");
    push(Style::Center, &receipt.title, "");
    push(Style::Center, &format!("No. {:04}  {when}", receipt.id), "");
    push(Style::Rule, "", "");

    let counts =
        [("New files", Change::Added), ("Changed files", Change::Modified), ("Removed files", Change::Removed)];
    if receipt.system.is_empty() && receipt.files.is_empty() {
        push(Style::Center, "Nothing changed in the", "");
        push(Style::Center, "watched folders.", "");
    } else {
        for (label, change) in counts {
            let (n, bytes) = receipt.count(change);
            if n > 0 {
                push(Style::Body, label, &format!("{n:>7} {:>9}", size(bytes)));
            }
        }
        push(Style::Body, "Disk space", &signed_size(receipt.disk_delta()));
    }

    let mut ruled = false;
    for kind in SystemKind::ALL {
        let changes: Vec<_> = receipt.system.iter().filter(|s| s.kind == kind).collect();
        if changes.is_empty() {
            continue;
        }
        if !ruled {
            push(Style::Rule, "", "");
            ruled = true;
        }
        let flagged = !matches!(kind, SystemKind::Program | SystemKind::Path | SystemKind::Variable);
        push(if flagged { Style::Flag } else { Style::Body }, kind.label(), &changes.len().to_string());
        for s in changes.iter().take(5) {
            push(Style::Detail, &format!("  {} {}", mark(s.change), tilde(&s.name)), "");
        }
        if changes.len() > 5 {
            push(Style::Detail, &format!("    and {} more", changes.len() - 5), "");
        }
    }

    if let Some(activity) = &receipt.activity {
        let targets: BTreeSet<_> = activity.connections.iter().map(|c| c.target()).collect();
        if !targets.is_empty() {
            push(Style::Rule, "", "");
            push(Style::Body, "Connected to", &targets.len().to_string());
            for target in targets.iter().take(5) {
                push(Style::Detail, &format!("  {target}"), "");
            }
            if targets.len() > 5 {
                push(Style::Detail, &format!("    and {} more", targets.len() - 5), "");
            }
        }
    }

    let folders = largest_new_folders(receipt);
    if !folders.is_empty() {
        push(Style::Rule, "", "");
        push(Style::Body, "Largest new folders", "");
        for (path, bytes) in folders {
            push(Style::Detail, &format!("  {}", tilde(&path)), &size(bytes));
        }
    }

    // Older receipts were never checked, so they stay silent instead of looking clean.
    if receipt.activity.is_some() {
        push(Style::Rule, "", "");
        let worth: Vec<_> = risk::findings(receipt).into_iter().filter(|f| f.level != Level::Info).collect();
        if worth.is_empty() {
            push(Style::Body, "No known warning signs", "");
        } else {
            push(Style::Flag, "Worth a look", &worth.len().to_string());
            for f in &worth {
                push(
                    Style::Detail,
                    &format!("  {} {}", if f.level == Level::Warning { '!' } else { '-' }, f.title),
                    "",
                );
            }
        }
    }

    push(Style::Rule, "", "");
    let exit = receipt.exit_code.map_or("still running".into(), |c| format!("exit code {c}"));
    push(Style::Body, &format!("Ran for {}", duration(receipt.duration_ms)), &exit);
    if receipt.sandboxed {
        push(Style::Detail, "Ran in the sandbox, which is now gone.", "");
    }
    if receipt.stopped_early {
        push(Style::Detail, "Taken before every process had exited.", "");
    }
    if !receipt.children_followed {
        push(Style::Detail, "Ran as admin: some activity may be missed.", "");
    }
    if receipt.unreadable_folders > 0 {
        push(Style::Detail, &format!("{} folders could not be read.", receipt.unreadable_folders), "");
    }
    if !receipt.sandboxed {
        push(Style::Detail, "Other running apps may appear here too.", "");
    }
    out
}

pub fn text(receipt: &Receipt) -> String {
    let mut out = String::new();
    for line in lines(receipt) {
        let row = match line.style {
            Style::Title | Style::Center => format!("{:^WIDTH$}", line.left),
            Style::Rule => "-".repeat(WIDTH),
            _ => {
                let gap = WIDTH - line.left.chars().count() - line.right.chars().count();
                format!("{}{}{}", line.left, " ".repeat(gap), line.right)
            }
        };
        out.push_str(row.trim_end());
        out.push('\n');
    }
    out
}

pub fn png(receipt: &Receipt, path: &Path) -> Result<()> {
    const PAPER: Rgba<u8> = Rgba([0xfb, 0xfa, 0xf4, 0xff]);
    const INK: [u8; 3] = [0x22, 0x26, 0x4a];
    const RED: [u8; 3] = [0xb3, 0x24, 0x3b];
    // Departure Mono is drawn on an 11 px grid, so multiples of 11 stay sharp.
    const EM: f32 = 33.0;
    const LINE: u32 = 48;
    const MARGIN: u32 = 54;
    const TOOTH: u32 = 18;

    let font = FontRef::try_from_slice(FONT)?;
    let column = font.as_scaled(em(&font, EM)).h_advance(font.glyph_id('0')).round() as u32;
    let lines = lines(receipt);
    let width = MARGIN * 2 + column * WIDTH as u32;
    let height = MARGIN * 2 + LINE * (lines.len() as u32 + 1) + TOOTH;

    let mut image = RgbaImage::new(width, height);
    for (x, y, pixel) in image.enumerate_pixels_mut() {
        let tear = (x % (TOOTH * 2)).abs_diff(TOOTH);
        if y < height - tear {
            *pixel = PAPER;
        }
    }

    let mut y = MARGIN;
    for line in &lines {
        let color = if line.style == Style::Flag { RED } else { INK };
        let columns = |text: &str| text.chars().count() as u32 * column;
        match line.style {
            Style::Title => {
                draw(&mut image, &font, &line.left, (width - columns(&line.left) * 2) / 2, y, EM * 2.0, color);
                y += LINE;
            }
            Style::Center => draw(&mut image, &font, &line.left, (width - columns(&line.left)) / 2, y, EM, color),
            Style::Rule => draw(&mut image, &font, &"-".repeat(WIDTH), MARGIN, y, EM, color),
            _ => {
                draw(&mut image, &font, &line.left, MARGIN, y, EM, color);
                draw(&mut image, &font, &line.right, width - MARGIN - columns(&line.right), y, EM, color);
            }
        }
        y += LINE;
    }
    image.save_with_format(path, image::ImageFormat::Png).with_context(|| format!("Cannot write {}", path.display()))
}

/// `ab_glyph` scales by line height; this converts from em size.
fn em(font: &FontRef, size: f32) -> PxScale {
    PxScale::from(size * font.height_unscaled() / font.units_per_em().unwrap_or(1.0))
}

fn draw(image: &mut RgbaImage, font: &FontRef, text: &str, x: u32, y: u32, size: f32, color: [u8; 3]) {
    let scale = em(font, size);
    let scaled = font.as_scaled(scale);
    let mut pen = ab_glyph::point(x as f32, y as f32 + scaled.ascent().round());
    for c in text.chars() {
        let id = match font.glyph_id(c) {
            missing if missing.0 == 0 => font.glyph_id('?'),
            id => id,
        };
        if let Some(outline) = font.outline_glyph(id.with_scale_and_position(scale, pen)) {
            let origin = outline.px_bounds().min;
            outline.draw(|dx, dy, coverage| {
                let (px, py) = (origin.x as i64 + dx as i64, origin.y as i64 + dy as i64);
                if let (Ok(px), Ok(py)) = (u32::try_from(px), u32::try_from(py))
                    && let Some(pixel) = image.get_pixel_mut_checked(px, py)
                {
                    let coverage = coverage.clamp(0.0, 1.0);
                    for (channel, ink) in pixel.0.iter_mut().zip(color) {
                        *channel = (*channel as f32 * (1.0 - coverage) + ink as f32 * coverage).round() as u8;
                    }
                }
            });
        }
        pen.x += scaled.h_advance(id).round();
    }
}

/// Added folders whose parent already existed, by the size of the new files inside.
fn largest_new_folders(receipt: &Receipt) -> Vec<(String, u64)> {
    let mut tops: BTreeMap<&Path, u64> = BTreeMap::new();
    // A folder always comes right before its contents, so the last top folder is the only candidate.
    let mut current: Option<&Path> = None;
    for f in receipt.files.iter().filter(|f| f.change == Change::Added) {
        let path = Path::new(&f.path);
        let inside = current.is_some_and(|c| path.starts_with(c));
        match f.kind {
            FileKind::Folder if !inside => {
                tops.insert(path, 0);
                current = Some(path);
            }
            FileKind::File if inside => {
                if let Some(bytes) = current.and_then(|c| tops.get_mut(c)) {
                    *bytes += f.size;
                }
            }
            _ => {}
        }
    }
    let mut tops: Vec<_> =
        tops.into_iter().filter(|t| t.1 > 0).map(|(p, b)| (p.to_string_lossy().into_owned(), b)).collect();
    tops.sort_by_key(|t| std::cmp::Reverse(t.1));
    tops.truncate(3);
    tops
}

pub fn mark(change: Change) -> char {
    match change {
        Change::Added => '+',
        Change::Modified => '~',
        Change::Removed => '-',
    }
}

/// Replaces the profile folder with `~`, which keeps the user name off shared receipts.
pub fn tilde(path: &str) -> String {
    let home = dirs::home_dir().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default();
    match (path.get(..home.len()), path.get(home.len()..)) {
        (Some(start), Some(rest))
            if !home.is_empty()
                && start.eq_ignore_ascii_case(&home)
                && (rest.is_empty() || rest.starts_with(std::path::MAIN_SEPARATOR)) =>
        {
            format!("~{rest}")
        }
        _ => path.into(),
    }
}

/// Cuts the middle out, since both ends of a path carry meaning.
fn shorten(text: &str, room: usize) -> String {
    let n = text.chars().count();
    if n <= room {
        return text.into();
    }
    let head = (room - 2) / 3;
    let tail = room - 2 - head;
    text.chars().take(head).chain("..".chars()).chain(text.chars().skip(n - tail)).collect()
}

pub fn files(n: usize) -> String {
    if n == 1 { "1 file".into() } else { format!("{n} files") }
}

pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    // 1023.95 would print as "1024.0".
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

fn signed_size(bytes: i128) -> String {
    let sign = if bytes < 0 { "-" } else { "+" };
    format!("{sign}{}", size(bytes.unsigned_abs() as u64))
}

pub fn duration(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..60 => format!("{}.{} s", s, ms % 1000 / 100),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        _ => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}
