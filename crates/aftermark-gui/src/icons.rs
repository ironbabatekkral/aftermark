//! Aftermark's own icons, drawn on a 24-unit grid with one stroke width.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString, Svg, prelude::*, px, rgb, svg};

macro_rules! icons {
    ($($name:literal),+) => {
        const ICONS: &[(&str, &[u8])] = &[$(($name, include_bytes!(concat!("../icons/", $name, ".svg")))),+];
    };
}
icons!(
    "plus", "shield", "globe", "file", "pencil", "trash", "alert", "check", "info", "play", "receipt", "image", "undo",
    "search", "drop", "clock", "spinner"
);

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(ICONS.iter().find(|(name, _)| *name == path).map(|(_, bytes)| Cow::Borrowed(*bytes)))
    }

    fn list(&self, _: &str) -> Result<Vec<SharedString>> {
        Ok(ICONS.iter().map(|(name, _)| (*name).into()).collect())
    }
}

pub fn icon(name: &'static str, size: f32, color: u32) -> Svg {
    svg().path(name).flex_none().size(px(size)).text_color(rgb(color))
}
