#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod theme;

use std::borrow::Cow;

use aftermark_core::render;
use gpui::{App, Bounds, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};

fn main() {
    aftermark_core::sandbox::enter_if_asked();
    gpui_platform::application().run(|cx: &mut App| {
        cx.text_system().add_fonts(vec![Cow::Borrowed(render::FONT)]).expect("the bundled font is valid");
        cx.bind_keys([
            KeyBinding::new("tab", app::NextControl, None),
            KeyBinding::new("shift-tab", app::PreviousControl, None),
        ]);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let bounds = Bounds::centered(None, size(px(1240.), px(800.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(960.), px(600.))),
            titlebar: Some(TitlebarOptions { title: Some("Aftermark".into()), ..Default::default() }),
            ..Default::default()
        };
        cx.open_window(options, |window, cx| cx.new(|cx| app::Aftermark::new(window, cx))).detach_and_log_err(cx);
        cx.activate(true);
    });
}
