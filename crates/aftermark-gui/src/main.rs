#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod icons;
mod theme;

use std::borrow::Cow;

use aftermark_core::render;
use gpui::{App, Bounds, KeyBinding, TitlebarOptions, Window, WindowBounds, WindowOptions, prelude::*, px, size};

fn main() {
    aftermark_core::sandbox::enter_if_asked();
    gpui_platform::application().with_assets(icons::Assets).run(|cx: &mut App| {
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

        let bounds = Bounds::centered(None, size(px(1400.), px(860.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(1120.), px(640.))),
            titlebar: Some(TitlebarOptions { title: Some("Aftermark".into()), ..Default::default() }),
            ..Default::default()
        };
        cx.open_window(options, |window, cx| {
            color_title_bar(window);
            cx.new(|cx| app::Aftermark::new(window, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

/// Makes the Windows title bar part of the app. Windows 10 ignores this.
#[cfg(windows)]
fn color_title_bar(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{DWMWA_CAPTION_COLOR, DwmSetWindowAttribute};

    let Ok(RawWindowHandle::Win32(handle)) = HasWindowHandle::window_handle(window).map(|h| h.as_raw()) else { return };
    // COLORREF is 0x00BBGGRR.
    let color = theme::RAIL.swap_bytes() >> 8;
    // SAFETY: the window is open, and the value is passed with its size.
    let _ = unsafe {
        DwmSetWindowAttribute(
            HWND(handle.hwnd.get() as *mut _),
            DWMWA_CAPTION_COLOR,
            (&raw const color).cast(),
            size_of_val(&color) as u32,
        )
    };
}

#[cfg(not(windows))]
fn color_title_bar(_: &Window) {}
