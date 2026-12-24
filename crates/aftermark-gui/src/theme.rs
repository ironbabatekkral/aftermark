//! White thermal paper on a bottle-green shop counter.

use aftermark_core::render::{Line, Style, WIDTH};
use gpui::{Div, ElementId, PathBuilder, Role, SharedString, Stateful, canvas, div, point, prelude::*, px, rgb};

pub const COUNTER: u32 = 0x23483e;
pub const RAIL: u32 = 0x18342c;
pub const RAISED: u32 = 0x2f5a4e;
pub const PAPER: u32 = 0xfbfaf4;
pub const INK: u32 = 0x22264a;
pub const INK_SOFT: u32 = 0x565a78;
pub const RED: u32 = 0xb3243b;
pub const TEXT: u32 = 0xeaf2ec;
pub const TEXT_SOFT: u32 = 0xaecabd;
pub const FOCUS: u32 = 0xf2c14e;

const RECEIPT_TEXT: f32 = 15.;
/// Departure Mono advances 7/11 of its size per character.
const RECEIPT_WIDTH: f32 = RECEIPT_TEXT * 7. / 11. * WIDTH as f32 + 2.;
const PAPER_PADDING: f32 = 28.;
pub const PAPER_WIDTH: f32 = RECEIPT_WIDTH + PAPER_PADDING * 2.;

pub fn button(id: impl Into<ElementId>, label: impl Into<SharedString>, primary: bool) -> Stateful<Div> {
    let label = label.into();
    let (fill, hover, text) = if primary { (PAPER, 0xffffff, INK) } else { (RAISED, 0x3a6b5d, TEXT) };
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .tab_index(0)
        .flex_none()
        .h(px(36.))
        .px(px(16.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .border_2()
        .border_color(rgb(fill))
        .bg(rgb(fill))
        .text_color(rgb(text))
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(hover)))
        .active(|s| s.opacity(0.8))
        .focus_visible(|s| s.border_color(rgb(FOCUS)))
        .child(label)
}

/// A strip of paper with a torn lower edge.
pub fn paper(content: impl IntoElement) -> Div {
    div()
        .flex_none()
        .w(px(PAPER_WIDTH))
        .child(div().bg(rgb(PAPER)).text_color(rgb(INK)).px(px(PAPER_PADDING)).pt(px(28.)).pb(px(12.)).child(content))
        .child(torn_edge())
}

fn torn_edge() -> impl IntoElement {
    canvas(
        |_, _, _| {},
        |bounds, (), window, _| {
            const TEETH: usize = 38;
            let (left, top) = (bounds.origin.x, bounds.origin.y);
            let step = bounds.size.width / (TEETH * 2) as f32;
            let mut path = PathBuilder::fill();
            path.move_to(point(left, top));
            for tooth in 0..TEETH {
                path.line_to(point(left + step * (tooth * 2 + 1) as f32, top + bounds.size.height));
                path.line_to(point(left + step * (tooth * 2 + 2) as f32, top));
            }
            path.close();
            if let Ok(path) = path.build() {
                window.paint_path(path, rgb(PAPER));
            }
        },
    )
    .w_full()
    .h(px(7.))
}

pub fn receipt_text() -> Div {
    div().font_family("Departure Mono").text_size(px(RECEIPT_TEXT)).line_height(px(22.)).whitespace_nowrap()
}

pub fn receipt_line(line: &Line) -> Div {
    let row = div().flex().justify_between().h(px(22.));
    match line.style {
        Style::Title => div()
            .h(px(40.))
            .flex()
            .justify_center()
            .text_size(px(RECEIPT_TEXT * 2.))
            .line_height(px(34.))
            .child(line.left.clone()),
        Style::Center => row.justify_center().child(line.left.clone()),
        Style::Rule => row.child("-".repeat(WIDTH)),
        Style::Body => row.child(line.left.clone()).child(line.right.clone()),
        Style::Flag => row.text_color(rgb(RED)).child(line.left.clone()).child(line.right.clone()),
        Style::Detail => row.text_color(rgb(INK_SOFT)).child(line.left.clone()).child(line.right.clone()),
    }
}
