//! White thermal paper on a bottle-green shop counter.

use aftermark_core::render::{Line, Style, WIDTH};
use gpui::{
    BoxShadow, Div, ElementId, FontWeight, PathBuilder, Role, SharedString, Stateful, black, canvas, div,
    linear_color_stop, linear_gradient, point, prelude::*, px, rgb,
};

use crate::icons::icon;

pub const COUNTER: u32 = 0x23483e;
pub const COUNTER_LIT: u32 = 0x2d5b4e;
pub const COUNTER_DIM: u32 = 0x1b3a32;
pub const RAIL: u32 = 0x122a23;
/// Sunk into the counter: lists and other content that is read, not pressed.
pub const TRAY: u32 = 0x173129;
pub const LINE: u32 = 0x2b4d43;
pub const RAISED: u32 = 0x315e52;
pub const RAISED_LIT: u32 = 0x3b6e61;
pub const PRINTER: u32 = 0x0c1d18;
pub const PAPER: u32 = 0xfbfaf4;
pub const PAPER_DIM: u32 = 0xeceadf;
pub const INK: u32 = 0x22264a;
pub const INK_SOFT: u32 = 0x565a78;
pub const RED: u32 = 0xb3243b;
pub const AMBER: u32 = 0xf2c14e;
pub const TEXT: u32 = 0xeef5f0;
pub const TEXT_SOFT: u32 = 0xa9c7ba;
pub const FOCUS: u32 = AMBER;

const RECEIPT_TEXT: f32 = 15.;
/// Departure Mono advances 7/11 of its size per character.
const RECEIPT_WIDTH: f32 = RECEIPT_TEXT * 7. / 11. * WIDTH as f32 + 2.;
const PAPER_PADDING: f32 = 28.;
pub const PAPER_WIDTH: f32 = RECEIPT_WIDTH + PAPER_PADDING * 2.;
pub const PRINTER_WIDTH: f32 = PAPER_WIDTH + 44.;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The one thing to do next.
    Primary,
    Plain,
    /// Plain, on paper.
    OnPaper,
}

pub fn button(
    id: impl Into<ElementId>,
    picture: &'static str,
    label: impl Into<SharedString>,
    kind: Kind,
) -> Stateful<Div> {
    let label = label.into();
    let (fill, hover, text) = match kind {
        Kind::Primary => (PAPER, 0xffffff, INK),
        Kind::Plain => (RAISED, RAISED_LIT, TEXT),
        Kind::OnPaper => (PAPER_DIM, 0xe0ddcf, INK),
    };
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .tab_index(0)
        .flex_none()
        .h(px(38.))
        .pl(px(12.))
        .pr(px(16.))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .rounded(px(7.))
        .border_2()
        .border_color(rgb(fill))
        .bg(rgb(fill))
        .text_color(rgb(text))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(hover)).border_color(rgb(hover)))
        .active(|s| s.opacity(0.85))
        .focus_visible(|s| s.border_color(rgb(FOCUS)))
        .child(icon(picture, 18., text))
        .child(label)
}

/// A small square that gives an icon its meaning through color.
pub fn tile(picture: &'static str, size: f32, fill: u32, color: u32) -> Div {
    div()
        .flex_none()
        .size(px(size))
        .rounded(px(size / 4.))
        .bg(rgb(fill))
        .flex()
        .items_center()
        .justify_center()
        .child(icon(picture, size * 0.56, color))
}

/// The machine a receipt comes out of. The paper starts under its slot.
pub fn printer(paper: impl IntoElement) -> Div {
    div()
        .flex_none()
        .w(px(PRINTER_WIDTH))
        .h_full()
        .relative()
        .child(div().absolute().top(px(30.)).left_0().bottom_0().child(paper))
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .w_full()
                .h(px(44.))
                .rounded_b(px(14.))
                .bg(linear_gradient(180., linear_color_stop(rgb(0x1c3a32), 0.), linear_color_stop(rgb(PRINTER), 1.)))
                .shadow(drop_shadow(6., 14., 0.45))
                .flex()
                .items_end()
                .justify_center()
                .pb(px(10.))
                .child(div().w(px(PAPER_WIDTH + 14.)).h(px(7.)).rounded_full().bg(rgb(0x040b09))),
        )
}

pub fn drop_shadow(down: f32, blur: f32, strength: f32) -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: black().opacity(strength),
        offset: point(px(0.), px(down)),
        blur_radius: px(blur),
        spread_radius: px(0.),
        inset: false,
    }]
}

/// A strip of paper with a torn lower edge.
pub fn paper(content: impl IntoElement) -> Div {
    div()
        .flex_none()
        .w(px(PAPER_WIDTH))
        .child(
            div()
                .bg(rgb(PAPER))
                .text_color(rgb(INK))
                .px(px(PAPER_PADDING))
                .pt(px(30.))
                .pb(px(12.))
                .shadow(drop_shadow(10., 28., 0.35))
                .child(content),
        )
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
