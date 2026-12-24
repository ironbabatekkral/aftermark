use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aftermark_core::places::Places;
use aftermark_core::render::{self, Line};
use aftermark_core::runner::{self, Control, Phase, Request};
use aftermark_core::store::{self, Header};
use aftermark_core::undo::{self, Plan};
use aftermark_core::{Change, FileKind, Receipt};
use anyhow::Result;
use futures::StreamExt;
use futures::channel::mpsc;
use gpui::{
    Animation, AnimationExt, AnyElement, Context, Div, ExternalPaths, FocusHandle, PathPromptOptions, Role,
    ScrollHandle, SharedString, UniformListScrollHandle, Window, actions, div, ease_out_quint, prelude::*, px, rgb,
    uniform_list,
};

use crate::theme::*;

actions!(aftermark, [NextControl, PreviousControl]);

const RUNNABLE: [&str; 4] = ["exe", "msi", "bat", "cmd"];

enum Screen {
    Start,
    Confirm(PathBuf),
    Running { title: String, phase: Phase, control: Control },
    Receipt(Box<Opened>),
}

struct Opened {
    receipt: Receipt,
    lines: Vec<Line>,
    filter: Change,
    /// Indexes into `receipt.files` that match the filter.
    rows: Vec<usize>,
    undone: bool,
    plan: Option<Plan>,
    just_printed: bool,
}

enum Message {
    Phase(Phase),
    Done(Result<Receipt>),
}

pub struct Aftermark {
    focus: FocusHandle,
    history: Vec<Header>,
    screen: Screen,
    notice: Option<SharedString>,
    files_scroll: UniformListScrollHandle,
    paper_scroll: ScrollHandle,
}

impl Aftermark {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        // Receipts made on the command line show up when the user comes back to the window.
        cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                this.load_history();
                cx.notify();
            }
        })
        .detach();
        let mut this = Self {
            focus,
            history: Vec::new(),
            screen: Screen::Start,
            notice: None,
            files_scroll: UniformListScrollHandle::new(),
            paper_scroll: ScrollHandle::new(),
        };
        this.load_history();
        if let Some(newest) = this.history.first() {
            this.open(newest.id, cx);
        }
        this
    }

    fn load_history(&mut self) {
        match store::list() {
            Ok(history) => self.history = history,
            Err(e) => self.notice = Some(format!("{e:#}").into()),
        }
    }

    fn busy(&self) -> bool {
        matches!(self.screen, Screen::Running { .. })
    }

    fn open(&mut self, id: u32, cx: &mut Context<Self>) {
        match store::load(id) {
            Ok(receipt) => self.show(receipt, false),
            Err(e) => self.notice = Some(format!("{e:#}").into()),
        }
        cx.notify();
    }

    fn show(&mut self, receipt: Receipt, just_printed: bool) {
        let filter = [Change::Added, Change::Modified, Change::Removed]
            .into_iter()
            .find(|c| receipt.count(*c).0 > 0)
            .unwrap_or(Change::Added);
        let mut opened = Opened {
            lines: render::lines(&receipt),
            undone: undo::is_undone(receipt.id),
            receipt,
            filter,
            rows: Vec::new(),
            plan: None,
            just_printed,
        };
        opened.apply_filter(filter);
        self.notice = None;
        self.files_scroll = UniformListScrollHandle::new();
        self.paper_scroll = ScrollHandle::new();
        self.screen = Screen::Receipt(Box::new(opened));
    }

    fn choose(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = answer.await {
                this.update(cx, |this, cx| this.offer(paths.first(), cx)).ok();
            }
        })
        .detach();
    }

    fn offer(&mut self, path: Option<&PathBuf>, cx: &mut Context<Self>) {
        let Some(path) = path else { return };
        if self.busy() {
            return;
        }
        let runnable = path.extension().is_some_and(|e| RUNNABLE.iter().any(|r| e.eq_ignore_ascii_case(r)));
        if runnable {
            self.notice = None;
            self.screen = Screen::Confirm(path.clone());
        } else {
            self.notice =
                Some(format!("{} is not a program. Choose an .exe, .msi, .bat or .cmd file.", file_name(path)).into());
        }
        cx.notify();
    }

    fn start(&mut self, program: PathBuf, cx: &mut Context<Self>) {
        let places = match Places::standard(&[]) {
            Ok(places) => places,
            Err(e) => {
                self.notice = Some(format!("{e:#}").into());
                cx.notify();
                return;
            }
        };
        let control = Control::default();
        self.notice = None;
        self.screen =
            Screen::Running { title: file_name(&program), phase: Phase::LookingBefore, control: control.clone() };
        cx.notify();

        let (messages, mut inbox) = mpsc::unbounded();
        std::thread::spawn(move || {
            let request = Request {
                folder: program.parent().map(Path::to_path_buf),
                program: program.into(),
                args: Vec::new(),
                title: None,
                places,
                child_grace: None,
            };
            // Sending only fails when the window is gone.
            let result = runner::run(&request, &control, |phase| {
                let _ = messages.unbounded_send(Message::Phase(phase));
            });
            let _ = messages.unbounded_send(Message::Done(result));
        });
        cx.spawn(async move |this, cx| {
            while let Some(message) = inbox.next().await {
                let alive = this.update(cx, |this, cx| {
                    match message {
                        Message::Phase(now) => {
                            if let Screen::Running { phase, .. } = &mut this.screen {
                                *phase = now;
                            }
                        }
                        Message::Done(Ok(receipt)) => {
                            this.show(receipt, true);
                            this.load_history();
                        }
                        Message::Done(Err(e)) => {
                            this.screen = Screen::Start;
                            this.notice = Some(format!("{e:#}").into());
                        }
                    }
                    cx.notify();
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn opened(&mut self) -> Option<&mut Opened> {
        match &mut self.screen {
            Screen::Receipt(opened) => Some(opened),
            _ => None,
        }
    }

    fn save_image(&mut self, cx: &mut Context<Self>) {
        let Some(opened) = self.opened() else { return };
        let receipt = opened.receipt.clone();
        let folder = std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join("Pictures")).unwrap_or_default();
        let answer = cx.prompt_for_new_path(&folder, Some(&format!("aftermark-{:04}.png", receipt.id)));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else { return };
            let result = cx.background_spawn(async move { render::png(&receipt, &path).map(|()| path) }).await;
            this.update(cx, |this, cx| {
                match result {
                    Ok(path) => {
                        this.notice = Some(format!("Saved {}", path.display()).into());
                        cx.reveal_path(&path);
                    }
                    Err(e) => this.notice = Some(format!("{e:#}").into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn undo(&mut self, cx: &mut Context<Self>) {
        let Some(opened) = self.opened() else { return };
        let Some(plan) = opened.plan.take() else { return };
        let result = undo::apply(opened.receipt.id, &plan);
        opened.undone = undo::is_undone(opened.receipt.id);
        self.report(result, "moved to quarantine", cx);
    }

    fn restore(&mut self, cx: &mut Context<Self>) {
        let Some(opened) = self.opened() else { return };
        let result = undo::restore(opened.receipt.id);
        opened.undone = undo::is_undone(opened.receipt.id);
        self.report(result, "put back", cx);
    }

    fn report(&mut self, result: Result<undo::Report>, done: &str, cx: &mut Context<Self>) {
        self.notice = Some(match result {
            Ok(r) if r.failed.is_empty() => format!("{} {done}.", render::files(r.moved)).into(),
            Ok(r) => format!(
                "{} {done}. {} could not be moved. First: {} ({})",
                render::files(r.moved),
                r.failed.len(),
                r.failed[0].0,
                r.failed[0].1
            )
            .into(),
            Err(e) => format!("{e:#}").into(),
        });
        cx.notify();
    }

    fn rail(&self, cx: &mut Context<Self>) -> Div {
        let selected = match &self.screen {
            Screen::Receipt(opened) => Some(opened.receipt.id),
            _ => None,
        };
        let rows = self.history.iter().map(|r| {
            let id = r.id;
            let when = r.started.get(..16).unwrap_or(&r.started).replace('T', " ");
            div()
                .id(("receipt", id as usize))
                .role(Role::Button)
                .aria_label(format!("Receipt {id}, {}", r.title))
                .tab_index(0)
                .flex_none()
                .px(px(12.))
                .py(px(8.))
                .rounded(px(4.))
                .border_2()
                .border_color(gpui::transparent_black())
                .focus_visible(|s| s.border_color(rgb(FOCUS)))
                .map(|row| {
                    if selected == Some(id) {
                        row.bg(rgb(PAPER)).text_color(rgb(INK))
                    } else {
                        row.cursor_pointer().hover(|s| s.bg(rgb(COUNTER)))
                    }
                })
                .child(div().truncate().child(r.title.clone()))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(if selected == Some(id) { INK_SOFT } else { TEXT_SOFT }))
                        .child(when),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.busy() {
                        this.open(id, cx);
                    }
                }))
        });
        div()
            .flex_none()
            .w(px(232.))
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(RAIL))
            .p(px(12.))
            .gap(px(16.))
            .child(button("choose", "Choose a program", true).on_click(cx.listener(|this, _, _, cx| {
                if !this.busy() {
                    this.choose(cx);
                }
            })))
            .child(
                div().id("history").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap(px(2.)).children(rows),
            )
    }

    fn message(&self, lines: impl IntoIterator<Item = AnyElement>) -> Div {
        div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .child(paper(div().flex().flex_col().gap(px(14.)).pb(px(14.)).children(lines)))
    }

    fn start_screen(&self) -> Div {
        self.message([
            heading("See what a program leaves behind").into_any_element(),
            div()
                .child("Drop an installer here, or choose one. Aftermark looks at your PC, runs the program, looks again and prints the difference.")
                .into_any_element(),
            div().text_color(rgb(INK_SOFT)).child("The program runs for real. This is not a sandbox.").into_any_element(),
        ])
    }

    fn confirm_screen(&self, program: &Path, cx: &mut Context<Self>) -> Div {
        let path = program.to_path_buf();
        self.message([
            heading(&format!("Run {}?", file_name(program))).into_any_element(),
            div().text_color(rgb(INK_SOFT)).child(program.display().to_string()).into_any_element(),
            div()
                .child("It runs for real, with the same access as when you open it yourself. Close other apps first for a cleaner receipt.")
                .into_any_element(),
            div()
                .flex()
                .gap(px(8.))
                .child(button("run", "Run it", false).on_click(cx.listener(move |this, _, _, cx| this.start(path.clone(), cx))))
                .child(button("cancel", "Cancel", true).border_color(rgb(INK_SOFT)).on_click(cx.listener(|this, _, _, cx| {
                    this.screen = Screen::Start;
                    cx.notify();
                })))
                .into_any_element(),
        ])
    }

    fn running_screen(&self, title: &str, phase: Phase, control: &Control) -> Div {
        let (now, hint) = match phase {
            Phase::LookingBefore => ("Looking at your PC", "The program starts when this is done."),
            Phase::Running => ("Running", "Go through the program as usual. The receipt prints when it closes."),
            Phase::WaitingForChildren => (
                "Still running in the background",
                "The program closed but left something open. Finish now if you are done with it.",
            ),
            Phase::LookingAfter => ("Looking again", "Comparing with the first look."),
        };
        let mut lines = vec![
            heading(title).into_any_element(),
            div().child(now).into_any_element(),
            div().text_color(rgb(INK_SOFT)).child(hint).into_any_element(),
        ];
        if matches!(phase, Phase::Running | Phase::WaitingForChildren) {
            let control = control.clone();
            lines.push(
                div()
                    .flex()
                    .child(button("finish", "Finish now", false).on_click(move |_, _, _| control.finish()))
                    .into_any_element(),
            );
        }
        self.message(lines)
    }

    fn receipt_screen(&self, opened: &Opened, cx: &mut Context<Self>) -> Div {
        let receipt = &opened.receipt;
        let strip = paper(receipt_text().children(opened.lines.iter().map(receipt_line)));
        let strip = if opened.just_printed {
            // The slip feeds out of the top edge, once, when a run ends.
            div()
                .overflow_hidden()
                .child(strip)
                .with_animation(
                    ("print", receipt.id as usize),
                    Animation::new(Duration::from_millis(900)).with_easing(ease_out_quint()),
                    |slip, t| if t < 1. { slip.max_h(px(80. + 1400. * t)) } else { slip },
                )
                .into_any_element()
        } else {
            strip.into_any_element()
        };

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .child(
                div()
                    .id("paper")
                    .flex_none()
                    .h_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.paper_scroll)
                    .px(px(24.))
                    .pb(px(24.))
                    .child(strip),
            )
            .child(self.files_panel(opened, cx))
    }

    fn files_panel(&self, opened: &Opened, cx: &mut Context<Self>) -> Div {
        let filters = [("New", Change::Added), ("Changed", Change::Modified), ("Removed", Change::Removed)];
        let tabs = filters.into_iter().enumerate().map(|(n, (label, change))| {
            let (count, _) = opened.receipt.count(change);
            let active = opened.filter == change;
            div()
                .id(("filter", n))
                .role(Role::Tab)
                .aria_label(format!("{label} files, {count}"))
                .tab_index(0)
                .px(px(10.))
                .py(px(6.))
                .border_b_2()
                .border_color(if active { rgb(PAPER) } else { rgb(COUNTER) })
                .text_color(rgb(if active { TEXT } else { TEXT_SOFT }))
                .cursor_pointer()
                .hover(|s| s.text_color(rgb(TEXT)))
                .focus_visible(|s| s.border_color(rgb(FOCUS)))
                .child(format!("{label} {count}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.files_scroll = UniformListScrollHandle::new();
                    if let Some(opened) = this.opened() {
                        opened.apply_filter(change);
                    }
                    cx.notify();
                }))
        });

        let list = if opened.rows.is_empty() {
            let what = match opened.filter {
                Change::Added => "No new files in the watched folders.",
                Change::Modified => "No existing files were changed.",
                Change::Removed => "No files were removed.",
            };
            div().flex_1().p(px(10.)).text_color(rgb(TEXT_SOFT)).child(what).into_any_element()
        } else {
            uniform_list("files", opened.rows.len(), cx.processor(Self::file_rows))
                .track_scroll(&self.files_scroll)
                .flex_1()
                .min_h_0()
                .into_any_element()
        };

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .gap(px(12.))
            .pt(px(16.))
            .pr(px(20.))
            .pb(px(16.))
            .child(div().flex().children(tabs))
            .child(list)
            .child(self.actions(opened, cx))
    }

    fn file_rows(&mut self, range: Range<usize>, _: &mut Window, _: &mut Context<Self>) -> Vec<AnyElement> {
        let Screen::Receipt(opened) = &self.screen else { return Vec::new() };
        opened.rows[range.clone()]
            .iter()
            .zip(range)
            .map(|(&index, n)| {
                let file = &opened.receipt.files[index];
                let bytes = if file.change == Change::Removed { file.old_size } else { file.size };
                let path = file.path.clone();
                div()
                    .id(("file", n))
                    .w_full()
                    .h(px(28.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .rounded(px(3.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(RAISED)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis_middle()
                            .child(render::tilde(&file.path)),
                    )
                    .child(div().flex_none().text_color(rgb(TEXT_SOFT)).child(render::size(bytes)))
                    .on_click(move |_, _, cx| cx.reveal_path(Path::new(&path)))
                    .into_any_element()
            })
            .collect()
    }

    fn actions(&self, opened: &Opened, cx: &mut Context<Self>) -> Div {
        let row = div().flex_none().flex().flex_wrap().gap(px(8.));
        if let Some(plan) = &opened.plan {
            return undo_preview(plan, row, cx);
        }
        let (has_new, _) = opened.receipt.count(Change::Added);
        row.child(button("image", "Save image", true).on_click(cx.listener(|this, _, _, cx| this.save_image(cx))))
            .when(opened.undone, |row| {
                row.child(
                    button("restore", "Put files back", false).on_click(cx.listener(|this, _, _, cx| this.restore(cx))),
                )
            })
            .when(!opened.undone && has_new > 0, |row| {
                row.child(button("undo", "Undo new files", false).on_click(cx.listener(|this, _, _, cx| {
                    this.notice = None;
                    if let Some(opened) = this.opened() {
                        opened.plan = Some(undo::plan(&opened.receipt, false));
                    }
                    cx.notify();
                })))
            })
    }
}

fn undo_preview(plan: &Plan, row: Div, cx: &mut Context<Aftermark>) -> Div {
    let summary = if plan.files.is_empty() {
        "There is nothing that can be moved safely.".to_string()
    } else {
        format!(
            "{} ({}) will move to quarantine. You can undo this.",
            render::files(plan.files.len()),
            render::size(plan.bytes)
        )
    };
    let blocked = !plan.installed.is_empty();
    div()
        .flex_none()
        .flex()
        .flex_col()
        .gap(px(8.))
        .p(px(14.))
        .rounded(px(4.))
        .bg(rgb(RAIL))
        .child(if blocked {
            format!(
                "This run installed {}. Remove it from Windows Settings instead, so nothing is left broken.",
                plan.installed.join(", ")
            )
        } else {
            summary
        })
        .when(!plan.kept.is_empty() && !blocked, |d| {
            let (path, why) = &plan.kept[0];
            d.child(div().text_color(rgb(TEXT_SOFT)).child(format!(
                "{} will stay. For example, {} {why}.",
                plan.kept.len(),
                file_name(Path::new(path))
            )))
        })
        .child(
            row.when(!blocked && !plan.files.is_empty(), |row| {
                row.child(
                    button("confirm-undo", "Move to quarantine", true)
                        .on_click(cx.listener(|this, _, _, cx| this.undo(cx))),
                )
            })
            .child(button("cancel-undo", "Close", false).on_click(cx.listener(|this, _, _, cx| {
                if let Some(opened) = this.opened() {
                    opened.plan = None;
                }
                cx.notify();
            }))),
        )
}

impl Opened {
    fn apply_filter(&mut self, change: Change) {
        self.filter = change;
        self.rows = self
            .receipt
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.change == change && f.kind == FileKind::File)
            .map(|(n, _)| n)
            .collect();
    }
}

fn heading(text: &str) -> Div {
    div().text_size(px(22.)).line_height(px(28.)).font_weight(gpui::FontWeight::SEMIBOLD).child(text.to_string())
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

impl Render for Aftermark {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.screen {
            Screen::Start => self.start_screen(),
            Screen::Confirm(program) => self.confirm_screen(program, cx),
            Screen::Running { title, phase, control } => self.running_screen(title, *phase, control),
            Screen::Receipt(opened) => self.receipt_screen(opened, cx),
        };
        div()
            .id("aftermark")
            .track_focus(&self.focus)
            .on_action(cx.listener(|_, _: &NextControl, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &PreviousControl, window, cx| window.focus_prev(cx)))
            .drag_over::<ExternalPaths>(|style, _, _, _| style.bg(rgb(RAISED)))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| this.offer(paths.paths().first(), cx)))
            .size_full()
            .flex()
            .bg(rgb(COUNTER))
            .text_color(rgb(TEXT))
            .font_family("Segoe UI")
            .text_size(px(14.))
            .line_height(px(20.))
            .child(self.rail(cx))
            .child(div().flex_1().min_w_0().h_full().flex().flex_col().child(content).children(
                self.notice.clone().map(|text| {
                    div().flex_none().px(px(24.)).py(px(10.)).bg(rgb(PAPER)).text_color(rgb(INK)).child(text)
                }),
            ))
    }
}
