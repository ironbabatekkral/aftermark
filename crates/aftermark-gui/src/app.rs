use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aftermark_core::places::Places;
use aftermark_core::render::{self, Line};
use aftermark_core::risk::{self, Finding, Level};
use aftermark_core::runner::{self, Control, Phase, Request};
use aftermark_core::sandbox;
use aftermark_core::store::{self, Header};
use aftermark_core::undo::{self, Plan};
use aftermark_core::{Change, FileChange, FileKind, Receipt};
use anyhow::Result;
use futures::StreamExt;
use futures::channel::mpsc;
use gpui::{
    Animation, AnimationExt, AnyElement, Context, Div, ExternalPaths, FocusHandle, FontWeight, PathPromptOptions, Role,
    ScrollHandle, SharedString, Transformation, UniformListScrollHandle, Window, actions, div, ease_out_quint,
    linear_color_stop, linear_gradient, percentage, prelude::*, px, relative, rgb, uniform_list,
};

use crate::icons::icon;
use crate::theme::*;

actions!(aftermark, [NextControl, PreviousControl]);

const NOT_RUNNABLE: &str = if cfg!(windows) {
    "is not a program. Choose an .exe, .msi, .bat or .cmd file."
} else {
    "is not marked as a program. Run chmod +x on it first if you trust it."
};
const RUN_TEXT: &str = if cfg!(windows) {
    "On this PC, with the same access as when you open it yourself. Most installers need this."
} else {
    "On this computer, with the same access as when you start it yourself."
};
const SANDBOX_TEXT: &str = "It cannot reach your files, and what it writes is deleted. It can still go online.";
const LOOKUP_TEXT: &str = if cfg!(windows) {
    "Site names are recorded when Aftermark runs as administrator. You can also ask DNS who these addresses belong to, which goes online."
} else {
    "DNS may know who these addresses belong to. Asking goes online."
};
const UI_FONT: &str = if cfg!(windows) { "Segoe UI" } else { ".SystemUIFont" };

enum Screen {
    Start,
    Confirm(PathBuf),
    Running { program: PathBuf, phase: Phase, control: Control },
    Receipt(Box<Opened>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Risks,
    Network,
    Files(Change),
}

struct Opened {
    receipt: Receipt,
    lines: Vec<Line>,
    findings: Vec<Finding>,
    tab: Tab,
    /// Indexes into `receipt.files` shown on a files tab.
    rows: Vec<usize>,
    undone: bool,
    plan: Option<Plan>,
    just_printed: bool,
    looking_up: bool,
}

enum Message {
    Phase(Phase),
    Done(Result<Box<Receipt>>),
}

pub struct Aftermark {
    focus: FocusHandle,
    history: Vec<Header>,
    screen: Screen,
    notice: Option<SharedString>,
    files_scroll: UniformListScrollHandle,
    paper_scroll: ScrollHandle,
    /// The user was told that closing now loses the receipt.
    warned_about_closing: bool,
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
        let app = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_, cx| app.update(cx, Self::may_close).unwrap_or(true));
        let mut this = Self {
            focus,
            history: Vec::new(),
            screen: Screen::Start,
            notice: None,
            files_scroll: UniformListScrollHandle::new(),
            paper_scroll: ScrollHandle::new(),
            warned_about_closing: false,
        };
        this.load_history();
        if let Some(program) = std::env::args_os().nth(1) {
            this.offer(Some(&program.into()), cx);
        } else if let Some(newest) = this.history.first() {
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

    fn may_close(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.busy() || self.warned_about_closing {
            return true;
        }
        self.warned_about_closing = true;
        self.notice = Some("The receipt is not ready yet. Close again to give it up.".into());
        cx.notify();
        false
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
        let mut opened = Opened {
            lines: render::lines(&receipt),
            findings: risk::findings(&receipt),
            undone: undo::is_undone(receipt.id),
            receipt,
            tab: Tab::Risks,
            rows: Vec::new(),
            plan: None,
            just_printed,
            looking_up: false,
        };
        // Older receipts have no risks or connections to show.
        if opened.receipt.activity.is_none() {
            opened.show_tab(Tab::Files(Change::Added));
        }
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
            let answer = answer.await;
            this.update(cx, |this, cx| match answer {
                Ok(Ok(Some(paths))) => this.offer(paths.first(), cx),
                Ok(Err(e)) => {
                    this.notice = Some(format!("Cannot open the file picker: {e}. Drop the file here instead.").into());
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    fn offer(&mut self, path: Option<&PathBuf>, cx: &mut Context<Self>) {
        let Some(path) = path else { return };
        if self.busy() {
            return;
        }
        let runnable = runner::is_runnable(path);
        if runnable {
            self.notice = None;
            self.screen = Screen::Confirm(path.clone());
        } else {
            self.notice = Some(format!("{} {NOT_RUNNABLE}", file_name(path)).into());
        }
        cx.notify();
    }

    fn start(&mut self, program: PathBuf, in_sandbox: bool, cx: &mut Context<Self>) {
        let places = match Places::standard(&[]) {
            Ok(places) => places,
            Err(e) => {
                self.notice = Some(format!("{e:#}").into());
                cx.notify();
                return;
            }
        };
        self.warned_about_closing = false;
        let control = Control::default();
        self.notice = None;
        self.screen =
            Screen::Running { program: program.clone(), phase: Phase::LookingBefore, control: control.clone() };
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
            let on_phase = |phase| {
                let _ = messages.unbounded_send(Message::Phase(phase));
            };
            let result = if in_sandbox {
                run_in_sandbox(request, &control, on_phase)
            } else {
                runner::run(&request, &control, on_phase)
            };
            let _ = messages.unbounded_send(Message::Done(result.map(Box::new)));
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
                            this.show(*receipt, true);
                            this.load_history();
                        }
                        Message::Done(Err(e)) => {
                            // Back to the choice, where the other way to run it is one click away.
                            let before = std::mem::replace(&mut this.screen, Screen::Start);
                            if let Screen::Running { program, .. } = before {
                                this.screen = Screen::Confirm(program);
                            }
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
        let folder = dirs::picture_dir().or_else(dirs::home_dir).unwrap_or_default();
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

    fn look_up_names(&mut self, cx: &mut Context<Self>) {
        let Some(opened) = self.opened() else { return };
        if opened.looking_up {
            return;
        }
        opened.looking_up = true;
        let mut receipt = opened.receipt.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let (receipt, found, saved) = cx
                .background_spawn(async move {
                    let found = receipt.activity.as_mut().map_or(0, |a| a.look_up_names());
                    let saved = if found > 0 { store::update(&receipt) } else { Ok(()) };
                    (receipt, found, saved)
                })
                .await;
            this.update(cx, |this, cx| {
                // The user may have opened another receipt meanwhile.
                if let Some(opened) = this.opened().filter(|o| o.receipt.id == receipt.id) {
                    opened.lines = render::lines(&receipt);
                    opened.findings = risk::findings(&receipt);
                    opened.receipt = receipt;
                    opened.looking_up = false;
                    this.notice = Some(match saved {
                        Ok(()) => format!("Found {found} names. Some addresses have none registered.").into(),
                        Err(e) => format!("{e:#}").into(),
                    });
                    cx.notify();
                }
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
        let mut rows: Vec<AnyElement> = Vec::new();
        let mut last_day = "";
        for r in &self.history {
            let id = r.id;
            let (day, time) = (r.started.get(..10).unwrap_or_default(), r.started.get(11..16).unwrap_or_default());
            if day != last_day {
                last_day = day;
                rows.push(
                    div()
                        .pt(px(if rows.is_empty() { 0. } else { 14. }))
                        .pb(px(6.))
                        .px(px(10.))
                        .text_size(px(12.))
                        .text_color(rgb(TEXT_SOFT))
                        .child(day_name(day))
                        .into_any_element(),
                );
            }
            let active = selected == Some(id);
            let (text, soft) = if active { (INK, INK_SOFT) } else { (TEXT, TEXT_SOFT) };
            rows.push(
                div()
                    .id(("receipt", id as usize))
                    .role(Role::Button)
                    .aria_label(format!("Receipt {id}, {}", r.title))
                    .tab_index(0)
                    .flex_none()
                    .px(px(10.))
                    .py(px(7.))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .rounded(px(7.))
                    .border_2()
                    .border_color(gpui::transparent_black())
                    .focus_visible(|s| s.border_color(rgb(FOCUS)))
                    .text_color(rgb(text))
                    .map(|row| {
                        if active { row.bg(rgb(PAPER)) } else { row.cursor_pointer().hover(|s| s.bg(rgb(COUNTER_DIM))) }
                    })
                    .child(icon(if r.sandboxed { "shield" } else { "receipt" }, 18., soft))
                    .child(div().flex_1().min_w_0().truncate().child(r.title.clone()))
                    .child(div().flex_none().text_size(px(12.)).text_color(rgb(soft)).child(time.to_string()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.busy() {
                            this.open(id, cx);
                        }
                    }))
                    .into_any_element(),
            );
        }
        div()
            .flex_none()
            .w(px(256.))
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(RAIL))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .px(px(20.))
                    .pt(px(18.))
                    .pb(px(16.))
                    .child(icon("receipt", 24., PAPER))
                    .child(div().font_family("Departure Mono").text_size(px(20.)).child("Aftermark")),
            )
            .child(div().px(px(14.)).pb(px(18.)).child(
                button("choose", "plus", "Choose a program", Kind::Primary).w_full().on_click(cx.listener(
                    |this, _, _, cx| {
                        if !this.busy() {
                            this.choose(cx);
                        }
                    },
                )),
            ))
            .child(
                div()
                    .id("history")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(px(14.))
                    .pb(px(14.))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .children(rows),
            )
    }

    fn centered(&self, content: impl IntoElement) -> Div {
        div().flex_1().min_h_0().p(px(28.)).flex().items_center().justify_center().child(content)
    }

    fn start_screen(&self, cx: &mut Context<Self>) -> Div {
        self.centered(
            div()
                .id("drop-zone")
                .size_full()
                .max_w(px(760.))
                .max_h(px(520.))
                .rounded(px(18.))
                .border_2()
                .border_dashed()
                .border_color(rgb(RAISED_LIT))
                .drag_over::<ExternalPaths>(|style, _, _, _| style.bg(rgb(RAISED)).border_color(rgb(AMBER)))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(16.))
                .child(tile("drop", 72., PAPER, INK))
                .child(heading("See what a program leaves behind").pt(px(8.)))
                .child(
                    div()
                        .max_w(px(460.))
                        .text_center()
                        .text_color(rgb(TEXT_SOFT))
                        .child("Drop an installer or any other program here. You get a receipt with the files it added, the settings it changed and the servers it talked to."),
                )
                .child(div().pt(px(8.)).child(
                    button("choose-here", "plus", "Choose a program", Kind::Primary)
                        .on_click(cx.listener(|this, _, _, cx| this.choose(cx))),
                )),
        )
    }

    fn confirm_screen(&self, program: &Path, cx: &mut Context<Self>) -> Div {
        let choice = |id: &'static str, picture, title: &'static str, text: &'static str, in_sandbox| {
            let program = program.to_path_buf();
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(title)
                .tab_index(0)
                .p(px(14.))
                .flex()
                .gap(px(14.))
                .rounded(px(10.))
                .border_2()
                .border_color(rgb(PAPER_DIM))
                .bg(rgb(PAPER_DIM))
                .cursor_pointer()
                .hover(|s| s.border_color(rgb(COUNTER)))
                .active(|s| s.opacity(0.85))
                .focus_visible(|s| s.border_color(rgb(COUNTER)))
                .child(tile(picture, 40., COUNTER, PAPER))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
                        .child(div().text_color(rgb(INK_SOFT)).child(text)),
                )
                .on_click(cx.listener(move |this, _, _, cx| this.start(program.clone(), in_sandbox, cx)))
        };
        self.centered(paper(
            div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .pb(px(14.))
                .child(heading(&format!("Run {}?", file_name(program))))
                .child(div().pb(px(6.)).text_color(rgb(INK_SOFT)).child(render::tilde(&program.to_string_lossy())))
                .child(choice("run", "play", "Run it", RUN_TEXT, false))
                .child(choice("run-sandbox", "shield", "Run in sandbox", SANDBOX_TEXT, true))
                .child(div().pt(px(4.)).flex().child(button("cancel", "undo", "Cancel", Kind::OnPaper).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.screen = Screen::Start;
                        cx.notify();
                    }),
                ))),
        ))
    }

    fn running_screen(&self, title: &str, phase: Phase, control: &Control) -> Div {
        let step = |n: usize, now: usize, title: &'static str, text: &'static str| {
            let mark = if n < now {
                tile("check", 32., COUNTER, PAPER).into_any_element()
            } else if n == now {
                div()
                    .size(px(32.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon("spinner", 26., COUNTER).with_animation(
                        ("spin", n),
                        Animation::new(Duration::from_millis(1100)).repeat(),
                        |svg, t| svg.with_transformation(Transformation::rotate(percentage(t))),
                    ))
                    .into_any_element()
            } else {
                tile("clock", 32., PAPER_DIM, INK_SOFT).into_any_element()
            };
            div().flex().gap(px(14.)).child(mark).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .pt(px(6.))
                    .text_color(rgb(if n > now { INK_SOFT } else { INK }))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
                    .when(n == now, |d| d.child(div().text_color(rgb(INK_SOFT)).child(text))),
            )
        };
        let (now, waiting) = match phase {
            Phase::LookingBefore => (0, false),
            Phase::Running => (1, false),
            Phase::WaitingForChildren => (1, true),
            Phase::LookingAfter => (2, false),
        };
        let run_text = if waiting {
            "The program closed but left something running. Finish now if you are done with it."
        } else {
            "Go through the program as usual. The receipt prints when it closes, or when you finish here."
        };
        let control = control.clone();
        self.centered(paper(
            div()
                .flex()
                .flex_col()
                .gap(px(18.))
                .pb(px(14.))
                .child(heading(title))
                .child(step(0, now, "Look at the computer", "The program starts when this is done."))
                .child(step(1, now, "Run the program", run_text))
                .child(step(2, now, "Look again", "Comparing with the first look."))
                .when(now == 1, |d| {
                    d.child(
                        div().flex().pl(px(46.)).child(
                            button("finish", "check", "Finish now", Kind::OnPaper)
                                .on_click(move |_, _, _| control.finish()),
                        ),
                    )
                }),
        ))
    }

    fn receipt_screen(&self, opened: &Opened, cx: &mut Context<Self>) -> Div {
        let receipt = &opened.receipt;
        let strip = paper(receipt_text().children(opened.lines.iter().map(receipt_line)));
        let strip = if opened.just_printed {
            // The slip feeds out of the printer, once, when a run ends.
            div()
                .overflow_hidden()
                .child(strip)
                .with_animation(
                    ("print", receipt.id as usize),
                    Animation::new(Duration::from_millis(1200)).with_easing(ease_out_quint()),
                    |slip, t| if t < 1. { slip.max_h(px(60. + 1400. * t)) } else { slip },
                )
                .into_any_element()
        } else {
            strip.into_any_element()
        };
        let strip = div()
            .id("paper")
            .h_full()
            .overflow_y_scroll()
            .track_scroll(&self.paper_scroll)
            .px(px((PRINTER_WIDTH - PAPER_WIDTH) / 2.))
            .pb(px(44.))
            .child(strip);

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .gap(px(28.))
            .pl(px(24.))
            .child(printer(strip))
            .child(self.details_panel(opened, cx))
    }

    fn details_panel(&self, opened: &Opened, cx: &mut Context<Self>) -> Div {
        let count = |change| opened.receipt.count(change).0;
        let worth = opened.findings.iter().filter(|f| f.level != Level::Info).count();
        let connections = opened.receipt.activity.as_ref().map_or(0, |a| a.connections.len());
        let tabs = [
            ("shield", "Risks", worth, Tab::Risks),
            ("globe", "Network", connections, Tab::Network),
            ("file", "New", count(Change::Added), Tab::Files(Change::Added)),
            ("pencil", "Changed", count(Change::Modified), Tab::Files(Change::Modified)),
            ("trash", "Removed", count(Change::Removed), Tab::Files(Change::Removed)),
        ];
        let tabs: Vec<_> = tabs
            .into_iter()
            .enumerate()
            .map(|(n, (picture, label, count, tab))| {
                let active = opened.tab == tab;
                let color = if active { INK } else { TEXT_SOFT };
                div()
                    .id(("tab", n))
                    .role(Role::Tab)
                    .aria_label(format!("{label}, {count}"))
                    .tab_index(0)
                    .h(px(34.))
                    .px(px(8.))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .rounded(px(7.))
                    .border_2()
                    .border_color(gpui::transparent_black())
                    .text_color(rgb(color))
                    .map(|tab| {
                        if active {
                            tab.bg(rgb(PAPER)).font_weight(FontWeight::SEMIBOLD)
                        } else {
                            tab.cursor_pointer().hover(|s| s.bg(rgb(RAISED)).text_color(rgb(TEXT)))
                        }
                    })
                    .focus_visible(|s| s.border_color(rgb(FOCUS)))
                    .child(icon(picture, 17., color))
                    .child(label)
                    .child(div().text_color(rgb(if active { INK_SOFT } else { TEXT_SOFT })).child(count.to_string()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.files_scroll = UniformListScrollHandle::new();
                        if let Some(opened) = this.opened() {
                            opened.show_tab(tab);
                        }
                        cx.notify();
                    }))
            })
            .collect();

        let body = match opened.tab {
            Tab::Risks => risks_list(opened),
            Tab::Network => network_list(opened, cx),
            Tab::Files(change) if opened.rows.is_empty() => match change {
                Change::Added => empty("file", "No new files in the watched folders."),
                Change::Modified => empty("pencil", "No existing files were changed."),
                Change::Removed => empty("trash", "No files were removed."),
            },
            Tab::Files(_) => uniform_list("files", opened.rows.len(), cx.processor(Self::file_rows))
                .track_scroll(&self.files_scroll)
                .size_full()
                .into_any_element(),
        };

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .gap(px(16.))
            .pt(px(24.))
            .pr(px(24.))
            .pb(px(20.))
            .child(verdict(opened))
            .child(div().flex().flex_wrap().gap(px(2.)).children(tabs))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(LINE))
                    .bg(rgb(TRAY))
                    .p(px(8.))
                    .flex()
                    .flex_col()
                    .child(body),
            )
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
                // Files from the sandbox are already gone.
                let path = (!opened.receipt.sandboxed).then(|| file.path.clone());
                let shown = render::tilde(&file.path);
                let split = shown.rfind(std::path::MAIN_SEPARATOR).map_or(0, |n| n + 1);
                let (folder, name) = shown.split_at(split);
                div()
                    .id(("file", n))
                    .w_full()
                    .h(px(32.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .rounded(px(6.))
                    .child(icon("file", 16., TEXT_SOFT))
                    .child(div().flex_none().max_w(relative(0.6)).truncate().child(name.to_string()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis_middle()
                            .text_size(px(12.))
                            .text_color(rgb(TEXT_SOFT))
                            .child(folder.to_string()),
                    )
                    .child(div().flex_none().text_color(rgb(TEXT_SOFT)).child(render::size(bytes)))
                    .when_some(path, |row, path| {
                        row.cursor_pointer()
                            .hover(|s| s.bg(rgb(RAISED)))
                            .on_click(move |_, _, cx| cx.reveal_path(Path::new(&path)))
                    })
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
        row.child(
            button("image", "image", "Save image", Kind::Primary)
                .on_click(cx.listener(|this, _, _, cx| this.save_image(cx))),
        )
        .when(opened.undone, |row| {
            row.child(
                button("restore", "undo", "Put files back", Kind::Plain)
                    .on_click(cx.listener(|this, _, _, cx| this.restore(cx))),
            )
        })
        .when(!opened.undone && !opened.receipt.sandboxed && has_new > 0, |row| {
            row.child(button("undo", "undo", "Undo new files", Kind::Plain).on_click(cx.listener(|this, _, _, cx| {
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
        .rounded(px(12.))
        .bg(rgb(TRAY))
        .border_1()
        .border_color(rgb(AMBER))
        .child(if blocked {
            format!(
                "This run installed {}. Uninstall it the usual way instead, so nothing is left broken.",
                plan.installed.join(", ")
            )
        } else {
            summary
        })
        .when(!plan.kept.is_empty() && !blocked, |d| {
            let (path, why) = &plan.kept[0];
            let name: String = file_name(Path::new(path)).chars().take(40).collect();
            d.child(
                div()
                    .text_color(rgb(TEXT_SOFT))
                    .child(format!("{} will stay. For example, {name} {why}.", render::files(plan.kept.len()))),
            )
        })
        .child(
            row.when(!blocked && !plan.files.is_empty(), |row| {
                row.child(
                    button("confirm-undo", "undo", "Move to quarantine", Kind::Primary)
                        .on_click(cx.listener(|this, _, _, cx| this.undo(cx))),
                )
            })
            .child(button("cancel-undo", "check", "Leave them", Kind::Plain).on_click(cx.listener(
                |this, _, _, cx| {
                    if let Some(opened) = this.opened() {
                        opened.plan = None;
                    }
                    cx.notify();
                },
            ))),
        )
}

impl Opened {
    fn show_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.rows = match tab {
            Tab::Files(change) => {
                let matches = |(_, f): &(usize, &FileChange)| f.change == change && f.kind == FileKind::File;
                let mut rows: Vec<_> = self.receipt.files.iter().enumerate().filter(matches).map(|(n, _)| n).collect();
                rows.sort_by_key(|n| {
                    std::cmp::Reverse(self.receipt.files[*n].size.max(self.receipt.files[*n].old_size))
                });
                rows
            }
            _ => Vec::new(),
        };
    }
}

fn empty(picture: &'static str, text: &'static str) -> AnyElement {
    div()
        .size_full()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(12.))
        .text_color(rgb(TEXT_SOFT))
        .child(icon(picture, 36., RAISED_LIT))
        .child(text)
        .into_any_element()
}

const NOT_RECORDED: &str = "This receipt was made before version 0.2, so this was not recorded.";

/// The answer most people came for, before any detail.
fn verdict(opened: &Opened) -> Div {
    let receipt = &opened.receipt;
    let count = |level| opened.findings.iter().filter(|f| f.level == level).count();
    let things = |n, one: &str, many: &str| if n == 1 { one.to_string() } else { format!("{n} {many}") };
    let (picture, fill, color, headline) = match (count(Level::Warning), count(Level::Caution)) {
        _ if receipt.activity.is_none() => ("info", RAISED, TEXT, "Risks were not recorded".into()),
        (0, 0) => ("check", RAISED_LIT, TEXT, "No known warning signs".into()),
        (0, n) => ("alert", AMBER, INK, things(n, "One thing worth a look", "things worth a look")),
        (n, _) => ("alert", RED, 0xffffff, things(n, "One warning", "warnings")),
    };
    let place = if receipt.sandboxed { "Ran in the sandbox" } else { "Ran on this computer" };
    let exit = receipt.exit_code.map_or("still running".into(), |c| format!("exit code {c}"));
    div().flex().items_center().gap(px(16.)).child(tile(picture, 52., fill, color)).child(
        div().flex_1().min_w_0().child(heading(&headline)).child(
            div()
                .truncate()
                .text_color(rgb(TEXT_SOFT))
                .child(format!("{place} for {}, {exit}", render::duration(receipt.duration_ms))),
        ),
    )
}

fn risks_list(opened: &Opened) -> AnyElement {
    const SHOWN: usize = 5;
    if opened.receipt.activity.is_none() {
        return empty("shield", NOT_RECORDED);
    }
    if opened.findings.is_empty() {
        return empty("shield", risk::NO_FINDINGS);
    }
    let clean = opened.findings.iter().all(|f| f.level == Level::Info);
    let findings = opened.findings.iter().enumerate().map(|(n, f)| {
        let (picture, fill, color) = match f.level {
            Level::Warning => ("alert", RED, 0xffffff),
            Level::Caution => ("alert", AMBER, INK),
            Level::Info => ("info", RAISED, TEXT),
        };
        let more = f.items.len().saturating_sub(SHOWN);
        div()
            .p(px(14.))
            .flex()
            .gap(px(14.))
            .when(n > 0 || clean, |d| d.border_t_1().border_color(rgb(LINE)))
            .child(tile(picture, 34., fill, color))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .gap(px(12.))
                            .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child(f.title))
                            .child(
                                div().flex_none().text_size(px(12.)).text_color(rgb(TEXT_SOFT)).child(f.level.label()),
                            ),
                    )
                    .child(div().text_color(rgb(TEXT_SOFT)).child(f.why))
                    .child(
                        div()
                            .mt(px(8.))
                            .px(px(10.))
                            .py(px(6.))
                            .rounded(px(6.))
                            .bg(rgb(RAIL))
                            .children(f.items.iter().take(SHOWN).map(|item| {
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis_middle()
                                    .child(render::tilde(item))
                            }))
                            .when(more > 0, |d| {
                                d.child(div().text_color(rgb(TEXT_SOFT)).child(format!("and {more} more")))
                            }),
                    ),
            )
    });
    div()
        .id("risks")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .when(clean, |d| d.child(div().p(px(14.)).child(risk::NO_FINDINGS)))
        .children(findings)
        .into_any_element()
}

fn network_list(opened: &Opened, cx: &mut Context<Aftermark>) -> AnyElement {
    let Some(activity) = &opened.receipt.activity else { return empty("globe", NOT_RECORDED) };
    if activity.connections.is_empty() {
        return empty("globe", "No connections were seen. Very short ones can be missed.");
    }
    let rows = activity.connections.iter().enumerate().map(|(n, c)| {
        let (label, fill, color) = match c.port {
            443 => ("HTTPS".to_string(), RAISED, TEXT),
            80 => ("HTTP".to_string(), AMBER, INK),
            port => (format!("Port {port}"), AMBER, INK),
        };
        div()
            .flex_none()
            .px(px(14.))
            .py(px(10.))
            .flex()
            .items_center()
            .gap(px(14.))
            .when(n > 0, |d| d.border_t_1().border_color(rgb(LINE)))
            .child(icon("globe", 20., TEXT_SOFT))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().truncate().child(c.host.clone().unwrap_or_else(|| c.address.to_string())))
                    .child(div().truncate().text_size(px(12.)).text_color(rgb(TEXT_SOFT)).child(if c.host.is_some() {
                        format!("{} by {}", c.address, c.process)
                    } else {
                        format!("by {}", c.process)
                    })),
            )
            .child(
                div()
                    .flex_none()
                    .px(px(8.))
                    .py(px(2.))
                    .rounded(px(5.))
                    .bg(rgb(fill))
                    .text_color(rgb(color))
                    .text_size(px(12.))
                    .child(label),
            )
    });
    div()
        .id("network")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .children(rows)
        .when(activity.unnamed() > 0, |d| {
            let label = if opened.looking_up { "Looking up names" } else { "Look up names" };
            d.child(
                div()
                    .p(px(14.))
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .child(div().flex_1().min_w_0().text_color(rgb(TEXT_SOFT)).child(LOOKUP_TEXT))
                    .child(
                        button("lookup", "search", label, Kind::Plain)
                            .on_click(cx.listener(|this, _, _, cx| this.look_up_names(cx))),
                    ),
            )
        })
        .into_any_element()
}

/// Turns an ISO date into the way people say it.
fn day_name(day: &str) -> String {
    let today = chrono::Local::now().date_naive();
    match day.parse::<chrono::NaiveDate>() {
        Ok(d) if d == today => "Today".into(),
        Ok(d) if Some(d) == today.pred_opt() => "Yesterday".into(),
        Ok(d) => d.format("%-d %B %Y").to_string(),
        Err(_) => day.into(),
    }
}

fn run_in_sandbox(request: Request, control: &Control, on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    let Request { program, args, title, .. } = request;
    let request = sandbox::Request { program, args, title, network: true, bring: None, child_grace: None };
    sandbox::run(&request, control, on_phase)
}

fn heading(text: &str) -> Div {
    div().text_size(px(22.)).line_height(px(28.)).font_weight(FontWeight::SEMIBOLD).child(text.to_string())
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

impl Render for Aftermark {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.screen {
            Screen::Start => self.start_screen(cx),
            Screen::Confirm(program) => self.confirm_screen(program, cx),
            Screen::Running { program, phase, control } => self.running_screen(&file_name(program), *phase, control),
            Screen::Receipt(opened) => self.receipt_screen(opened, cx),
        };
        div()
            .id("aftermark")
            .track_focus(&self.focus)
            .on_action(cx.listener(|_, _: &NextControl, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &PreviousControl, window, cx| window.focus_prev(cx)))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| this.offer(paths.paths().first(), cx)))
            .size_full()
            .flex()
            .bg(linear_gradient(160., linear_color_stop(rgb(COUNTER_LIT), 0.), linear_color_stop(rgb(COUNTER_DIM), 1.)))
            .text_color(rgb(TEXT))
            .font_family(UI_FONT)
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
