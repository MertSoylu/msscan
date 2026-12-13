//! Live terminal UI (ratatui): a brand strip, live counters and throughput,
//! the findings list with severity badges, and the selected finding's
//! evidence and reproduce commands.

use crate::engine::Scanner;
use crate::events::{EventSink, Phase, Progress, ScanEvent};
use crate::finding::{Category, Confidence, Finding, Severity};
use crate::http::Stats;
use crate::report::ScanReport;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, LineGauge, List, ListItem, ListState, Paragraph, Sparkline, Wrap,
};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Palette. Named ANSI colours only, so the UI follows the terminal theme
/// and works without truecolor support.
const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const PROVEN: Color = Color::Red;
const UNVERIFIED: Color = Color::Yellow;
const GOOD: Color = Color::Green;

/// Below this width the findings list and the evidence pane are stacked.
const STACK_BELOW: u16 = 100;
/// Below this width the counters collapse into a single line.
const COMPACT_BELOW: u16 = 72;
/// The activity log is shown only on terminals at least this tall.
const LOG_FROM_HEIGHT: u16 = 32;
/// Throughput is sampled this often; the sparkline keeps `RATE_SAMPLES`.
const RATE_EVERY: Duration = Duration::from_millis(500);
const RATE_SAMPLES: usize = 240;

struct State {
    target: String,
    max_pages: u64,
    phase: Phase,
    failed: bool,
    findings: Vec<Finding>,
    list: ListState,
    /// Set once the user moves the selection; until then the most severe
    /// finding stays selected as the list grows.
    browsed: bool,
    detail_scroll: u16,
    /// One more than the furthest the evidence pane can scroll.
    detail_lines: u16,
    log: VecDeque<(Duration, bool, String)>,
    running: Vec<&'static str>,
    finished: Vec<&'static str>,
    started: Instant,
    elapsed_at_end: Option<Duration>,
    rate: VecDeque<u64>,
    rate_last: Option<(Instant, u64)>,
}

/// What a key press asks the UI loop to do.
#[derive(Debug, PartialEq, Eq)]
enum KeyAction {
    Quit,
    None,
}

impl State {
    fn new(target: String, max_pages: u64) -> Self {
        State {
            target,
            max_pages,
            phase: Phase::Crawling,
            failed: false,
            findings: Vec::new(),
            list: ListState::default(),
            browsed: false,
            detail_scroll: 0,
            detail_lines: 0,
            log: VecDeque::new(),
            running: Vec::new(),
            finished: Vec::new(),
            started: Instant::now(),
            elapsed_at_end: None,
            rate: VecDeque::new(),
            rate_last: None,
        }
    }

    fn handle_key(&mut self, k: &KeyEvent) -> KeyAction {
        if is_quit(k) {
            return KeyAction::Quit;
        }
        match k.code {
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::PageUp => self.move_sel(-10),
            KeyCode::PageDown => self.move_sel(10),
            KeyCode::Home | KeyCode::Char('g') => self.move_sel(i64::MIN / 2),
            KeyCode::End | KeyCode::Char('G') => self.move_sel(i64::MAX / 2),
            KeyCode::Char('d') => self.scroll_detail(5),
            KeyCode::Char('u') => self.scroll_detail(-5),
            _ => {}
        }
        KeyAction::None
    }

    fn apply(&mut self, ev: ScanEvent) {
        match ev {
            ScanEvent::Phase(p) => self.phase = p,
            ScanEvent::Info(m) => self.push_log(false, m),
            ScanEvent::Warn(m) => self.push_log(true, m),
            ScanEvent::CheckStarted(id) => self.running.push(id),
            ScanEvent::CheckFinished(id) => {
                self.running.retain(|r| *r != id);
                self.finished.push(id);
            }
            ScanEvent::Finding(f) => {
                // Keep the selected finding selected while the sorted list
                // grows around it.
                let selected_id = self
                    .list
                    .selected()
                    .and_then(|i| self.findings.get(i))
                    .map(|x| x.id.clone());
                // A confirmed finding replaces its unverified twin.
                if f.confidence == Confidence::Confirmed {
                    self.findings.retain(|x| {
                        !(x.confidence == Confidence::Unverified
                            && x.rule_id == f.rule_id
                            && x.location.parameter == f.location.parameter
                            && x.location.url.split('?').next() == f.location.url.split('?').next())
                    });
                }
                self.findings.push(*f);
                crate::engine::sort_findings(&mut self.findings);
                let pos = selected_id
                    .filter(|_| self.browsed)
                    .and_then(|id| self.findings.iter().position(|x| x.id == id))
                    .unwrap_or(0);
                if pos != self.list.selected().unwrap_or(usize::MAX) {
                    self.list.select(Some(pos));
                }
            }
        }
    }

    fn push_log(&mut self, warn: bool, m: String) {
        self.log.push_back((self.elapsed(), warn, m));
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }

    fn move_sel(&mut self, delta: i64) {
        if self.findings.is_empty() {
            return;
        }
        let cur = self.list.selected().unwrap_or(0) as i64;
        let next = cur
            .saturating_add(delta)
            .clamp(0, self.findings.len() as i64 - 1) as usize;
        if self.list.selected() != Some(next) {
            self.detail_scroll = 0;
        }
        self.browsed = true;
        self.list.select(Some(next));
    }

    fn scroll_detail(&mut self, delta: i32) {
        let max = self.detail_lines.saturating_sub(1) as i32;
        self.detail_scroll = (self.detail_scroll as i32 + delta).clamp(0, max.max(0)) as u16;
    }

    /// Record requests/second for the throughput sparkline.
    fn sample_rate(&mut self, requests: u64, now: Instant) {
        match self.rate_last {
            None => self.rate_last = Some((now, requests)),
            Some((t, n)) if now.duration_since(t) >= RATE_EVERY => {
                let secs = now.duration_since(t).as_secs_f64();
                let per_sec = (requests.saturating_sub(n) as f64 / secs).round() as u64;
                self.rate.push_back(per_sec);
                while self.rate.len() > RATE_SAMPLES {
                    self.rate.pop_front();
                }
                self.rate_last = Some((now, requests));
            }
            Some(_) => {}
        }
    }

    fn elapsed(&self) -> Duration {
        self.elapsed_at_end
            .unwrap_or_else(|| self.started.elapsed())
    }

    fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for x in &self.findings {
            if x.is_proven() {
                c.proven += 1;
                c.by_severity[x.severity as usize] += 1;
            } else if x.confidence == Confidence::Unverified {
                c.unverified += 1;
            } else {
                c.hardening += 1;
            }
        }
        c
    }
}

#[derive(Default)]
struct Counts {
    proven: usize,
    unverified: usize,
    hardening: usize,
    /// Proven findings per severity, indexed by `Severity as usize`.
    by_severity: [usize; 5],
}

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn sev_color(s: Severity) -> Color {
    match s {
        Severity::Critical => Color::Magenta,
        Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
        Severity::Info => Color::Gray,
    }
}

fn sev_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

/// A filled, fixed-width badge such as ` CRIT `.
fn pill(text: &str, bg: Color, width: usize) -> Span<'static> {
    Span::styled(
        format!(" {text:<width$} ", width = width.saturating_sub(2)),
        Style::default()
            .fg(Color::Black)
            .bg(bg)
            .add_modifier(Modifier::BOLD),
    )
}

fn sev_pill(s: Severity) -> Span<'static> {
    pill(sev_label(s), sev_color(s), 6)
}

fn panel(title: &str) -> Block<'_> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(MUTED))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
}

fn dim(s: impl Into<String>) -> Span<'static> {
    Span::styled(s.into(), Style::default().fg(MUTED))
}

fn bold(s: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(
        s.into(),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}

fn fmt_elapsed(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 60 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{:.1}s", d.as_secs_f64())
    }
}

fn draw(f: &mut Frame, st: &mut State, stats: &Stats, progress: &Progress) {
    let area = f.area();
    let compact = area.width < COMPACT_BELOW;
    let show_log = area.height >= LOG_FROM_HEIGHT;
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(if compact { 1 } else { 4 }),
        Constraint::Length(3),
        Constraint::Min(6),
        Constraint::Length(if show_log { 7 } else { 0 }),
        Constraint::Length(1),
    ])
    .split(area);

    draw_header(f, st, rows[0]);
    if compact {
        draw_counters_compact(f, st, stats, progress, rows[1]);
    } else {
        draw_counters(f, st, stats, progress, rows[1]);
    }
    draw_progress(f, st, progress, rows[2]);

    let main = if area.width < STACK_BELOW {
        Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)]).split(rows[3])
    } else {
        Layout::horizontal([Constraint::Percentage(46), Constraint::Percentage(54)]).split(rows[3])
    };
    draw_list(f, st, main[0]);
    draw_detail(f, st, main[1]);
    if show_log {
        draw_log(f, st, rows[4]);
    }
    draw_footer(f, rows[5]);
}

fn phase_pill(st: &State) -> Span<'static> {
    match (st.failed, st.phase) {
        (true, _) => pill("✖ FAILED", Color::Red, 11),
        (_, Phase::Crawling) => pill("● CRAWLING", Color::Blue, 12),
        (_, Phase::Checking) => pill("● VERIFYING", UNVERIFIED, 13),
        (_, Phase::Done) => pill("✔ DONE", GOOD, 8),
    }
}

fn draw_header(f: &mut Frame, st: &State, area: Rect) {
    let right = Line::from(vec![
        phase_pill(st),
        Span::raw(" "),
        bold(fmt_elapsed(st.elapsed()), Color::White),
        Span::raw(" "),
    ]);
    let right_w = right.width() as u16;
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_w)]).areas(area);
    let left = Line::from(vec![Span::styled(
        " ◆ msscan ",
        Style::default()
            .fg(Color::Black)
            .bg(ACCENT)
            .add_modifier(Modifier::BOLD),
    )]);
    let mut left = left;
    if area.width >= STACK_BELOW {
        left.push_span(dim(format!(" v{} ", env!("CARGO_PKG_VERSION"))));
        left.push_span(Span::styled(
            "proof, not noise ",
            Style::default().fg(ACCENT).add_modifier(Modifier::ITALIC),
        ));
    } else {
        left.push_span(Span::raw(" "));
    }
    left.push_span(dim("› "));
    left.push_span(bold(st.target.clone(), Color::White));
    f.render_widget(Paragraph::new(left), left_area);
    f.render_widget(Paragraph::new(right), right_area);
}

fn stat_card(f: &mut Frame, area: Rect, title: &str, value: String, sub: String, color: Color) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if color == ACCENT { MUTED } else { color }))
        .title(dim(format!(" {title} ")));
    let text = vec![Line::from(bold(value, color)), Line::from(dim(sub))];
    f.render_widget(Paragraph::new(text).block(block), area);
}

fn draw_counters(f: &mut Frame, st: &State, stats: &Stats, progress: &Progress, area: Rect) {
    let (pages, _, _) = progress.snapshot();
    let requests = stats.requests();
    let secs = st.elapsed().as_secs_f64().max(0.1);
    let c = st.counts();
    let with_spark = area.width >= STACK_BELOW;
    let mut cons = vec![Constraint::Fill(1); 5];
    if with_spark {
        cons.push(Constraint::Fill(2));
    }
    let cards = Layout::horizontal(cons).split(area);
    stat_card(
        f,
        cards[0],
        "requests",
        requests.to_string(),
        format!("{:.1}/s", requests as f64 / secs),
        ACCENT,
    );
    stat_card(
        f,
        cards[1],
        "pages",
        pages.to_string(),
        format!("of {} max", st.max_pages),
        ACCENT,
    );
    stat_card(
        f,
        cards[2],
        "proven",
        c.proven.to_string(),
        "exploit verified".into(),
        if c.proven > 0 { PROVEN } else { GOOD },
    );
    stat_card(
        f,
        cards[3],
        "unverified",
        c.unverified.to_string(),
        "needs review".into(),
        if c.unverified > 0 { UNVERIFIED } else { ACCENT },
    );
    stat_card(
        f,
        cards[4],
        "hardening",
        c.hardening.to_string(),
        "notes".into(),
        ACCENT,
    );
    if with_spark {
        let inner_w = cards[5].width.saturating_sub(2) as usize;
        let data: Vec<u64> = st
            .rate
            .iter()
            .skip(st.rate.len().saturating_sub(inner_w))
            .copied()
            .collect();
        let peak = data.iter().copied().max().unwrap_or(0);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MUTED))
            .title(dim(" throughput "))
            .title_top(Line::from(dim(format!(" peak {peak}/s "))).right_aligned());
        f.render_widget(
            Sparkline::default()
                .block(block)
                // Headroom above the peak, so a steady rate reads as a
                // line rather than a solid block.
                .max(peak + peak / 2 + 1)
                .data(data)
                .style(Style::default().fg(ACCENT)),
            cards[5],
        );
    }
}

fn draw_counters_compact(
    f: &mut Frame,
    st: &State,
    stats: &Stats,
    progress: &Progress,
    area: Rect,
) {
    let (pages, _, _) = progress.snapshot();
    let c = st.counts();
    let line = Line::from(vec![
        bold(format!(" {} ", c.proven), PROVEN),
        dim("proven  "),
        bold(c.unverified.to_string(), UNVERIFIED),
        dim(" unverif  "),
        bold(c.hardening.to_string(), ACCENT),
        dim(" notes  "),
        bold(stats.requests().to_string(), ACCENT),
        dim(" req  "),
        bold(pages.to_string(), ACCENT),
        dim(" pages"),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_progress(f: &mut Frame, st: &State, progress: &Progress, area: Rect) {
    let (pages, done, total) = progress.snapshot();
    let (ratio, title) = match st.phase {
        Phase::Crawling => (
            (pages as f64 / st.max_pages.max(1) as f64).min(1.0),
            format!("crawling · {pages}/{} pages", st.max_pages),
        ),
        Phase::Checking => (
            if total == 0 {
                0.0
            } else {
                (done as f64 / total as f64).min(1.0)
            },
            format!("verifying · {done}/{total} probes"),
        ),
        Phase::Done => (
            1.0,
            if st.failed {
                "scan failed · see activity".to_string()
            } else {
                format!("scan complete in {}", fmt_elapsed(st.elapsed()))
            },
        ),
    };
    let mut block = panel(&title);
    let running: Vec<Span> = st
        .running
        .iter()
        .enumerate()
        .flat_map(|(i, r)| [dim(if i == 0 { "" } else { " · " }), bold(*r, ACCENT)])
        .collect();
    if st.phase == Phase::Checking && !running.is_empty() {
        let mut spans = vec![dim(" running ")];
        spans.extend(running);
        spans.push(Span::raw(" "));
        block = block.title_top(Line::from(spans).right_aligned());
    } else if st.phase == Phase::Done {
        let c = st.counts();
        let mut spans = Vec::new();
        for s in SEVERITIES {
            let n = c.by_severity[s as usize];
            if n > 0 {
                spans.push(Span::raw(" "));
                spans.push(pill(&format!("{n} {}", sev_label(s)), sev_color(s), 0));
            }
        }
        spans.push(Span::raw(" "));
        block = block.title_top(Line::from(spans).right_aligned());
    }
    let color = match (st.failed, st.phase) {
        (true, _) => Color::Red,
        (_, Phase::Done) => GOOD,
        _ => ACCENT,
    };
    f.render_widget(
        LineGauge::default()
            .block(block)
            .filled_symbol(symbols::line::THICK_HORIZONTAL)
            .unfilled_symbol(symbols::line::HORIZONTAL)
            .filled_style(Style::default().fg(color))
            .unfilled_style(Style::default().fg(MUTED))
            .ratio(ratio)
            .label(bold(format!("{:>3.0}% ", ratio * 100.0), color)),
        area,
    );
}

fn draw_list(f: &mut Frame, st: &mut State, area: Rect) {
    let c = st.counts();
    let selected = st.list.selected();
    // Borders, the selection bar, the badge and the confidence mark.
    let title_w = (area.width as usize).saturating_sub(2 + 1 + 6 + 3).max(1);
    let items: Vec<ListItem> = st
        .findings
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let (mark, mut title_style) = if x.is_proven() {
                (bold("✔", GOOD), Style::default())
            } else if x.confidence == Confidence::Unverified {
                (bold("?", UNVERIFIED), Style::default().fg(UNVERIFIED))
            } else {
                (dim("·"), Style::default().fg(MUTED))
            };
            let badge = if x.category == Category::Hardening {
                pill("NOTE", Color::Gray, 6)
            } else {
                sev_pill(x.severity)
            };
            // The selection is painted on the title only, so the badge
            // keeps its colour on the selected row.
            if selected == Some(i) {
                title_style = title_style.bg(Color::DarkGray).add_modifier(Modifier::BOLD);
            }
            ListItem::new(Line::from(vec![
                badge,
                Span::raw(" "),
                mark,
                Span::raw(" "),
                Span::styled(fit(&x.title, title_w), title_style),
            ]))
        })
        .collect();
    let empty = items.is_empty();
    let block = panel("findings").title_top(
        Line::from(vec![
            bold(c.proven.to_string(), PROVEN),
            dim(" proven · "),
            bold(c.unverified.to_string(), UNVERIFIED),
            dim(" unverified · "),
            bold(c.hardening.to_string(), ACCENT),
            dim(" notes "),
        ])
        .right_aligned(),
    );
    if empty {
        let msg = match st.phase {
            Phase::Done if !st.failed => vec![
                Line::from(bold("✔ Nothing proven.", GOOD)),
                Line::from(dim("No check could trigger an issue on this target.")),
            ],
            _ => vec![
                Line::from(dim("Waiting for proof…")),
                Line::from(dim(
                    "Findings appear here only once they have been triggered and verified.",
                )),
            ],
        };
        f.render_widget(
            Paragraph::new(msg).wrap(Wrap { trim: true }).block(block),
            area,
        );
        return;
    }
    let list = List::new(items)
        .block(block)
        .highlight_symbol(Span::styled("▌", Style::default().fg(ACCENT)));
    f.render_stateful_widget(list, area, &mut st.list);
}

/// `s` cut or padded to exactly `width` columns, ending in `…` when cut.
fn fit(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n > width {
        let mut out: String = s.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        format!("{s:<width$}")
    }
}

fn section(title: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled("▍", Style::default().fg(ACCENT)),
        bold(title.to_string(), ACCENT),
    ])
}

fn draw_detail(f: &mut Frame, st: &mut State, area: Rect) {
    let Some(x) = st.list.selected().and_then(|i| st.findings.get(i)) else {
        st.detail_lines = 0;
        f.render_widget(
            Paragraph::new(vec![
                Line::from(dim("Select a finding to see its proof:")),
                Line::from(dim(
                    "what was sent, what came back, and a command to replay it.",
                )),
            ])
            .wrap(Wrap { trim: true })
            .block(panel("evidence")),
            area,
        );
        return;
    };
    let (conf_text, conf_color) = if x.is_proven() {
        ("✔ PROVEN", GOOD)
    } else if x.confidence == Confidence::Unverified {
        ("? UNVERIFIED", UNVERIFIED)
    } else {
        ("HARDENING", MUTED)
    };
    let mut lines = vec![
        Line::from(bold(x.title.clone(), Color::White)),
        Line::from(vec![
            sev_pill(x.severity),
            Span::raw(" "),
            pill(conf_text, conf_color, conf_text.chars().count() + 2),
            Span::raw("  "),
            dim(x.id.clone()),
        ]),
        Line::raw(""),
        Line::from(vec![
            bold(format!("{} ", x.location.method), Color::White),
            Span::styled(
                x.location.url.clone(),
                Style::default()
                    .fg(ACCENT)
                    .add_modifier(Modifier::UNDERLINED),
            ),
        ]),
    ];
    if let Some(p) = &x.location.parameter {
        lines.push(Line::from(vec![
            dim("parameter "),
            bold(p.clone(), Color::White),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(section(" Evidence"));
    lines.push(Line::raw(x.evidence.summary.clone()));
    for o in x.evidence.observations.iter().take(8) {
        lines.push(Line::from(vec![
            Span::styled(" › ", Style::default().fg(ACCENT)),
            Span::raw(o.clone()),
        ]));
    }
    if !x.curl.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section(" Reproduce"));
        // One Line per command: a `\n` inside a Line is not a line break.
        for cmd in x.curl.lines() {
            lines.push(Line::from(vec![
                dim("$ "),
                Span::styled(cmd.to_string(), Style::default().fg(GOOD)),
            ]));
        }
    }
    if !x.remediation.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section(" Fix"));
        lines.push(Line::raw(x.remediation.clone()));
    }
    if !x.cwe.is_empty() {
        let cwes: Vec<String> = x.cwe.iter().map(|c| format!("CWE-{c}")).collect();
        lines.push(Line::raw(""));
        lines.push(Line::from(dim(cwes.join(" · "))));
    }
    // Rows the wrapped text takes (word wrapping can only add a little to
    // this character-based estimate), and how far it can scroll.
    let inner_w = area.width.saturating_sub(2).max(1) as usize;
    let inner_h = area.height.saturating_sub(2) as usize;
    let rows: usize = lines
        .iter()
        .map(|l| l.width().div_ceil(inner_w).max(1))
        .sum();
    let max_scroll = rows.saturating_sub(inner_h) as u16;
    st.detail_lines = max_scroll + 1;
    st.detail_scroll = st.detail_scroll.min(max_scroll);
    let mut block = panel("evidence");
    if max_scroll > 0 {
        let hint = if st.detail_scroll < max_scroll {
            " ↓ more · d/u scroll "
        } else {
            " ↑ d/u scroll "
        };
        block = block.title_bottom(Line::from(dim(hint)).right_aligned());
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((st.detail_scroll, 0))
            .block(block),
        area,
    );
}

fn draw_log(f: &mut Frame, st: &State, area: Rect) {
    let height = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = st
        .log
        .iter()
        .rev()
        .take(height)
        .rev()
        .map(|(at, warn, m)| {
            let stamp = dim(format!("{:>6} ", fmt_elapsed(*at)));
            if *warn {
                Line::from(vec![
                    stamp,
                    bold("▲ ", UNVERIFIED),
                    Span::styled(m.clone(), Style::default().fg(UNVERIFIED)),
                ])
            } else {
                Line::from(vec![
                    stamp,
                    Span::styled("• ", Style::default().fg(ACCENT)),
                    Span::raw(m.clone()),
                ])
            }
        })
        .collect();
    f.render_widget(Paragraph::new(lines).block(panel("activity")), area);
}

fn draw_footer(f: &mut Frame, area: Rect) {
    let key = |k: &'static str| {
        Span::styled(
            format!(" {k} "),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Gray)
                .add_modifier(Modifier::BOLD),
        )
    };
    // Most useful first; hints that do not fit are dropped, `q` never is.
    let hints = [
        ("↑↓", " select  "),
        ("d/u", " scroll evidence  "),
        ("g/G", " first/last  "),
    ];
    let quit = [key("q"), dim(" quit")];
    let quit_w: usize = quit.iter().map(Span::width).sum();
    let width = area.width as usize;
    let mut spans = vec![Span::raw(" ")];
    let mut used = 1 + quit_w;
    for (k, label) in hints {
        let w = k.chars().count() + 2 + label.chars().count();
        if used + w > width {
            break;
        }
        spans.extend([key(k), dim(label)]);
        used += w;
    }
    spans.extend(quit);
    f.render_widget(Paragraph::new(Line::from(spans)), area);
    let note = "scan only what you are authorized to test ";
    let note_w = note.chars().count();
    if width >= used + note_w + 2 {
        f.render_widget(Paragraph::new(Line::from(dim(note)).right_aligned()), area);
    }
}

fn is_quit(k: &KeyEvent) -> bool {
    matches!(k.code, KeyCode::Char('q') | KeyCode::Esc)
        || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
}

/// Run a scan with the live TUI. Returns the report once the user exits.
pub async fn run(scanner: Scanner) -> anyhow::Result<ScanReport> {
    let stats = scanner.stats();
    let progress = scanner.progress();
    let mut st = State::new(
        scanner.config().target.to_string(),
        scanner.config().max_pages as u64,
    );
    let (sink, mut rx) = EventSink::channel();
    let mut scan = tokio::spawn(scanner.run(sink));

    let stop = Arc::new(AtomicBool::new(false));
    let (key_tx, mut key_rx) = mpsc::unbounded_channel::<KeyEvent>();
    let stop_reader = stop.clone();
    std::thread::spawn(move || {
        while !stop_reader.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(100)).unwrap_or(false)
                && let Ok(Event::Key(k)) = event::read()
                && k.kind == KeyEventKind::Press
                && key_tx.send(k).is_err()
            {
                break;
            }
        }
    });

    let mut terminal = ratatui::init();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut result: Option<anyhow::Result<ScanReport>> = None;
    let mut events_open = true;
    let outcome = loop {
        if result.is_none() {
            st.sample_rate(stats.requests(), Instant::now());
        }
        if let Err(e) = terminal.draw(|f| draw(f, &mut st, &stats, &progress)) {
            break Err(anyhow::anyhow!(e));
        }
        tokio::select! {
            ev = rx.recv(), if events_open => match ev {
                Some(ev) => st.apply(ev),
                None => events_open = false,
            },
            res = &mut scan, if result.is_none() => {
                st.phase = Phase::Done;
                st.elapsed_at_end = Some(st.started.elapsed());
                result = Some(res.map_err(|e| anyhow::anyhow!(e)).and_then(|r| r));
                if let Some(Err(e)) = &result {
                    st.failed = true;
                    st.push_log(true, format!("scan failed: {e:#}"));
                }
            },
            Some(k) = key_rx.recv() => {
                if st.handle_key(&k) == KeyAction::Quit {
                    if result.is_none() {
                        scan.abort();
                        // Wait for the cancelled scan to be dropped, so that
                        // headless Chrome is killed and its profile removed.
                        let _ = (&mut scan).await;
                        break Err(anyhow::anyhow!("scan aborted by user"));
                    }
                    break Ok(());
                }
            },
            _ = tick.tick() => {},
        }
    };
    stop.store(true, Ordering::Relaxed);
    ratatui::restore();
    outcome?;
    result.unwrap_or_else(|| Err(anyhow::anyhow!("scan did not finish")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Location;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn finding(rule: &str, title: &str, sev: Severity, conf: Confidence, param: &str) -> Finding {
        let mut b = Finding::builder(
            rule,
            title,
            Location {
                url: format!("https://a.test/p?{param}=1"),
                method: "GET".into(),
                parameter: Some(param.into()),
            },
        )
        .severity(sev)
        .confidence(conf)
        .summary(format!("summary of {title}"))
        .observe("first observation")
        .curl("curl -sS 'https://a.test/p?x=1'\ncurl -sS 'https://a.test/p?x=2'")
        .cwe(89);
        if rule == "headers.csp-missing" {
            b = b.hardening();
        }
        b.build()
    }

    fn render(st: &mut State, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        let stats = Stats::default();
        let progress = Progress::default();
        term.draw(|f| draw(f, st, &stats, &progress)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn sample() -> State {
        let mut st = State::new("https://a.test/".into(), 200);
        for f in [
            finding(
                "sqli.injection",
                "SQL injection in `id`",
                Severity::Critical,
                Confidence::Confirmed,
                "id",
            ),
            finding(
                "xss.reflected",
                "Reflected XSS in `q`",
                Severity::High,
                Confidence::Confirmed,
                "q",
            ),
            finding(
                "sqli.injection",
                "Possible SQL injection in `n`",
                Severity::High,
                Confidence::Unverified,
                "n",
            ),
            finding(
                "headers.csp-missing",
                "CSP header is missing",
                Severity::Low,
                Confidence::Confirmed,
                "z",
            ),
        ] {
            st.apply(ScanEvent::Finding(Box::new(f)));
        }
        st
    }

    #[test]
    fn renders_counts_findings_and_evidence() {
        let mut st = sample();
        st.apply(ScanEvent::Info("crawl finished".into()));
        let screen = render(&mut st, 140, 40);
        // Brand strip and phase.
        assert!(screen.contains("◆ msscan"), "{screen}");
        assert!(screen.contains("CRAWLING"));
        assert!(screen.contains("https://a.test/"));
        // Counter cards.
        for card in [
            "requests",
            "pages",
            "proven",
            "unverified",
            "hardening",
            "throughput",
        ] {
            assert!(screen.contains(card), "missing card {card}\n{screen}");
        }
        assert!(
            screen.contains("2 proven · 1 unverified · 1 notes"),
            "{screen}"
        );
        // Severity badges sit apart from the titles.
        assert!(
            screen.contains(" CRIT  ✔ SQL injection in `id`"),
            "{screen}"
        );
        assert!(screen.contains(" HIGH  ✔ Reflected XSS in `q`"));
        assert!(screen.contains(" HIGH  ? Possible SQL injection"));
        assert!(screen.contains(" NOTE  · CSP header is missing"));
        // The most severe finding is selected; its evidence is in sections,
        // one reproduce command per line.
        assert!(screen.contains("✔ PROVEN"));
        assert!(screen.contains("Evidence"));
        assert!(screen.contains("summary of SQL injection in `id`"));
        assert!(screen.contains("› first observation"));
        assert!(screen.contains("Reproduce"));
        let curls: Vec<&str> = screen
            .lines()
            .filter(|l| l.contains("$ curl -sS"))
            .collect();
        assert_eq!(curls.len(), 2, "{screen}");
        assert!(screen.contains("CWE-89"));
        // Activity log with a timestamp, and the key hints.
        assert!(screen.contains("activity"));
        assert!(screen.contains("• crawl finished"));
        assert!(screen.contains("q  quit"));
    }

    #[test]
    fn done_phase_shows_completion_and_severity_tally() {
        let mut st = sample();
        st.apply(ScanEvent::Phase(Phase::Done));
        let screen = render(&mut st, 140, 40);
        assert!(screen.contains("scan complete in"), "{screen}");
        assert!(screen.contains("✔ DONE"));
        assert!(screen.contains("100%"));
        assert!(screen.contains(" 1 CRIT "));
        assert!(screen.contains(" 1 HIGH "));
    }

    #[test]
    fn failed_scan_is_marked() {
        let mut st = sample();
        st.apply(ScanEvent::Phase(Phase::Done));
        st.failed = true;
        let screen = render(&mut st, 140, 40);
        assert!(screen.contains("FAILED"), "{screen}");
        assert!(screen.contains("scan failed"));
    }

    #[test]
    fn narrow_terminals_stack_panes_and_compact_counters() {
        let mut st = sample();
        // Stacked: the list is above the evidence, not beside it.
        let screen = render(&mut st, 90, 40);
        let lines: Vec<&str> = screen.lines().collect();
        let list_row = lines
            .iter()
            .position(|l| l.contains("SQL injection in `id`"))
            .unwrap();
        let ev_row = lines.iter().position(|l| l.contains("╭ evidence")).unwrap();
        assert!(ev_row > list_row, "{screen}");
        assert!(!screen.contains("throughput"));
        // Very narrow: counters collapse to one line, nothing panics.
        let screen = render(&mut st, 60, 24);
        assert!(screen.contains("2 proven"), "{screen}");
        assert!(!screen.contains("activity"), "short terminals hide the log");
    }

    #[test]
    fn selection_follows_the_top_until_the_user_browses() {
        let mut st = State::new("https://a.test/".into(), 10);
        st.apply(ScanEvent::Finding(Box::new(finding(
            "headers.csp-missing",
            "CSP header is missing",
            Severity::Low,
            Confidence::Confirmed,
            "z",
        ))));
        st.apply(ScanEvent::Finding(Box::new(finding(
            "sqli.injection",
            "SQL injection in `id`",
            Severity::Critical,
            Confidence::Confirmed,
            "id",
        ))));
        assert_eq!(st.list.selected(), Some(0));
        assert_eq!(st.findings[0].title, "SQL injection in `id`");
        // Once the user picks a finding it stays picked as others arrive.
        st.handle_key(&KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        let picked = st.findings[1].id.clone();
        st.apply(ScanEvent::Finding(Box::new(finding(
            "xss.reflected",
            "Reflected XSS in `q`",
            Severity::High,
            Confidence::Confirmed,
            "q",
        ))));
        assert_eq!(st.findings[st.list.selected().unwrap()].id, picked);
    }

    #[test]
    fn evidence_scrolls_and_resets_on_selection_change() {
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        let mut st = sample();
        // Tall enough for everything: nothing to scroll.
        let screen = render(&mut st, 140, 40);
        assert!(!screen.contains("d/u scroll"), "{screen}");
        st.handle_key(&key(KeyCode::Char('d')));
        assert_eq!(st.detail_scroll, 0);
        // Short terminal: the evidence overflows and scrolls.
        let screen = render(&mut st, 140, 16);
        assert!(screen.contains("↓ more"), "{screen}");
        st.handle_key(&key(KeyCode::Char('d')));
        assert_eq!(st.detail_scroll, 5);
        let screen = render(&mut st, 140, 16);
        assert!(
            !screen.contains("✔ PROVEN"),
            "scrolled past the badges: {screen}"
        );
        assert!(screen.contains("summary of SQL"));
        for _ in 0..20 {
            st.handle_key(&key(KeyCode::Char('d')));
        }
        let screen = render(&mut st, 140, 16);
        assert!(screen.contains("↑ d/u scroll"), "{screen}");
        assert!(screen.contains("CWE-89"), "the end is reachable: {screen}");
        st.handle_key(&key(KeyCode::Char('u')));
        st.handle_key(&key(KeyCode::Char('u')));
        assert_eq!(st.detail_scroll, 0);
        st.handle_key(&key(KeyCode::Char('d')));
        st.handle_key(&key(KeyCode::Down));
        assert_eq!(st.detail_scroll, 0);
    }

    #[test]
    fn throughput_is_sampled_per_second() {
        let mut st = State::new("https://a.test/".into(), 10);
        let t0 = Instant::now();
        st.sample_rate(0, t0);
        st.sample_rate(10, t0 + Duration::from_millis(100)); // too soon
        assert!(st.rate.is_empty());
        st.sample_rate(20, t0 + Duration::from_millis(500));
        assert_eq!(st.rate.back(), Some(&40));
        for i in 0..(RATE_SAMPLES as u64 + 10) {
            st.sample_rate(20 + i, t0 + Duration::from_millis(1000 + 500 * i));
        }
        assert_eq!(st.rate.len(), RATE_SAMPLES);
    }

    #[test]
    fn confirmed_finding_replaces_its_unverified_twin() {
        let mut st = State::new("https://a.test/".into(), 10);
        st.apply(ScanEvent::Finding(Box::new(finding(
            "xss.reflected",
            "Possible XSS in `q`",
            Severity::High,
            Confidence::Unverified,
            "q",
        ))));
        st.apply(ScanEvent::Finding(Box::new(finding(
            "xss.reflected",
            "Reflected XSS in `q`",
            Severity::High,
            Confidence::Confirmed,
            "q",
        ))));
        assert_eq!(st.findings.len(), 1);
        assert_eq!(st.findings[0].confidence, Confidence::Confirmed);
    }

    #[test]
    fn keys_move_selection_within_bounds_and_quit() {
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        let mut st = sample();
        assert_eq!(st.list.selected(), Some(0));
        st.handle_key(&key(KeyCode::Up));
        assert_eq!(st.list.selected(), Some(0));
        st.handle_key(&key(KeyCode::Down));
        assert_eq!(st.list.selected(), Some(1));
        st.handle_key(&key(KeyCode::PageDown));
        assert_eq!(st.list.selected(), Some(3));
        st.handle_key(&key(KeyCode::Home));
        assert_eq!(st.list.selected(), Some(0));
        st.handle_key(&key(KeyCode::End));
        assert_eq!(st.list.selected(), Some(3));
        assert_eq!(st.handle_key(&key(KeyCode::Char('x'))), KeyAction::None);
        assert_eq!(st.handle_key(&key(KeyCode::Char('q'))), KeyAction::Quit);
        assert_eq!(st.handle_key(&key(KeyCode::Esc)), KeyAction::Quit);
        assert_eq!(
            st.handle_key(&KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            KeyAction::Quit
        );
        // No findings: keys are harmless.
        let mut empty = State::new("https://a.test/".into(), 10);
        empty.handle_key(&key(KeyCode::Down));
        assert_eq!(empty.list.selected(), None);
    }

    #[test]
    fn tiny_and_empty_terminals_do_not_panic() {
        let mut st = sample();
        for (w, h) in [
            (1, 1),
            (10, 3),
            (40, 12),
            (71, 20),
            (80, 24),
            (99, 31),
            (220, 60),
        ] {
            render(&mut st, w, h);
        }
        let mut empty = State::new("https://a.test/".into(), 10);
        let screen = render(&mut empty, 100, 30);
        assert!(screen.contains("Waiting for proof"), "{screen}");
        assert!(screen.contains("Select a finding"));
        empty.apply(ScanEvent::Phase(Phase::Done));
        let screen = render(&mut empty, 100, 30);
        assert!(screen.contains("Nothing proven"), "{screen}");
    }
}
