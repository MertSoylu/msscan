//! Live terminal UI (ratatui): progress, request counter, findings with
//! evidence and the reproduce command.

use crate::engine::Scanner;
use crate::events::{EventSink, Phase, Progress, ScanEvent};
use crate::finding::{Confidence, Finding, Severity};
use crate::http::Stats;
use crate::report::ScanReport;
use crate::report::console::severity_color;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

struct State {
    target: String,
    max_pages: u64,
    phase: Phase,
    findings: Vec<Finding>,
    list: ListState,
    log: VecDeque<(bool, String)>,
    running: Vec<&'static str>,
    finished: Vec<&'static str>,
    started: Instant,
    elapsed_at_end: Option<Duration>,
}

impl State {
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
                if self.list.selected().is_none() {
                    self.list.select(Some(0));
                }
            }
        }
    }

    fn push_log(&mut self, warn: bool, m: String) {
        self.log.push_back((warn, m));
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }

    fn move_sel(&mut self, delta: i64) {
        if self.findings.is_empty() {
            return;
        }
        let cur = self.list.selected().unwrap_or(0) as i64;
        let next = (cur + delta).clamp(0, self.findings.len() as i64 - 1);
        self.list.select(Some(next as usize));
    }

    fn elapsed(&self) -> Duration {
        self.elapsed_at_end
            .unwrap_or_else(|| self.started.elapsed())
    }
}

fn sev_style(s: Severity) -> Style {
    Style::default()
        .fg(match severity_color(s) {
            crossterm::style::Color::Magenta => Color::Magenta,
            crossterm::style::Color::Red => Color::Red,
            crossterm::style::Color::Yellow => Color::Yellow,
            crossterm::style::Color::Blue => Color::Blue,
            _ => Color::Gray,
        })
        .add_modifier(Modifier::BOLD)
}

fn draw(f: &mut Frame, st: &mut State, stats: &Stats, progress: &Progress) {
    let area = f.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(9),
            Constraint::Length(1),
        ])
        .split(area);

    // Header
    let (pages, done, total) = progress.snapshot();
    let requests = stats.requests();
    let secs = st.elapsed().as_secs_f64().max(0.1);
    let proven = st.findings.iter().filter(|x| x.is_proven()).count();
    let unverified = st
        .findings
        .iter()
        .filter(|x| x.confidence == Confidence::Unverified)
        .count();
    let info = st.findings.len() - proven - unverified;
    let phase = match st.phase {
        Phase::Crawling => "crawling",
        Phase::Checking => "verifying",
        Phase::Done => "done",
    };
    let header = Line::from(vec![
        Span::styled(
            " msscan ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" {}  ", st.target)),
        Span::styled(format!("[{phase}]"), Style::default().fg(Color::Cyan)),
        Span::raw(format!(
            "  requests {requests} ({:.1}/s)  pages {pages}  {:.0}s  ",
            requests as f64 / secs,
            secs
        )),
        Span::styled(
            format!("proven {proven}"),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  unverified {unverified}  info {info}")),
    ]);
    f.render_widget(
        Paragraph::new(header).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" evidence-first scan "),
        ),
        rows[0],
    );

    // Progress
    let (ratio, label) = match st.phase {
        Phase::Crawling => (
            (pages as f64 / st.max_pages.max(1) as f64).min(1.0),
            format!("crawl {pages}/{} pages", st.max_pages),
        ),
        Phase::Checking => (
            if total == 0 {
                0.0
            } else {
                (done as f64 / total as f64).min(1.0)
            },
            format!("checks {done}/{total}  running: {}", st.running.join(", ")),
        ),
        Phase::Done => (1.0, "scan complete — q to exit, ↑/↓ to browse".into()),
    };
    f.render_widget(
        // The status text lives in the title: a label drawn over the bar is
        // hard to read in many terminal themes.
        Gauge::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" progress · {label} ")),
            )
            .gauge_style(Style::default().fg(Color::Cyan))
            .ratio(ratio)
            .label(Span::styled(
                format!("{:.0}%", ratio * 100.0),
                Style::default().add_modifier(Modifier::BOLD),
            )),
        rows[1],
    );

    // Findings + detail
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[2]);
    let items: Vec<ListItem> = st
        .findings
        .iter()
        .map(|x| {
            let tag = if x.is_proven() {
                Span::styled("PROVEN ", Style::default().fg(Color::Red))
            } else if x.confidence == Confidence::Unverified {
                Span::styled("UNVERIF", Style::default().fg(Color::Yellow))
            } else {
                Span::styled("INFO   ", Style::default().fg(Color::Blue))
            };
            ListItem::new(Line::from(vec![
                tag,
                Span::raw(" "),
                Span::styled(format!("{:<9}", x.severity.as_str()), sev_style(x.severity)),
                Span::raw(x.title.clone()),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" findings "))
        .highlight_style(Style::default().bg(Color::DarkGray))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, mid[0], &mut st.list);
    draw_detail(f, st, mid[1]);

    // Log
    let height = rows[3].height.saturating_sub(2) as usize;
    let lines: Vec<Line> = st
        .log
        .iter()
        .rev()
        .take(height)
        .rev()
        .map(|(warn, m)| {
            if *warn {
                Line::styled(format!("! {m}"), Style::default().fg(Color::Yellow))
            } else {
                Line::raw(format!("· {m}"))
            }
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" log ")),
        rows[3],
    );
    f.render_widget(
        Paragraph::new(
            " q quit · ↑/↓ select finding · only scan systems you are authorized to test",
        )
        .style(Style::default().fg(Color::DarkGray)),
        rows[4],
    );
}

fn draw_detail(f: &mut Frame, st: &State, area: Rect) {
    let Some(x) = st.list.selected().and_then(|i| st.findings.get(i)) else {
        f.render_widget(
            Paragraph::new("No findings yet. Only proven issues are reported as vulnerabilities.")
                .wrap(Wrap { trim: true })
                .block(Block::default().borders(Borders::ALL).title(" evidence ")),
            area,
        );
        return;
    };
    let mut lines = vec![
        Line::styled(
            x.title.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::from(vec![
            Span::styled(x.severity.as_str(), sev_style(x.severity)),
            Span::raw(format!("  {}  {}", x.confidence, x.id)),
        ]),
        Line::raw(format!("{} {}", x.location.method, x.location.url)),
        Line::raw(""),
        Line::raw(x.evidence.summary.clone()),
    ];
    for o in x.evidence.observations.iter().take(6) {
        lines.push(Line::raw(format!(" · {o}")));
    }
    if !x.curl.is_empty() {
        lines.push(Line::raw(""));
        // One Line per command: a `\n` inside a Line is not a line break.
        for cmd in x.curl.lines() {
            lines.push(Line::styled(
                cmd.to_string(),
                Style::default().fg(Color::Cyan),
            ));
        }
    }
    if !x.cwe.is_empty() {
        let cwes: Vec<String> = x.cwe.iter().map(|c| format!("CWE-{c}")).collect();
        lines.push(Line::styled(
            cwes.join(", "),
            Style::default().fg(Color::DarkGray),
        ));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" evidence ")),
        area,
    );
}

fn is_quit(k: &KeyEvent) -> bool {
    matches!(k.code, KeyCode::Char('q') | KeyCode::Esc)
        || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
}

/// Run a scan with the live TUI. Returns the report once the user exits.
pub async fn run(scanner: Scanner) -> anyhow::Result<ScanReport> {
    let stats = scanner.stats();
    let progress = scanner.progress();
    let mut st = State {
        target: scanner.config().target.to_string(),
        max_pages: scanner.config().max_pages as u64,
        phase: Phase::Crawling,
        findings: Vec::new(),
        list: ListState::default(),
        log: VecDeque::new(),
        running: Vec::new(),
        finished: Vec::new(),
        started: Instant::now(),
        elapsed_at_end: None,
    };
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
                    st.push_log(true, format!("scan failed: {e:#}"));
                }
            },
            Some(k) = key_rx.recv() => {
                if is_quit(&k) {
                    if result.is_none() {
                        scan.abort();
                        break Err(anyhow::anyhow!("scan aborted by user"));
                    }
                    break Ok(());
                }
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') => st.move_sel(-1),
                    KeyCode::Down | KeyCode::Char('j') => st.move_sel(1),
                    KeyCode::PageUp => st.move_sel(-10),
                    KeyCode::PageDown => st.move_sel(10),
                    _ => {}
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
