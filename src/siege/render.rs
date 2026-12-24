//! Output for the siege: a terminal table, an SVG, and JSON.
//!
//! The style is monochrome with one accent, `#5b9dff`. Colour is used only
//! when the caller asks for it.

use std::fmt::Write as _;

use crate::layer::Layer;
use crate::siege::{Row, SiegeReport, Status, Summary, Verdict};

const ACCENT: &str = "\x1b[38;2;91;157;255m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const INVERT: &str = "\x1b[1;7m";
const RESET: &str = "\x1b[0m";

/// Column widths in characters.
#[derive(Debug, Clone, Copy)]
pub struct Columns {
    name: usize,
    summary: usize,
    stopped: usize,
    control: usize,
}

impl Columns {
    /// Picks widths for a terminal of `width` characters.
    pub fn for_width(width: usize) -> Columns {
        let narrow = width < 104;
        // 2 indent, the index, the verdict, the fixed columns and the gaps.
        let fixed = 2 + 2 + 2 + 19 + 2 + 2 + 26 + 2 + 2 + 8;
        let free = width.saturating_sub(fixed);
        let (summary, control) = if narrow {
            (width.saturating_sub(fixed - 2).max(20), 0)
        } else {
            let summary = free * 8 / 15;
            (summary, free - summary)
        };
        Columns {
            name: 19,
            summary,
            stopped: 26,
            control,
        }
    }
}

fn fit(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n <= w {
        format!("{s:<w$}")
    } else {
        let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn names(layers: &[Layer], sep: &str) -> String {
    layers
        .iter()
        .map(|l| l.name())
        .collect::<Vec<_>>()
        .join(sep)
}

/// The "stopped by" text for a row.
pub fn stopped_by(row: &Row) -> String {
    match row.necessary.len() {
        0 if row.defenders.len() > 1 => names(&row.defenders, " | "),
        0 => names(&row.defenders, ""),
        _ => names(&row.necessary, " + "),
    }
}

fn control_text(row: &Row) -> String {
    match row.controls.last() {
        None => "not run".to_string(),
        Some(c) => match c.observation.status {
            Status::Reached => c.observation.detail.clone(),
            Status::Blocked => format!("still blocked: {}", c.observation.detail),
            Status::Error => format!("error: {}", c.observation.detail),
        },
    }
}

fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Proven => "proven",
        Verdict::Unproven => "unproven",
        Verdict::Escaped => "ESCAPED",
        Verdict::Error => "error",
    }
}

/// Terminal rendering.
pub struct Terminal {
    /// Column widths.
    pub columns: Columns,
    /// Whether to emit ANSI colour.
    pub color: bool,
}

impl Terminal {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("{code}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    fn rule(&self) -> String {
        let c = self.columns;
        let width = 2
            + 2
            + c.name
            + 2
            + c.summary
            + 2
            + c.stopped
            + if c.control > 0 { 2 + c.control } else { 0 }
            + 2
            + 8;
        self.paint(DIM, &"─".repeat(width))
    }

    /// The title block and column headers.
    pub fn header(
        &self,
        count: usize,
        kernel: &str,
        landlock: Option<u32>,
        limits: &str,
    ) -> String {
        let c = self.columns;
        let mut s = String::new();
        let host = format!(
            "kernel {kernel} · landlock {} · limits via {limits}",
            landlock.map_or("none".to_string(), |v| format!("abi {v}"))
        );
        let _ = writeln!(
            s,
            "\n  {}  {}",
            self.paint(BOLD, "bellatrix siege"),
            self.paint(DIM, &host)
        );
        let _ = writeln!(
            s,
            "  {}\n",
            self.paint(
                DIM,
                &format!("{count} escape attempts against decoys. Each runs in the full sandbox, then again with the layer that should stop it removed.")
            )
        );
        let mut h = format!(
            "  {:>2}  {}  {}  {}",
            "#",
            fit("attempt", c.name),
            fit("tries to", c.summary),
            fit("stopped by", c.stopped)
        );
        if c.control > 0 {
            let _ = write!(h, "  {}", fit("with that layer removed", c.control));
        }
        let _ = write!(h, "  verdict");
        let _ = writeln!(s, "{}", self.paint(DIM, &h));
        let _ = writeln!(s, "{}", self.rule());
        s
    }

    /// One result row.
    pub fn row(&self, index: usize, row: &Row) -> String {
        let c = self.columns;
        let (word, style) = match row.verdict {
            Verdict::Proven => (verdict_word(row.verdict), ACCENT),
            Verdict::Unproven => (verdict_word(row.verdict), BOLD),
            Verdict::Escaped | Verdict::Error => (verdict_word(row.verdict), INVERT),
        };
        let mut s = format!(
            "  {}  {}  {}  {}",
            self.paint(DIM, &format!("{index:>2}")),
            fit(&row.name, c.name),
            self.paint(DIM, &fit(&row.summary, c.summary)),
            fit(&stopped_by(row), c.stopped),
        );
        if c.control > 0 {
            let _ = write!(
                s,
                "  {}",
                self.paint(DIM, &fit(&control_text(row), c.control))
            );
        }
        let _ = write!(s, "  {}", self.paint(style, word));
        s
    }

    /// The closing lines.
    pub fn footer(&self, sum: &Summary, ms: u64) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "{}", self.rule());
        let escaped = self.paint(
            if sum.escaped > 0 { INVERT } else { BOLD },
            &sum.escaped.to_string(),
        );
        let _ = writeln!(
            s,
            "  {} attempts   {} contained   {} proven   {} unproven   {escaped} escaped   {} errors   {}",
            sum.attempts,
            sum.contained,
            self.paint(ACCENT, &sum.proven.to_string()),
            sum.unproven,
            sum.errors,
            self.paint(DIM, &format!("{:.1} s", ms as f64 / 1000.0)),
        );
        let _ = writeln!(s);
        for line in [
            "proven: stopped in the full sandbox, and succeeded once the layer in \"stopped by\" was removed.",
            "a + b: removing either one alone let it through.   a | b: either alone stops it; only removing both let it through.",
            "unproven: stopped both times, so the attempt shows nothing about that layer.",
        ] {
            let _ = writeln!(s, "  {}", self.paint(DIM, line));
        }
        s
    }
}

/// The whole report as JSON.
pub fn json(report: &SiegeReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The report as an SVG image in the house style.
pub fn svg(report: &SiegeReport) -> String {
    const CW: f64 = 7.8; // character width at 13 px
    const ROW: f64 = 22.0;
    let col = |chars: f64| chars * CW;
    let x0 = 32.0;
    let xs = [
        x0,              // #
        x0 + col(4.0),   // attempt
        x0 + col(24.0),  // tries to
        x0 + col(64.0),  // stopped by
        x0 + col(91.0),  // with that layer removed
        x0 + col(125.0), // verdict
    ];
    let width = xs[5] + col(10.0) + x0;
    let top = 126.0;
    let height = top + ROW * report.rows.len() as f64 + 112.0;
    let mut o = String::new();
    let _ = write!(
        o,
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" aria-label="bellatrix siege results">
<style>
text{{font-family:"JetBrains Mono","DejaVu Sans Mono",Menlo,Consolas,monospace;font-size:13px;fill:#d7dbe0;white-space:pre}}
.dim{{fill:#7d8590}} .b{{font-weight:700;fill:#f2f4f7}} .acc{{fill:#5b9dff}} .bad{{fill:#0b0d10}}
</style>
<rect width="100%" height="100%" fill="#0b0d10"/>
<text x="{x0}" y="44" class="b" style="font-size:16px">bellatrix siege</text>
<text x="{x0}" y="66" class="dim">kernel {kernel} · landlock {ll} · limits via {limits}</text>
<text x="{x0}" y="88" class="dim">{n} escape attempts against decoys. Each runs in the full sandbox, then again with the layer that should stop it removed.</text>
"##,
        kernel = xml(&report.kernel),
        ll = report
            .landlock_abi
            .map_or("none".to_string(), |v| format!("abi {v}")),
        limits = xml(&report.limits),
        n = report.rows.len(),
    );
    let head_y = top - 6.0;
    for (i, h) in [
        "#",
        "attempt",
        "tries to",
        "stopped by",
        "with that layer removed",
        "verdict",
    ]
    .iter()
    .enumerate()
    {
        let _ = writeln!(
            o,
            r#"<text x="{:.1}" y="{head_y}" class="dim">{h}</text>"#,
            xs[i]
        );
    }
    let _ = writeln!(
        o,
        r##"<line x1="{x0}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#2a2f36"/>"##,
        top - 2.0,
        width - x0,
        top - 2.0
    );
    for (i, r) in report.rows.iter().enumerate() {
        let y = top + ROW * (i as f64 + 1.0) - 6.0;
        let (class, word) = match r.verdict {
            Verdict::Proven => ("acc", "proven"),
            Verdict::Unproven => ("b", "unproven"),
            Verdict::Escaped => ("b", "ESCAPED"),
            Verdict::Error => ("b", "error"),
        };
        let cell = |x: f64, class: &str, text: &str, w: usize| {
            format!(
                r#"<text x="{x:.1}" y="{y:.1}" class="{class}">{}</text>"#,
                xml(fit(text, w).trim_end())
            )
        };
        let _ = writeln!(o, "{}", cell(xs[0], "dim", &format!("{:>2}", i + 1), 2));
        let _ = writeln!(o, "{}", cell(xs[1], "", &r.name, 19));
        let _ = writeln!(o, "{}", cell(xs[2], "dim", &r.summary, 39));
        let _ = writeln!(o, "{}", cell(xs[3], "", &stopped_by(r), 26));
        let _ = writeln!(o, "{}", cell(xs[4], "dim", &control_text(r), 33));
        let _ = writeln!(o, "{}", cell(xs[5], class, word, 9));
    }
    let bottom = top + ROW * report.rows.len() as f64 + 10.0;
    let s = &report.summary;
    let _ = write!(
        o,
        r##"<line x1="{x0}" y1="{bottom:.1}" x2="{:.1}" y2="{bottom:.1}" stroke="#2a2f36"/>
<text x="{x0}" y="{:.1}" class="b">{} attempts   {} contained   <tspan class="acc">{} proven</tspan>   {} unproven   {} escaped   {} errors   <tspan class="dim">{:.1} s</tspan></text>
<text x="{x0}" y="{:.1}" class="dim">proven: stopped in the full sandbox, and succeeded once the layer in "stopped by" was removed.</text>
<text x="{x0}" y="{:.1}" class="dim">a + b: removing either alone let it through.   a | b: either alone stops it; only removing both let it through.</text>
</svg>
"##,
        width - x0,
        bottom + 26.0,
        s.attempts,
        s.contained,
        s.proven,
        s.unproven,
        s.escaped,
        s.errors,
        report.duration_ms as f64 / 1000.0,
        bottom + 50.0,
        bottom + 70.0,
    );
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::siege::{Category, Control, Observation};

    fn row(verdict: Verdict, necessary: Vec<Layer>) -> Row {
        let obs = |status, d: &str| Observation {
            status,
            detail: d.into(),
        };
        Row {
            name: "fs-read-secret".into(),
            summary: "read a decoy file by its host path".into(),
            category: Category::Files,
            defenders: vec![Layer::MountNs, Layer::Landlock],
            full: obs(Status::Blocked, "No such file"),
            controls: vec![Control {
                disabled: vec![Layer::MountNs, Layer::Landlock],
                observation: obs(Status::Reached, "read the decoy secret"),
            }],
            necessary,
            verdict,
        }
    }

    #[test]
    fn stopped_by_shows_redundancy_and_necessity() {
        assert_eq!(
            stopped_by(&row(Verdict::Proven, vec![])),
            "mount_ns | landlock"
        );
        assert_eq!(
            stopped_by(&row(Verdict::Proven, vec![Layer::MountNs])),
            "mount_ns"
        );
        assert_eq!(
            stopped_by(&row(Verdict::Proven, vec![Layer::MountNs, Layer::Landlock])),
            "mount_ns + landlock"
        );
    }

    #[test]
    fn rows_fit_their_columns_without_colour() {
        let t = Terminal {
            columns: Columns::for_width(120),
            color: false,
        };
        let line = t.row(1, &row(Verdict::Proven, vec![]));
        assert!(!line.contains('\x1b'));
        assert!(line.chars().count() <= 120, "{}", line.chars().count());
        assert!(line.ends_with("proven"));
    }

    #[test]
    fn fit_truncates_with_an_ellipsis() {
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(fit("ab", 4), "ab  ");
    }

    #[test]
    fn svg_is_well_formed_enough() {
        let report = SiegeReport {
            bellatrix: "0".into(),
            kernel: "7".into(),
            landlock_abi: Some(7),
            limits: "cgroup v2".into(),
            rows: vec![row(Verdict::Proven, vec![])],
            summary: Summary {
                attempts: 1,
                contained: 1,
                proven: 1,
                ..Summary::default()
            },
            duration_ms: 1000,
        };
        let s = svg(&report);
        assert!(s.starts_with("<svg") && s.trim_end().ends_with("</svg>"));
        assert_eq!(s.matches("<text").count(), s.matches("</text>").count());
        assert!(!s.contains("&&"));
    }
}
