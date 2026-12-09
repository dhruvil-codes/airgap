use std::sync::LazyLock;

use regex::Regex;

/// Terminal columns between the two side borders of a card.
pub(super) const CARD_WIDTH: usize = 86;
/// Wrap width for free text: the card width minus a two-column margin on each side.
pub(super) const CARD_TEXT: usize = CARD_WIDTH - 4;
const LEFT_COLUMN: usize = 52;
const LEFT_LABEL: usize = 10;
const RIGHT_LABEL: usize = 11;
pub(super) const PROGRESS_WIDTH: usize = 30;

/// Box-drawn terminal card whose rows all share one display width.
pub(super) struct Card {
    lines: Vec<String>,
}

impl Card {
    pub(super) fn new(title: &str) -> Self {
        let title = fit(title, CARD_WIDTH - 4);
        let fill = CARD_WIDTH - 3 - display_width(&title);
        Self {
            lines: vec![format!("╭─ {title} {}╮", "─".repeat(fill))],
        }
    }

    fn row(&mut self, content: &str) {
        let content = fit(content, CARD_WIDTH - 2);
        let pad = CARD_WIDTH - 2 - display_width(&content);
        self.lines.push(format!("│  {content}{}│", " ".repeat(pad)));
    }

    pub(super) fn divider(&mut self) {
        self.lines.push(format!("├{}┤", "─".repeat(CARD_WIDTH)));
    }

    pub(super) fn text(&mut self, text: &str) {
        for line in wrap(text, CARD_TEXT) {
            self.row(&line);
        }
    }

    pub(super) fn bullet(&mut self, text: &str) {
        for (index, line) in wrap(text, CARD_TEXT - 2).iter().enumerate() {
            let marker = if index == 0 { "• " } else { "  " };
            self.row(&format!("{marker}{line}"));
        }
    }

    /// Two label/value columns, e.g. `VERDICT   ✅ VERIFIED     DURATION   120ms`.
    pub(super) fn fields(&mut self, left: (&str, &str), right: (&str, &str)) {
        let left = fit(
            &format!("{:<LEFT_LABEL$}{}", left.0, left.1),
            LEFT_COLUMN - 2,
        );
        let gap = LEFT_COLUMN - display_width(&left);
        self.row(&format!(
            "{left}{}{:<RIGHT_LABEL$}{}",
            " ".repeat(gap),
            right.0,
            right.1
        ));
    }

    pub(super) fn output(&mut self, text: &str, truncated: Option<bool>) {
        if text.trim().is_empty() {
            self.row("(no output)");
        } else {
            self.text(text.trim_end_matches(['\r', '\n']));
        }
        if truncated == Some(true) {
            self.row("(output truncated)");
        }
    }

    pub(super) fn cleanup_warning(&mut self, execution: &serde_json::Value) {
        if let Some(warning) = execution["cleanup_warning"].as_str() {
            self.divider();
            self.text(&format!("⚠️ CLEANUP  {warning}"));
        }
    }

    pub(super) fn finish(mut self) -> String {
        self.lines.push(format!("╰{}╯", "─".repeat(CARD_WIDTH)));
        self.lines.join("\n")
    }
}

pub(super) fn render_progress_bar(passed: u64, total: u64, width: usize) -> String {
    if total == 0 {
        return "░".repeat(width);
    }
    let filled = ((passed as f64 / total as f64) * width as f64).round() as usize;
    let filled = filled.min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

/// Approximate terminal column width. A character followed by U+FE0F uses emoji
/// presentation, which terminals draw two columns wide.
pub(super) fn display_width(text: &str) -> usize {
    let mut chars = text.chars().peekable();
    let mut width = 0;
    while let Some(c) = chars.next() {
        width += if chars.peek() == Some(&'\u{FE0F}') {
            2
        } else {
            char_width(c)
        };
    }
    width
}

fn char_width(c: char) -> usize {
    match u32::from(c) {
        0..=0x1F
        | 0x7F..=0x9F
        | 0x0300..=0x036F
        | 0x200B..=0x200F
        | 0x2060..=0x2064
        | 0xFE00..=0xFE0F => 0,
        0x1100..=0x115F
        | 0x231A..=0x231B
        | 0x23E9..=0x23EC
        | 0x23F0
        | 0x23F3
        | 0x2614..=0x2615
        | 0x26A1
        | 0x26D4
        | 0x2705
        | 0x274C
        | 0x2B50
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F64F
        | 0x1F680..=0x1F6FF
        | 0x1F900..=0x1F9FF
        | 0x20000..=0x3FFFD => 2,
        _ => 1,
    }
}

/// Truncates `text` to `width` columns, marking the cut with an ellipsis.
pub(super) fn fit(text: &str, width: usize) -> String {
    if display_width(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let w = if chars.peek() == Some(&'\u{FE0F}') {
            2
        } else {
            char_width(c)
        };
        if used + w > width.saturating_sub(1) {
            break;
        }
        used += w;
        out.push(c);
    }
    out.push('…');
    out
}

/// Makes one line of untrusted command output safe to draw inside a card: drops ANSI
/// escapes and control characters, keeps what a terminal shows after `\r`, expands tabs.
pub(super) fn clean_line(line: &str) -> String {
    static ANSI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
            .expect("static regex")
    });
    let line = ANSI.replace_all(line, "");
    let visible = line
        .rsplit('\r')
        .find(|segment| !segment.is_empty())
        .unwrap_or("");
    visible
        .replace('\t', "    ")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// Word-wraps each line of `text` to `width` columns, hard-breaking words that do not fit.
pub(super) fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = clean_line(raw);
        let mut rest = line.as_str();
        loop {
            if display_width(rest) <= width {
                out.push(rest.trim_end().to_owned());
                break;
            }
            let mut used = 0;
            let mut cut = rest.len();
            for (index, c) in rest.char_indices() {
                used += char_width(c);
                if used > width {
                    cut = index;
                    break;
                }
            }
            let space = if rest[cut..].starts_with(' ') {
                Some(cut)
            } else {
                rest[..cut].rfind(' ')
            };
            let (head, tail) = match space {
                Some(space) if !rest[..space].trim().is_empty() => {
                    (&rest[..space], &rest[space + 1..])
                }
                _ => (&rest[..cut], &rest[cut..]),
            };
            out.push(head.trim_end().to_owned());
            rest = tail.trim_start();
            if rest.is_empty() {
                break;
            }
        }
    }
    out
}

pub(super) fn text_field<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

pub(super) fn last_line(text: &str) -> Option<&str> {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
}

pub(super) fn tail_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.trim_end().lines().collect();
    lines[lines.len().saturating_sub(count)..].join("\n")
}

pub(super) fn inline_code(text: &str) -> String {
    format!("`{}`", text.replace('`', "'"))
}

pub(super) fn blockquote(text: &str) -> String {
    if text.is_empty() {
        return ">".into();
    }
    text.lines()
        .map(|line| {
            if line.is_empty() {
                ">".to_string()
            } else {
                format!("> {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
