//! Width-aware tables for human-readable CLI output, never for MCP messages.
use std::io::{self, IsTerminal};

use crate::tools::card::{display_width, wrap};
use crate::{ACCENT, RESET};

const BORDER: &str = "\x1b[38;2;112;112;112m";
const BOLD: &str = "\x1b[1m";
pub(crate) const GREEN: &str = "\x1b[32m";
pub(crate) const RED: &str = "\x1b[31m";
pub(crate) const YELLOW: &str = "\x1b[33m";

pub fn width() -> Option<usize> {
    if !io::stdout().is_terminal() || !crate::terminal_styles() {
        return None;
    }
    let columns = terminal_size::terminal_size().map_or(80, |(w, _)| usize::from(w.0));
    (columns >= 30).then(|| (columns - 4).min(108))
}

pub fn paragraph(text: &str, width: Option<usize>) -> String {
    match width {
        Some(width) => wrap(text, width).join("\n  "),
        None => text.to_owned(),
    }
}

pub struct Table {
    text: String,
    widths: [usize; 3],
    compact: bool,
}

impl Table {
    pub fn new(width: usize, headers: [&str; 3], [first, second]: [usize; 2]) -> Self {
        let width = width.max(26);
        // Stack the status below the label rather than squeeze the description to a few cells.
        let compact = width < first + second + 32;
        let widths = if compact {
            let left = first.max(second).min((width - 7) * 2 / 5);
            [left, 0, width - left - 7]
        } else {
            [first, second, width - first - second - 10]
        };
        let mut table = Self {
            text: String::new(),
            widths,
            compact,
        };
        table.rule('╭', '┬', '╮');
        table.cells(headers, [ACCENT; 3]);
        table.rule('├', '┼', '┤');
        table
    }

    fn rule(&mut self, left: char, middle: char, right: char) {
        let line = self
            .widths
            .iter()
            .filter(|&&w| w > 0)
            .map(|w| "─".repeat(w + 2))
            .collect::<Vec<_>>()
            .join(&middle.to_string());
        self.text
            .push_str(&format!("  {BORDER}{left}{line}{right}{RESET}\n"));
    }

    pub fn row(&mut self, fields: [&str; 3], status_color: &str) {
        self.cells(fields, [BOLD, status_color, ""]);
    }

    fn cells(&mut self, fields: [&str; 3], colors: [&str; 3]) {
        let [left, middle, right] = self.widths;
        let mut columns = [
            wrap(fields[0], left),
            wrap(fields[1], if self.compact { left } else { middle }),
            wrap(fields[2], right),
        ];
        let split = columns[0].len();
        if self.compact {
            let [label, status, _] = &mut columns;
            label.append(status);
        }
        for i in 0..columns.iter().map(Vec::len).max().unwrap_or(0) {
            self.text.push_str(&format!("  {BORDER}│{RESET}"));
            for (j, column) in columns.iter().enumerate() {
                let width = self.widths[j];
                if width == 0 {
                    continue;
                }
                let value = column.get(i).map_or("", String::as_str);
                let pad = " ".repeat(width.saturating_sub(display_width(value)));
                let stacked = self.compact && j == 0 && i >= split;
                let color = if stacked { colors[1] } else { colors[j] };
                self.text
                    .push_str(&format!(" {color}{value}{RESET}{pad} {BORDER}│{RESET}"));
            }
            self.text.push('\n');
        }
    }

    pub fn finish(mut self) -> String {
        self.rule('╰', '┴', '╯');
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::card::clean_line;

    #[test]
    fn tables_fit_compact_and_full_width_without_losing_details() {
        for width in 26..=108 {
            let mut table = Table::new(width, ["File", "Risk", "Finding"], [16, 6]);
            table.row(
                [
                    "src/项目/long-file.yaml",
                    "HIGH",
                    "Check \x1b[2Jthe configuration\nNext step\n12345678901⚠️",
                ],
                RED,
            );
            let output = table.finish();
            assert!(!output.contains("\x1b[2J"));
            let mut path = String::new();
            for line in output.lines().map(clean_line) {
                assert_eq!(display_width(&line), width + 2, "{line}");
                if line.starts_with("  │") {
                    let fields: Vec<_> = line.split('│').collect();
                    assert_eq!(fields.len(), if width < 54 { 4 } else { 5 });
                    let first = fields[1].trim();
                    if !matches!(first, "File" | "Risk" | "HIGH") {
                        path.push_str(first);
                    }
                }
            }
            assert_eq!(path, "src/项目/long-file.yaml");
            assert!(output.contains("HIGH") && output.contains("Next step"));
        }
    }
}
