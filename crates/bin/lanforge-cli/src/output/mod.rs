use chrono::Utc;
use color_eyre::Result;
use colored::Colorize;
use comfy_table::{ColumnConstraint, ContentArrangement, Table, presets};
use lanforge_types::system::ServiceState;
use serde::Serialize;

/// Colour of a title's dot: [`Tone::Plain`] unless the title is about a service or session whose
/// state the response carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Up,
    Warn,
    Down,
    Off,
}

impl Tone {
    /// `Up` for an enabled service, `Off` for a disabled one.
    #[must_use]
    pub const fn enabled(enabled: bool) -> Self {
        if enabled { Self::Up } else { Self::Off }
    }

    #[must_use]
    pub const fn of_service(state: ServiceState) -> Self {
        match state {
            ServiceState::Online | ServiceState::Active => Self::Up,
            ServiceState::Starting
            | ServiceState::Degraded
            | ServiceState::Waiting
            | ServiceState::Paused => Self::Warn,
            ServiceState::Error => Self::Down,
            ServiceState::Offline | ServiceState::Inactive => Self::Off,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Printer {
    pub json: bool,
    pub no_color: bool,
    pub ascii: bool,
    pub yes: bool,
}

impl Printer {
    #[must_use]
    pub const fn new(json: bool, no_color: bool, ascii: bool) -> Self {
        Self {
            json,
            no_color,
            ascii,
            yes: false,
        }
    }

    #[must_use]
    pub const fn with_yes(mut self, yes: bool) -> Self {
        self.yes = yes;
        self
    }

    /// Prints a serializable struct as formatted JSON to stdout.
    pub fn print_json<T: Serialize>(&self, data: &T) -> Result<()> {
        let json_str = serde_json::to_string_pretty(data)?;
        println!("{json_str}");
        Ok(())
    }

    /// Returns a pre-configured `comfy_table::Table` tailored to terminal preferences.
    #[must_use]
    pub fn new_table(&self) -> Table {
        let mut table = Table::new();
        if self.ascii {
            table.load_preset(presets::ASCII_BORDERS_ONLY);
        } else {
            table.load_preset(presets::UTF8_FULL_CONDENSED);
        }
        // Fit the terminal: long cells wrap inside their column instead of the whole line.
        table.set_content_arrangement(ContentArrangement::Dynamic);
        table
    }

    /// Status badge for device or connection (ONLINE / OFFLINE).
    #[must_use]
    pub fn status_badge(&self, online: bool) -> String {
        if self.no_color {
            if online {
                "[ONLINE]".to_string()
            } else {
                "[OFFLINE]".to_string()
            }
        } else if online {
            "[ONLINE]".green().bold().to_string()
        } else {
            "[OFFLINE]".bright_black().to_string()
        }
    }

    /// Badge for service state (Online, Inactive, Failing, etc.)
    #[must_use]
    pub fn service_badge(&self, state: &str) -> String {
        let normalized = state.to_lowercase();
        if self.no_color {
            return format!("[{}]", state.to_uppercase());
        }

        match normalized.as_str() {
            "online" | "running" | "active" => format!("[{}]", state.to_uppercase())
                .green()
                .bold()
                .to_string(),
            "inactive" | "disabled" | "stopped" => format!("[{}]", state.to_uppercase())
                .bright_black()
                .to_string(),
            "starting" | "initializing" => format!("[{}]", state.to_uppercase())
                .cyan()
                .bold()
                .to_string(),
            "failing" | "failed" | "error" => format!("[{}]", state.to_uppercase())
                .red()
                .bold()
                .to_string(),
            "backoff" | "reconnecting" => format!("[{}]", state.to_uppercase())
                .yellow()
                .bold()
                .to_string(),
            _ => format!("[{}]", state.to_uppercase()).white().to_string(),
        }
    }

    /// Colored status bullet for services (● active, ○ inactive, ▲ degraded, ✖ error).
    #[must_use]
    pub fn service_dot(&self, state: &str) -> String {
        let normalized = state.to_lowercase();
        if self.no_color {
            return match normalized.as_str() {
                "online" | "running" | "active" => if self.ascii { "*" } else { "●" }.to_string(),
                "inactive" | "disabled" | "stopped" | "offline" => {
                    if self.ascii { "o" } else { "○" }.to_string()
                }
                "starting" | "initializing" | "degraded" | "backoff" => {
                    if self.ascii { "^" } else { "▲" }.to_string()
                }
                _ => if self.ascii { "x" } else { "✖" }.to_string(),
            };
        }

        match normalized.as_str() {
            "online" | "running" | "active" => {
                let dot = if self.ascii { "*" } else { "●" };
                dot.green().bold().to_string()
            }
            "inactive" | "disabled" | "stopped" | "offline" => {
                let dot = if self.ascii { "o" } else { "○" };
                dot.bright_black().to_string()
            }
            "starting" | "initializing" => {
                let dot = if self.ascii { "^" } else { "▲" };
                dot.cyan().bold().to_string()
            }
            "degraded" | "backoff" | "reconnecting" => {
                let dot = if self.ascii { "^" } else { "▲" };
                dot.yellow().bold().to_string()
            }
            _ => {
                let dot = if self.ascii { "x" } else { "✖" };
                dot.red().bold().to_string()
            }
        }
    }

    /// Prints a command's title, `● Title  (detail)` after a blank line; an empty `detail` is
    /// left out.
    pub fn title(&self, tone: Tone, title: &str, detail: &str) {
        if self.json {
            return;
        }
        let symbol = if self.ascii { "*" } else { "●" };
        let dot = match tone {
            Tone::Plain => symbol.cyan(),
            Tone::Up => symbol.green(),
            Tone::Warn => symbol.yellow(),
            Tone::Down => symbol.red(),
            Tone::Off => symbol.bright_black(),
        };
        if detail.is_empty() {
            println!("\n {} {}", dot.bold(), title.bold().white());
        } else {
            let detail = format!("({detail})");
            println!(
                "\n {} {}  {}",
                dot.bold(),
                title.bold().white(),
                detail.dimmed()
            );
        }
    }

    /// Prints the heading of one table or section inside a command's output.
    pub fn subheading(&self, text: &str) {
        if !self.json {
            println!(" {}", text.bold());
        }
    }

    /// Prints an informational message.
    pub fn info(&self, msg: &str) {
        if self.json {
            return;
        }
        if self.no_color {
            println!("INFO: {msg}");
        } else {
            println!("{} {msg}", "ℹ".cyan().bold());
        }
    }

    /// Prints a success message.
    pub fn success(&self, msg: &str) {
        if self.json {
            return;
        }
        if self.no_color {
            println!("SUCCESS: {msg}");
        } else {
            println!("{} {msg}", "✓".green().bold());
        }
    }

    /// Prints a success message with an optional daemon detail suffix.
    pub fn success_detail(&self, action: &str, detail: &str) {
        self.success(&format_action_detail(action, detail));
    }

    /// Prints a warning message.
    pub fn warning(&self, msg: &str) {
        if self.json {
            return;
        }
        if self.no_color {
            println!("WARN: {msg}");
        } else {
            println!("{} {msg}", "⚠".yellow().bold());
        }
    }

    /// Prints an error message.
    pub fn error(&self, msg: &str) {
        if self.json {
            return;
        }
        if self.no_color {
            eprintln!("ERROR: {msg}");
        } else {
            eprintln!("{} {msg}", "✗".red().bold());
        }
    }
}

/// Keeps the `whole` columns (addresses) of a filled table unwrapped on a terminal; when that
/// leaves too little room, hides the `droppable` columns, in order. Piped output is unchanged.
pub fn fit_columns(table: &mut Table, whole: &[usize], droppable: &[usize]) {
    /// What a column that may wrap is left with.
    const WRAPPED: u16 = 14;
    let Some(width) = table.width() else {
        return;
    };
    // Each column adds a border and two spaces of padding; one more border closes the row.
    let cost: Vec<u16> = table
        .column_max_content_widths()
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            3 + if whole.contains(&i) {
                w
            } else {
                w.min(WRAPPED)
            }
        })
        .collect();
    let mut needed = 1 + cost.iter().sum::<u16>();
    for &i in droppable {
        if needed <= width {
            break;
        }
        if let Some(column) = table.column_mut(i) {
            column.set_constraint(ColumnConstraint::Hidden);
            needed -= cost[i];
        }
    }
    for &i in whole {
        if !droppable.contains(&i)
            && let Some(column) = table.column_mut(i)
        {
            column.set_constraint(ColumnConstraint::ContentWidth);
        }
    }
}

/// Joins `action` and a daemon `detail` message (`"{action}: {detail}"`), or returns `action`
/// alone when `detail` is empty (e.g. a 204 No Content response over HTTP).
#[must_use]
pub fn format_action_detail(action: &str, detail: &str) -> String {
    if detail.is_empty() {
        action.to_string()
    } else {
        format!("{action}: {detail}")
    }
}

/// Format bytes count into human-readable representation (e.g. 1.25 MiB, 4.00 GiB).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    bytesize::ByteSize::b(bytes).to_string()
}

/// Format a duration in seconds into a compact human-readable string (e.g. "3d 4h", "12m 30s").
#[must_use]
pub fn format_duration_secs(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }

    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let rem_secs = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 && days == 0 {
        parts.push(format!("{minutes}m"));
    }
    if rem_secs > 0 && days == 0 && hours == 0 {
        parts.push(format!("{rem_secs}s"));
    }

    if parts.is_empty() {
        "0s".to_string()
    } else {
        parts.join(" ")
    }
}

/// Format a timestamp (Unix seconds) as a relative time description (e.g. "2m ago", "just now";
/// `0` is "never").
#[must_use]
pub fn format_time_ago(timestamp_secs: i64) -> String {
    // The daemon's "never seen" (no observation since it knew the device).
    if timestamp_secs == 0 {
        return "never".to_string();
    }
    let now = Utc::now().timestamp();
    let diff = now - timestamp_secs;

    if diff < 0 {
        return "in the future".to_string();
    }
    if diff < 10 {
        return "just now".to_string();
    }
    if diff < 60 {
        return format!("{diff}s ago");
    }
    if diff < 3600 {
        return format!("{}m ago", diff / 60);
    }
    if diff < 86400 {
        return format!("{}h ago", diff / 3600);
    }
    format!("{}d ago", diff / 86400)
}

#[cfg(test)]
mod tests {
    use super::Printer;
    use colored::Colorize;
    use colored::control;

    /// Display width of a line: ANSI escapes take no column, every other char one.
    fn visible_width(line: &str) -> usize {
        let mut width = 0;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                width += 1;
            }
        }
        width
    }

    /// Coloured cells must not widen their column: the escape codes are not text.
    #[test]
    fn coloured_cells_keep_the_table_aligned() {
        control::set_override(true);
        let mut table = Printer::new(false, false, false).new_table();
        table.set_header(vec!["Outcome", "Latency"]);
        table.add_row(vec![
            "Coalesced".cyan().bold().to_string(),
            "5.8ms".dimmed().to_string(),
        ]);
        table.add_row(vec![
            "Forwarded".to_string(),
            "158.4ms".yellow().to_string(),
        ]);
        let text = table.to_string();
        let widths: Vec<usize> = text.lines().map(visible_width).collect();
        assert!(widths.iter().all(|w| *w == widths[0]), "{widths:?}\n{text}");
    }
}
