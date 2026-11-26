//! Parser for `schtasks /Query /FO CSV /V`.
//!
//! The header row is localised. English names are detected first; known
//! column positions from the shipped `/V` layout are used as a fallback so a
//! German/French Windows still yields task names and actions.

use asc_core::AppPaths;

use crate::item::{StartupItem, StartupLocation, StartupSource};
use crate::util::norm_key;

/// Parse the CSV emitted by `schtasks /Query /FO CSV /V`.
pub fn parse_schtasks_output(text: &str, paths: &AppPaths) -> Vec<StartupItem> {
    let records = parse_csv(text);
    let Some(headers) = records.first() else {
        return Vec::new();
    };
    let task_col = column(headers, &["TaskName", "Task Name", "Aufgabenname"]).unwrap_or(1);
    let run_col = column(
        headers,
        &["Task To Run", "TaskToRun", "Auszuführende Aufgabe"],
    )
    .unwrap_or(8);
    let state_col = column(
        headers,
        &[
            "Scheduled Task State",
            "ScheduledTaskState",
            "Status",
            "Geplanter Task-Status",
        ],
    )
    .unwrap_or(11);
    let status_col = column(headers, &["Status", "Task Status"]).unwrap_or(3);

    let mut items = Vec::new();
    for row in records.iter().skip(1) {
        let name = cell(row, task_col).trim();
        if name.is_empty() || name.eq_ignore_ascii_case("TaskName") {
            continue;
        }
        let action = cell(row, run_col).trim();
        if action.is_empty() {
            continue;
        }
        let lower_action = action.to_ascii_lowercase();
        if lower_action.starts_with("com handler")
            || lower_action == "n/a"
            || lower_action == "-"
            || lower_action.starts_with("keine")
        {
            continue;
        }
        let state = cell(row, state_col).trim();
        let status = cell(row, status_col).trim();
        let enabled = !state.to_ascii_lowercase().contains("disabled")
            && !status.to_ascii_lowercase().contains("disabled");

        let mut item = StartupItem::new(name, action, StartupLocation::ScheduledTask)
            .with_enabled(enabled)
            .with_source(StartupSource::ScheduledTask);
        item.resolve(paths);
        items.push(item);
    }
    items
}

fn column(headers: &[String], names: &[&str]) -> Option<usize> {
    headers.iter().position(|header| {
        let key = norm_key(header);
        names.iter().any(|name| norm_key(name) == key)
    })
}

fn cell(row: &[String], index: usize) -> &str {
    row.get(index).map(String::as_str).unwrap_or("")
}

/// Minimal RFC-4180 parser: quoted fields, `""` escapes, embedded commas and
/// newlines.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => in_quotes = false,
                _ => field.push(ch),
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ',' => {
                record.push(std::mem::take(&mut field));
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                if !record.iter().all(|value| value.is_empty()) {
                    records.push(std::mem::take(&mut record));
                } else {
                    record.clear();
                }
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                if !record.iter().all(|value| value.is_empty()) {
                    records.push(std::mem::take(&mut record));
                } else {
                    record.clear();
                }
            }
            _ => field.push(ch),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        if !record.iter().all(|value| value.is_empty()) {
            records.push(record);
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_csv() {
        let text = "\"HostName\",\"TaskName\",\"Status\",\"Task To Run\"\r\n\
                    \"PC\",\"\\MyTask\",\"Ready\",\"\"\"C:\\Program Files\\App\\app.exe\"\" -run\"\r\n";
        let records = parse_csv(text);
        assert_eq!(records.len(), 2);
        assert_eq!(records[1][1], "\\MyTask");
        assert_eq!(records[1][3], "\"C:\\Program Files\\App\\app.exe\" -run");
    }
}
