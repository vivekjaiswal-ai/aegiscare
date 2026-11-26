use std::path::Path;

use asc_core::ini::Ini;

use crate::error::{Result, UpdaterError};

/// Read an INI file, accepting UTF-16LE/BE and UTF-8 like the shipped files.
pub(crate) fn read_ini(path: impl AsRef<Path>) -> Result<Ini> {
    let path = path.as_ref();
    let raw = std::fs::read(path).map_err(|e| UpdaterError::io(path, e))?;
    Ok(Ini::parse_bytes(&raw))
}

/// Look up the first non-empty key in the first matching section, ignoring
/// section case. The parser preserves section spelling; most shipped files use
/// the canonical spelling but downloaded variants occasionally change it.
pub(crate) fn get_any<'a>(ini: &'a Ini, sections: &[&str], key: &str) -> Option<&'a str> {
    for section in sections {
        for (_, values) in ini
            .sections()
            .filter(|(name, _)| name.eq_ignore_ascii_case(section))
        {
            let value = values.get(key).or_else(|| {
                values
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(key))
                    .map(|(_, value)| value)
            });
            if let Some(value) = value {
                if !value.trim().is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

/// First non-empty value of a numerically-keyed section (`0=`, `1=`, ...).
pub(crate) fn first_server_value(ini: &Ini, section: &str) -> Option<String> {
    let values = ini.section(section)?;
    let mut keys: Vec<&String> = values.keys().collect();
    keys.sort_by_key(|key| key.parse::<u64>().unwrap_or(u64::MAX));
    keys.into_iter()
        .filter_map(|key| values.get(key))
        .map(|value| value.trim())
        .find(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn parse_u64(value: Option<&str>) -> Option<u64> {
    let value = value?.trim();
    let cleaned: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned.is_empty() {
        None
    } else {
        cleaned.parse().ok()
    }
}

pub(crate) fn parse_i64(value: Option<&str>) -> Option<i64> {
    let value = value?.trim();
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if cleaned.is_empty() || cleaned == "-" {
        None
    } else {
        cleaned.parse().ok()
    }
}

pub(crate) fn parse_flag(value: Option<&str>) -> bool {
    match value.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes") => true,
        Some(v) if v.eq_ignore_ascii_case("on") => true,
        Some(v) => v.parse::<i64>().map(|n| n != 0).unwrap_or(false),
        None => false,
    }
}

/// Split `110;100;63` style lists, also accepting commas and whitespace.
pub(crate) fn split_list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .split([';', ','])
        .flat_map(|part| part.split_whitespace())
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Split a Windows-style command line into argv tokens. Quotes group spaces;
/// backslash-escaped quotes and doubled quotes are accepted.
pub fn split_command_line(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    let mut started = false;

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                started = true;
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            '\\' if in_quotes && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
                started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        args.push(current);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_command_lines() {
        let args = split_command_line(r#"/sp- /Dir="C:\Program Files\ASC" "/x y" /NoRestart"#);
        assert_eq!(
            args,
            vec!["/sp-", r#"/Dir=C:\Program Files\ASC"#, "/x y", "/NoRestart"]
        );
    }

    #[test]
    fn parses_numeric_values() {
        assert_eq!(parse_u64(Some("61,146,528")), Some(61_146_528));
        assert_eq!(parse_i64(Some("-4")), Some(-4));
        assert_eq!(parse_u64(Some("")), None);
        assert!(parse_flag(Some("1")));
        assert!(!parse_flag(Some("0")));
        assert!(parse_flag(Some("true")));
    }
}
