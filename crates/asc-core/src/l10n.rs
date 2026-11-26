use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ini::Ini;

/// Language identifier used by the product (`Language/<Name>.lng`, `Lang.dat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageId(pub String);

impl LanguageId {
    pub fn english() -> Self {
        Self("English".into())
    }
}

/// Localization catalog backed by the shipped `Language/*.lng` files.
///
/// The `.lng` files are UTF-16LE INI documents whose keys are global UI
/// resource names (for example `Button_Toolbox.Hint`), grouped into sections
/// such as `[ASC_Form_ASC]`. Lookups transparently fall back to English.
#[derive(Debug, Clone, Default)]
pub struct Localizer {
    language: String,
    primary: HashMap<String, String>,
    fallback: HashMap<String, String>,
    sections: HashMap<String, HashMap<String, String>>,
}

impl Localizer {
    pub fn load(language_dir: impl AsRef<Path>, language: &str) -> Result<Self> {
        let dir = language_dir.as_ref();
        let primary_path = resolve_language_file(dir, language);
        let fallback_path = resolve_language_file(dir, "English");
        let primary_ini = primary_path
            .as_ref()
            .map(Ini::load_or_default)
            .unwrap_or_default();
        let fallback_ini = fallback_path
            .as_ref()
            .map(Ini::load_or_default)
            .unwrap_or_default();
        Ok(Self::from_ini(language, primary_ini, fallback_ini))
    }

    pub fn from_ini(language: &str, primary: Ini, fallback: Ini) -> Self {
        let mut this = Self {
            language: language.to_string(),
            primary: HashMap::new(),
            fallback: HashMap::new(),
            sections: HashMap::new(),
        };
        this.absorb(&primary, false);
        this.absorb(&fallback, true);
        this
    }

    fn absorb(&mut self, ini: &Ini, fallback: bool) {
        for (section, values) in ini.sections() {
            let entry = self.sections.entry(section.to_string()).or_default();
            for (key, value) in values {
                if fallback {
                    self.fallback
                        .entry(key.clone())
                        .or_insert_with(|| value.clone());
                    self.fallback
                        .entry(format!("{section}.{key}"))
                        .or_insert_with(|| value.clone());
                } else {
                    self.primary.insert(key.clone(), value.clone());
                    self.primary
                        .insert(format!("{section}.{key}"), value.clone());
                    entry.insert(key.clone(), value.clone());
                }
            }
        }
    }

    pub fn language(&self) -> &str {
        &self.language
    }

    /// Translate a resource key, returning the key itself when no translation
    /// exists (matching the VCL behaviour of showing the untranslated ID).
    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.primary
            .get(key)
            .or_else(|| self.fallback.get(key))
            .map(String::as_str)
            .unwrap_or(key)
    }

    pub fn tr_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.primary
            .get(key)
            .or_else(|| self.fallback.get(key))
            .map(String::as_str)
            .unwrap_or(default)
    }

    pub fn section(&self, section: &str) -> Option<&HashMap<String, String>> {
        self.sections.get(section)
    }

    pub fn has(&self, key: &str) -> bool {
        self.primary.contains_key(key) || self.fallback.contains_key(key)
    }

    pub fn available_languages(language_dir: impl AsRef<Path>) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(language_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("lng") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        out.push(stem.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }
}

fn resolve_language_file(dir: &Path, language: &str) -> Option<PathBuf> {
    let direct = dir.join(format!("{language}.lng"));
    if direct.exists() {
        return Some(direct);
    }
    // The product ships names with spaces ("Portuguese (PT-BR).lng") and the
    // UI may pass a code such as "pt-BR"; try a case-insensitive stem match.
    let wanted = language.to_ascii_lowercase();
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let path = e.path();
        let stem = path.file_stem()?.to_str()?.to_ascii_lowercase();
        if path.extension().and_then(|x| x.to_str()) == Some("lng")
            && (stem == wanted || stem.starts_with(&wanted))
        {
            Some(path)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ini::Ini;

    #[test]
    fn falls_back_to_english() {
        let mut en = Ini::new();
        en.set("F", "Hello", "Hello");
        let mut de = Ini::new();
        de.set("F", "Hello", "Hallo");
        de.set("F", "OnlyDe", "NurDe");
        let l = Localizer::from_ini("German", de, en);
        assert_eq!(l.tr("Hello"), "Hallo");
        assert_eq!(l.tr("OnlyDe"), "NurDe");
        assert_eq!(l.tr("Missing"), "Missing");
    }
}
