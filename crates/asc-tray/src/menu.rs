//! Menu model shared by the native tray (Windows/Linux/macOS) and the headless event loop.
//!
//! Menu surface: Dashboard, Smart Scan, Clean RAM, Process Manager, Toggle Turbo,
//! Protect, Settings, Quit. Numeric IDs 1..=7 preserve backward compatibility with
//! existing scripts and tests; 8 and 9 add Clean RAM and Process Manager.

/// A command represented by a tray menu entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MenuCommand {
    OpenMain,
    Scan,
    CleanRam,
    ProcessManager,
    TurboBoost,
    Toolbox,
    Settings,
    Exit,
}

impl MenuCommand {
    #[allow(non_upper_case_globals)]
    pub const Dashboard: MenuCommand = Self::OpenMain;
    #[allow(non_upper_case_globals)]
    pub const SmartScan: MenuCommand = Self::Scan;
    #[allow(non_upper_case_globals)]
    pub const SpeedUp: MenuCommand = Self::TurboBoost;
    #[allow(non_upper_case_globals)]
    pub const ToggleTurbo: MenuCommand = Self::TurboBoost;
    #[allow(non_upper_case_globals)]
    pub const Protect: MenuCommand = Self::Toolbox;
    #[allow(non_upper_case_globals)]
    pub const Quit: MenuCommand = Self::Exit;
}

/// Stable tray menu identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MenuId {
    Open = 1,
    Scan = 2,
    TurboBoost = 4,
    Toolbox = 5,
    Settings = 6,
    Exit = 7,
    CleanRam = 8,
    ProcessManager = 9,
}

impl MenuId {
    #[allow(non_upper_case_globals)]
    pub const Dashboard: MenuId = Self::Open;
    #[allow(non_upper_case_globals)]
    pub const SmartScan: MenuId = Self::Scan;
    #[allow(non_upper_case_globals)]
    pub const SpeedUp: MenuId = Self::TurboBoost;
    #[allow(non_upper_case_globals)]
    pub const ToggleTurbo: MenuId = Self::TurboBoost;
    #[allow(non_upper_case_globals)]
    pub const Protect: MenuId = Self::Toolbox;
    #[allow(non_upper_case_globals)]
    pub const Quit: MenuId = Self::Exit;

    pub const ALL: [MenuId; 8] = [
        Self::Open,
        Self::Scan,
        Self::CleanRam,
        Self::ProcessManager,
        Self::TurboBoost,
        Self::Toolbox,
        Self::Settings,
        Self::Exit,
    ];

    pub const fn id(self) -> u32 {
        self as u32
    }

    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::Open),
            2 => Some(Self::Scan),
            4 => Some(Self::TurboBoost),
            5 => Some(Self::Toolbox),
            6 => Some(Self::Settings),
            7 => Some(Self::Exit),
            8 => Some(Self::CleanRam),
            9 => Some(Self::ProcessManager),
            _ => None,
        }
    }

    /// Parse either a numeric id (`"2"`) or a case-insensitive command name
    /// (`"smart scan"`, `"clean ram"`, `"process manager"`, `"toggle turbo"`).
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if let Ok(id) = value.parse::<u32>() {
            return Self::from_id(id);
        }
        let normalized: String = value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "open" | "dashboard" | "openasc" | "openadvancedsystemcare" | "main" => {
                Some(Self::Open)
            }
            "scan" | "smartscan" => Some(Self::Scan),
            "cleanram" | "ram" | "ramclean" => Some(Self::CleanRam),
            "process" | "processes" | "processmanager" | "taskmanager" => {
                Some(Self::ProcessManager)
            }
            "speedup" | "turbo" | "toggleturbo" | "turboboost" | "autocare" | "care" => {
                Some(Self::TurboBoost)
            }
            "protect" | "toolbox" | "tools" => Some(Self::Toolbox),
            "settings" | "quicksettings" => Some(Self::Settings),
            "exit" | "quit" => Some(Self::Exit),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "Dashboard",
            Self::Scan => "Smart Scan",
            Self::CleanRam => "Clean RAM",
            Self::ProcessManager => "Process Manager",
            Self::TurboBoost => "Toggle Turbo",
            Self::Toolbox => "Protect",
            Self::Settings => "Settings",
            Self::Exit => "Quit",
        }
    }

    pub const fn command(self) -> MenuCommand {
        match self {
            Self::Open => MenuCommand::OpenMain,
            Self::Scan => MenuCommand::Scan,
            Self::CleanRam => MenuCommand::CleanRam,
            Self::ProcessManager => MenuCommand::ProcessManager,
            Self::TurboBoost => MenuCommand::TurboBoost,
            Self::Toolbox => MenuCommand::Toolbox,
            Self::Settings => MenuCommand::Settings,
            Self::Exit => MenuCommand::Exit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_map_to_branded_labels_and_commands() {
        assert_eq!(MenuId::ALL.len(), 8);
        assert_eq!(MenuId::from_id(1), Some(MenuId::Dashboard));
        assert_eq!(MenuId::from_id(2), Some(MenuId::SmartScan));
        assert_eq!(MenuId::from_id(3), None);
        assert_eq!(MenuId::from_id(4), Some(MenuId::ToggleTurbo));
        assert_eq!(MenuId::from_id(5), Some(MenuId::Protect));
        assert_eq!(MenuId::from_id(6), Some(MenuId::Settings));
        assert_eq!(MenuId::from_id(7), Some(MenuId::Quit));
        assert_eq!(MenuId::from_id(8), Some(MenuId::CleanRam));
        assert_eq!(MenuId::from_id(9), Some(MenuId::ProcessManager));
        assert_eq!(MenuId::from_id(0), None);
        assert_eq!(MenuId::from_id(10), None);

        let labels: Vec<_> = MenuId::ALL.iter().map(|menu| menu.label()).collect();
        assert_eq!(
            labels,
            [
                "Dashboard",
                "Smart Scan",
                "Clean RAM",
                "Process Manager",
                "Toggle Turbo",
                "Protect",
                "Settings",
                "Quit",
            ]
        );
        assert_eq!(MenuId::CleanRam.command(), MenuCommand::CleanRam);
        assert_eq!(
            MenuId::ProcessManager.command(),
            MenuCommand::ProcessManager
        );
    }

    #[test]
    fn menu_ids_are_stable_and_parse_branded_and_legacy_names() {
        for menu in MenuId::ALL {
            assert_eq!(MenuId::from_id(menu.id()), Some(menu));
            assert_eq!(MenuId::parse(&menu.id().to_string()), Some(menu));
        }
        assert_eq!(MenuId::parse("smart scan"), Some(MenuId::SmartScan));
        assert_eq!(MenuId::parse("clean ram"), Some(MenuId::CleanRam));
        assert_eq!(
            MenuId::parse("process manager"),
            Some(MenuId::ProcessManager)
        );
        assert_eq!(MenuId::parse("toggle turbo"), Some(MenuId::ToggleTurbo));
        assert_eq!(MenuId::parse("speed up"), Some(MenuId::SpeedUp));
        assert_eq!(MenuId::parse("protect"), Some(MenuId::Protect));
        assert_eq!(MenuId::parse("quit"), Some(MenuId::Quit));
        assert_eq!(MenuId::parse("scan"), Some(MenuId::SmartScan));
        assert_eq!(MenuId::parse("Turbo Boost"), Some(MenuId::SpeedUp));
        assert_eq!(MenuId::parse("toolbox"), Some(MenuId::Protect));
        assert_eq!(
            MenuId::parse("open advanced systemcare"),
            Some(MenuId::Dashboard)
        );
        assert_eq!(MenuId::parse("nope"), None);
    }
}
