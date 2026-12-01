//! Scan orchestration for ASC-RS.
//!
//! The original `TScanModule` runs a fixed pipeline of module objects and logs
//! `ModuleScanEnd(ms) (n/16)` for each one (`ASC.log`). This crate reproduces the
//! orchestration contract and provides the security/health modules that do not
//! belong to a dedicated crate. Junk, registry, privacy, startup, internet and
//! disk modules are supplied by their own crates and registered through
//! [`ScanEngine::register`].

pub mod driver_updater;
pub mod hardware;
pub mod hosts;
pub mod malware;
pub mod security;
pub mod shortcuts;
pub mod software_health;
pub mod software_updater;

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use asc_core::model::{
    FixContext, FixResult, ModuleId, ProblemItem, ScanContext, ScanModule, ScanResult, ScanSummary,
};
use asc_core::{AscError, Result};

pub use driver_updater::DriverUpdater;
pub use hardware::HardwareHealth;
pub use malware::MalwareScanner;
pub use security::{InternetSecurity, Reinforce, SystemSecurity, VulnerabilityScanner};
pub use shortcuts::ShortcutScanner;
pub use software_health::SoftwareHealth;
pub use software_updater::SoftwareUpdater;

/// The module pipeline. Registration order is preserved, matching the VCL
/// engine which indexes modules (`Module[0]` .. `Module[15]`).
pub struct ScanEngine {
    ctx: ScanContext,
    modules: Vec<Box<dyn ScanModule>>,
    logger: Option<asc_core::logging::AscLogger>,
}

impl ScanEngine {
    pub fn new(ctx: ScanContext) -> Self {
        Self {
            ctx,
            modules: Vec::new(),
            logger: None,
        }
    }

    /// Engine with the built-in modules implemented in this crate. Callers add
    /// filesystem/registry/privacy/startup/optimize modules afterwards.
    pub fn with_builtin_modules(ctx: ScanContext) -> Self {
        let mut engine = Self::new(ctx);
        engine.register(Box::new(MalwareScanner::default()));
        engine.register(Box::new(ShortcutScanner::default()));
        engine.register(Box::new(HardwareHealth));
        engine.register(Box::new(SoftwareHealth::default()));
        engine.register(Box::new(VulnerabilityScanner::default()));
        engine.register(Box::new(SystemSecurity::default()));
        engine.register(Box::new(InternetSecurity::default()));
        engine.register(Box::new(Reinforce::default()));
        engine
    }

    pub fn with_logger(mut self, logger: asc_core::logging::AscLogger) -> Self {
        self.logger = Some(logger);
        self
    }

    pub fn register(&mut self, module: Box<dyn ScanModule>) {
        if let Some(slot) = self.modules.iter_mut().find(|m| m.id() == module.id()) {
            *slot = module;
        } else {
            self.modules.push(module);
        }
    }

    pub fn module_ids(&self) -> Vec<ModuleId> {
        self.modules.iter().map(|m| m.id()).collect()
    }

    pub fn context(&self) -> &ScanContext {
        &self.ctx
    }

    pub fn context_mut(&mut self) -> &mut ScanContext {
        &mut self.ctx
    }

    /// Run every registered module, honouring the `modules` selection in the
    /// context. Modules execute concurrently on a bounded worker pool while
    /// preserving deterministic registration order in the returned summary. A
    /// module error is recorded in its `ScanResult::error` and does not abort
    /// the rest of the pipeline (mirrors the original's per-module failure
    /// isolation).
    pub fn scan_all(&mut self) -> ScanSummary {
        let started_at = chrono::Utc::now();
        let total = self.modules.len();
        let selected: Vec<(usize, &dyn ScanModule)> = self
            .modules
            .iter()
            .enumerate()
            .filter(|(_, module)| self.ctx.wants(module.id()))
            .map(|(index, module)| (index, module.as_ref()))
            .collect();

        if selected.is_empty() || self.ctx.is_cancelled() {
            return ScanSummary::from_results(Vec::new(), started_at, self.ctx.deep);
        }

        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let worker_count = max_workers.min(selected.len());
        let queue = Mutex::new(VecDeque::from(selected));
        let collected: Mutex<Vec<(usize, ScanResult)>> = Mutex::new(Vec::with_capacity(total));
        let ctx = &self.ctx;
        let logger = &self.logger;

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| loop {
                    if ctx.is_cancelled() {
                        break;
                    }
                    let next = {
                        let mut guard = queue.lock().unwrap_or_else(|e| e.into_inner());
                        guard.pop_front()
                    };
                    let Some((index, module)) = next else {
                        break;
                    };
                    if ctx.is_cancelled() {
                        break;
                    }

                    let id = module.id();
                    ctx.report(id, 0, 1, "Starting scan");
                    if let Some(log) = logger {
                        log.line(format!("{id:?} Start"));
                    }
                    let begin = Instant::now();
                    let mut result = match module.scan(ctx) {
                        Ok(result) => result,
                        Err(err) => {
                            let mut failed = ScanResult::empty(id);
                            failed.error = Some(err.to_string());
                            failed
                        }
                    };
                    result.deep = ctx.deep;
                    result.duration_ms = begin.elapsed().as_millis() as u64;
                    if let Some(log) = logger {
                        log.line(format!(
                            "TScanModule.Scan ***** ModuleScanEnd({}ms) ({}/{}) (Module = {:?})",
                            result.duration_ms,
                            index + 1,
                            total,
                            id
                        ));
                    }
                    ctx.report(id, 1, 1, "Scan complete");
                    collected
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((index, result));
                });
            }
        });

        let mut indexed = collected.into_inner().unwrap_or_else(|e| e.into_inner());
        indexed.sort_by_key(|(index, _)| *index);
        let results = indexed.into_iter().map(|(_, result)| result).collect();
        ScanSummary::from_results(results, started_at, self.ctx.deep)
    }

    /// Fix a set of items, grouping them by module and delegating to the
    /// module that produced them.
    pub fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Vec<FixResult> {
        let mut results = Vec::new();
        for module in &self.modules {
            let selected: Vec<ProblemItem> = items
                .iter()
                .filter(|item| item.module == module.id())
                .cloned()
                .collect();
            if selected.is_empty() {
                continue;
            }
            let begin = Instant::now();
            let result = match module.fix(&selected, ctx) {
                Ok(mut result) => {
                    result.duration_ms = begin.elapsed().as_millis() as u64;
                    result
                }
                Err(err) => {
                    let mut failed = FixResult::new(module.id());
                    failed.failed = selected.len() as u64;
                    failed.errors.push(err.to_string());
                    failed.duration_ms = begin.elapsed().as_millis() as u64;
                    failed
                }
            };
            if let Some(log) = &self.logger {
                log.fix_end(module.id().key(), result.fixed, result.bytes_freed);
            }
            results.push(result);
        }
        results
    }
}

/// Adapter that exposes an existing module under another [`ModuleId`].
///
/// The product separates tool surfaces such as Browser Clean and Plugin Clean
/// from the standard Privacy Sweep even though they share the same underlying
/// browser-trace discovery. This adapter keeps one implementation while
/// preserving the distinct identifiers in the UI and reports.
pub struct Remapped {
    id: ModuleId,
    inner: Box<dyn ScanModule>,
}

impl Remapped {
    pub fn new(id: ModuleId, inner: Box<dyn ScanModule>) -> Self {
        Self { id, inner }
    }
}

impl ScanModule for Remapped {
    fn id(&self) -> ModuleId {
        self.id
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let mut result = self.inner.scan(ctx)?;
        result.module = self.id;
        for item in &mut result.items {
            item.module = self.id;
            item.id.clear();
            item.ensure_id();
        }
        result.items.retain(|item| !ctx.config.is_ignored(&item.id));
        result.problems = result.items.iter().map(|item| item.weight.max(1)).sum();
        result.bytes = result.items.iter().map(|item| item.size).sum();
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let mut result = self.inner.fix(items, ctx)?;
        result.module = self.id;
        Ok(result)
    }
}

type ScanFn = Box<dyn Fn(&ScanContext) -> Result<ScanResult> + Send + Sync>;
type FixFn = Box<dyn Fn(&[ProblemItem], &FixContext) -> Result<FixResult> + Send + Sync>;

/// Trait object helper for crates that cannot depend on `asc-scan` (avoids a
/// dependency cycle): they implement the same shape and are adapted here.
pub struct FnModule {
    id: ModuleId,
    scan: ScanFn,
    fix: Option<FixFn>,
}

impl FnModule {
    pub fn new(
        id: ModuleId,
        scan: impl Fn(&ScanContext) -> Result<ScanResult> + Send + Sync + 'static,
    ) -> Self {
        Self {
            id,
            scan: Box::new(scan),
            fix: None,
        }
    }

    pub fn with_fix(
        mut self,
        fix: impl Fn(&[ProblemItem], &FixContext) -> Result<FixResult> + Send + Sync + 'static,
    ) -> Self {
        self.fix = Some(Box::new(fix));
        self
    }
}

impl ScanModule for FnModule {
    fn id(&self) -> ModuleId {
        self.id
    }
    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        (self.scan)(ctx)
    }
    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        match &self.fix {
            Some(fix) => fix(items, ctx),
            None => Err(AscError::Unsupported(format!(
                "fix not implemented for {}",
                self.id.key()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    struct AlwaysOne(ModuleId);
    impl ScanModule for AlwaysOne {
        fn id(&self) -> ModuleId {
            self.0
        }
        fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
            let mut r = ScanResult::empty(self.0);
            r.push(ProblemItem::new(self.0, "test").with_size(ctx.drives.len() as u64));
            Ok(r)
        }
    }

    fn ctx() -> ScanContext {
        let paths = AppPaths::discover();
        let config = AppConfig::default();
        ScanContext::new(paths, config, Edition::Free)
    }

    #[test]
    fn runs_all_modules() {
        let mut engine = ScanEngine::new(ctx());
        engine.register(Box::new(AlwaysOne(ModuleId::JunkFilesClean)));
        engine.register(Box::new(AlwaysOne(ModuleId::RegistryFix)));
        let summary = engine.scan_all();
        assert_eq!(summary.results.len(), 2);
        assert_eq!(summary.total_problems, 2);
    }

    #[test]
    fn selection_limits_modules() {
        let mut c = ctx();
        c.modules = vec![ModuleId::RegistryFix];
        let mut engine = ScanEngine::new(c);
        engine.register(Box::new(AlwaysOne(ModuleId::JunkFilesClean)));
        engine.register(Box::new(AlwaysOne(ModuleId::RegistryFix)));
        let summary = engine.scan_all();
        assert_eq!(summary.results.len(), 1);
        assert_eq!(summary.results[0].module, ModuleId::RegistryFix);
    }

    #[test]
    fn errors_are_isolated() {
        struct Broken;
        impl ScanModule for Broken {
            fn id(&self) -> ModuleId {
                ModuleId::MalwareRemoval
            }
            fn scan(&self, _: &ScanContext) -> Result<ScanResult> {
                Err(AscError::Scan("boom".into()))
            }
        }
        let mut engine = ScanEngine::new(ctx());
        engine.register(Box::new(Broken));
        engine.register(Box::new(AlwaysOne(ModuleId::JunkFilesClean)));
        let summary = engine.scan_all();
        assert_eq!(summary.results.len(), 2);
        assert!(summary.results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("boom"));
        assert_eq!(summary.total_problems, 1);
    }

    #[test]
    fn concurrent_scan_preserves_registration_order() {
        use std::sync::Arc;
        use std::sync::Barrier;
        use std::time::Duration;

        struct DelayedModule {
            id: ModuleId,
            delay_ms: u64,
            barrier: Option<Arc<Barrier>>,
        }

        impl ScanModule for DelayedModule {
            fn id(&self) -> ModuleId {
                self.id
            }

            fn scan(&self, _: &ScanContext) -> Result<ScanResult> {
                if let Some(barrier) = &self.barrier {
                    barrier.wait();
                }
                if self.delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(self.delay_ms));
                }
                let mut r = ScanResult::empty(self.id);
                r.push(ProblemItem::new(self.id, self.id.key()));
                Ok(r)
            }
        }

        // The pool clamps worker count to at least 2, so a 2-thread barrier
        // proves modules actually overlap concurrently while results still
        // emerge in exact registration order even when earlier modules finish last.
        let barrier = Arc::new(Barrier::new(2));
        let mut engine = ScanEngine::new(ctx());
        engine.register(Box::new(DelayedModule {
            id: ModuleId::JunkFilesClean,
            delay_ms: 40,
            barrier: Some(barrier.clone()),
        }));
        engine.register(Box::new(DelayedModule {
            id: ModuleId::RegistryFix,
            delay_ms: 25,
            barrier: Some(barrier),
        }));
        engine.register(Box::new(DelayedModule {
            id: ModuleId::MalwareRemoval,
            delay_ms: 10,
            barrier: None,
        }));
        engine.register(Box::new(DelayedModule {
            id: ModuleId::ShortcutFix,
            delay_ms: 0,
            barrier: None,
        }));

        let summary = engine.scan_all();
        let order: Vec<ModuleId> = summary.results.iter().map(|r| r.module).collect();
        assert_eq!(
            order,
            vec![
                ModuleId::JunkFilesClean,
                ModuleId::RegistryFix,
                ModuleId::MalwareRemoval,
                ModuleId::ShortcutFix,
            ]
        );
        assert_eq!(summary.total_problems, 4);
    }

    #[test]
    fn cancellation_stops_remaining_modules() {
        use std::time::Duration;

        // Pre-cancelled context skips everything immediately.
        let pre = ctx();
        pre.cancel();
        let mut pre_engine = ScanEngine::new(pre);
        pre_engine.register(Box::new(AlwaysOne(ModuleId::JunkFilesClean)));
        pre_engine.register(Box::new(AlwaysOne(ModuleId::RegistryFix)));
        assert!(pre_engine.scan_all().results.is_empty());

        // Mid-scan cancellation stops modules still waiting in the queue.
        struct CancellingModule {
            id: ModuleId,
            trigger_cancel: bool,
        }
        impl ScanModule for CancellingModule {
            fn id(&self) -> ModuleId {
                self.id
            }
            fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
                if self.trigger_cancel {
                    ctx.cancel();
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(ScanResult::empty(self.id))
            }
        }

        let mut engine = ScanEngine::new(ctx());
        engine.register(Box::new(CancellingModule {
            id: ModuleId::JunkFilesClean,
            trigger_cancel: true,
        }));
        for _ in 0..20 {
            engine.register(Box::new(CancellingModule {
                id: ModuleId::RegistryFix,
                trigger_cancel: false,
            }));
        }
        let summary = engine.scan_all();
        // Bounded pool has at most 8 workers, so remaining queued modules must be skipped.
        assert!(
            summary.results.len() <= 8,
            "expected cancellation to skip queued modules, got {} results",
            summary.results.len()
        );
    }

    #[test]
    fn progress_callback_reports_start_and_completion() {
        use std::sync::Arc;

        type ProgressEvent = (ModuleId, u64, u64, String);
        let events: Arc<Mutex<Vec<ProgressEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let mut c = ctx();
        c.progress = Some(Arc::new(move |module, current, total, msg| {
            recorded
                .lock()
                .unwrap()
                .push((module, current, total, msg.to_string()));
        }));

        let mut engine = ScanEngine::new(c);
        engine.register(Box::new(AlwaysOne(ModuleId::JunkFilesClean)));
        engine.register(Box::new(AlwaysOne(ModuleId::RegistryFix)));
        let summary = engine.scan_all();
        assert_eq!(summary.results.len(), 2);

        let log = events.lock().unwrap();
        for module in [ModuleId::JunkFilesClean, ModuleId::RegistryFix] {
            assert!(
                log.iter()
                    .any(|(m, cur, tot, _)| *m == module && *cur == 0 && *tot == 1),
                "missing start progress for {module:?}"
            );
            assert!(
                log.iter()
                    .any(|(m, cur, tot, _)| *m == module && *cur == 1 && *tot == 1),
                "missing completion progress for {module:?}"
            );
        }
    }

    #[test]
    fn remapped_filters_ignored_ids_and_recounts() {
        struct TwoItems;
        impl ScanModule for TwoItems {
            fn id(&self) -> ModuleId {
                ModuleId::PrivacySweep
            }
            fn scan(&self, _: &ScanContext) -> Result<ScanResult> {
                let mut r = ScanResult::empty(ModuleId::PrivacySweep);
                r.push(
                    ProblemItem::new(ModuleId::PrivacySweep, "Chrome Cache")
                        .with_weight(5)
                        .with_size(1_000),
                );
                r.push(
                    ProblemItem::new(ModuleId::PrivacySweep, "Firefox Cookies")
                        .with_weight(3)
                        .with_size(250),
                );
                Ok(r)
            }
        }

        let mut ignored_probe = ProblemItem::new(ModuleId::BrowserClean, "Chrome Cache");
        ignored_probe.ensure_id();

        let mut c = ctx();
        c.config.ignore(ignored_probe.id.clone());

        let remapped = Remapped::new(ModuleId::BrowserClean, Box::new(TwoItems));
        let result = remapped.scan(&c).unwrap();
        assert_eq!(result.module, ModuleId::BrowserClean);
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].module, ModuleId::BrowserClean);
        assert_eq!(result.items[0].title, "Firefox Cookies");
        assert_eq!(result.problems, 3);
        assert_eq!(result.bytes, 250);
    }
}
