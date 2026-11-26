use std::any::Any;
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, Instant};

use asc_core::{AscError, Result};
use chrono::{
    DateTime, Datelike, Duration as ChronoDuration, Local, NaiveDate, NaiveTime, TimeZone, Utc,
};
use serde::{Deserialize, Serialize};

use crate::config::SCHEDULER_STATE_FILE;
use crate::state::atomic_write;

/// Scheduler data version written to `scheduler-state.json`.
pub const SCHEDULER_STATE_VERSION: u32 = 1;

/// Day of week for weekly schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Weekday {
    fn to_chrono(self) -> chrono::Weekday {
        match self {
            Self::Monday => chrono::Weekday::Mon,
            Self::Tuesday => chrono::Weekday::Tue,
            Self::Wednesday => chrono::Weekday::Wed,
            Self::Thursday => chrono::Weekday::Thu,
            Self::Friday => chrono::Weekday::Fri,
            Self::Saturday => chrono::Weekday::Sat,
            Self::Sunday => chrono::Weekday::Sun,
        }
    }
}

/// Cron-ish recurrence used by the maintenance jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Schedule {
    /// Every N seconds (the service maintenance tick).
    Every { interval_secs: u64 },
    /// Once a day at a local wall-clock time.
    Daily { hour: u8, minute: u8 },
    /// Once a week at a local wall-clock time (used by `startupInfo`).
    Weekly {
        weekday: Weekday,
        hour: u8,
        minute: u8,
    },
}

impl Schedule {
    pub fn every(interval_secs: u64) -> Self {
        Self::Every {
            interval_secs: interval_secs.max(1),
        }
    }

    pub fn daily(hour: u8, minute: u8) -> Self {
        Self::Daily {
            hour: hour.min(23),
            minute: minute.min(59),
        }
    }

    pub fn weekly(weekday: Weekday, hour: u8, minute: u8) -> Self {
        Self::Weekly {
            weekday,
            hour: hour.min(23),
            minute: minute.min(59),
        }
    }
}

/// Identity, recurrence and jitter of one scheduled job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSpec {
    pub key: String,
    pub schedule: Schedule,
    /// Upper bound for the deterministic delay added after the base due time.
    pub jitter_secs: u64,
}

impl JobSpec {
    pub fn new(key: impl Into<String>, schedule: Schedule) -> Self {
        Self {
            key: key.into(),
            schedule,
            jitter_secs: 0,
        }
    }

    pub fn every(key: impl Into<String>, interval_secs: u64) -> Self {
        Self::new(key, Schedule::every(interval_secs))
    }

    pub fn daily(key: impl Into<String>, hour: u8, minute: u8) -> Self {
        Self::new(key, Schedule::daily(hour, minute))
    }

    pub fn weekly(key: impl Into<String>, weekday: Weekday, hour: u8, minute: u8) -> Self {
        Self::new(key, Schedule::weekly(weekday, hour, minute))
    }

    pub fn with_jitter(mut self, jitter_secs: u64) -> Self {
        self.jitter_secs = jitter_secs;
        self
    }
}

/// How a job run was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// Fired at (or within a minute of) its due time.
    Scheduled,
    /// The service was down and the due time was missed; coalesced to one run.
    CatchUp,
    /// Explicitly requested through IPC or a test.
    Manual,
}

impl TriggerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::CatchUp => "catch-up",
            Self::Manual => "manual",
        }
    }
}

/// Context handed to every scheduled job.
#[derive(Debug, Clone)]
pub struct JobContext {
    pub now: DateTime<Utc>,
    pub data_dir: PathBuf,
    pub trigger: TriggerKind,
}

/// Outcome of a successful job. `bytes` is the amount the job scanned,
/// cleaned or freed, depending on the job.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JobOutcome {
    pub summary: String,
    pub problems: u64,
    pub bytes: u64,
}

impl JobOutcome {
    pub fn new(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            problems: 0,
            bytes: 0,
        }
    }

    pub fn with_counts(mut self, problems: u64, bytes: u64) -> Self {
        self.problems = problems;
        self.bytes = bytes;
        self
    }
}

/// A schedulable maintenance task. Tests can implement this trait or use
/// [`FnJob`] to inject one without touching the service loop.
pub trait Job: Send + Sync {
    fn spec(&self) -> JobSpec;
    fn run(&self, ctx: &JobContext) -> Result<JobOutcome>;
}

/// Convenience [`Job`] backed by a closure.
pub struct FnJob<F> {
    spec: JobSpec,
    f: F,
}

impl<F> FnJob<F>
where
    F: Fn(&JobContext) -> Result<JobOutcome> + Send + Sync,
{
    pub fn new(key: impl Into<String>, schedule: Schedule, f: F) -> Self {
        Self {
            spec: JobSpec::new(key, schedule),
            f,
        }
    }

    pub fn with_spec(spec: JobSpec, f: F) -> Self {
        Self { spec, f }
    }

    pub fn with_jitter(mut self, jitter_secs: u64) -> Self {
        self.spec.jitter_secs = jitter_secs;
        self
    }
}

impl<F> Job for FnJob<F>
where
    F: Fn(&JobContext) -> Result<JobOutcome> + Send + Sync,
{
    fn spec(&self) -> JobSpec {
        self.spec.clone()
    }

    fn run(&self, ctx: &JobContext) -> Result<JobOutcome> {
        (self.f)(ctx)
    }
}

/// Persisted result of the last run of one job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRunState {
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_finished: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_success: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_status: JobStatus,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub runs: u64,
    #[serde(default)]
    pub failures: u64,
}

impl Default for JobRunState {
    fn default() -> Self {
        Self {
            last_run: None,
            last_finished: None,
            last_success: None,
            last_status: JobStatus::Never,
            last_error: None,
            runs: 0,
            failures: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    #[default]
    Never,
    Success,
    Failed,
}

/// The complete scheduler state written to `scheduler-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerState {
    #[serde(default = "default_scheduler_version")]
    pub version: u32,
    #[serde(default)]
    pub jobs: BTreeMap<String, JobRunState>,
    #[serde(default)]
    pub last_tick: Option<DateTime<Utc>>,
}

fn default_scheduler_version() -> u32 {
    SCHEDULER_STATE_VERSION
}

impl Default for SchedulerState {
    fn default() -> Self {
        Self {
            version: SCHEDULER_STATE_VERSION,
            jobs: BTreeMap::new(),
            last_tick: None,
        }
    }
}

impl SchedulerState {
    pub fn path(data_dir: impl AsRef<Path>) -> PathBuf {
        data_dir.as_ref().join(SCHEDULER_STATE_FILE)
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            AscError::InvalidData(format!("invalid scheduler state {}: {e}", path.display()))
        })
    }

    /// Read a state file directly; missing files produce the default state.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_from(path)
    }

    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| AscError::InvalidData(format!("serialize scheduler state: {e}")))?;
        bytes.push(b'\n');
        atomic_write(path, &bytes)
    }

    pub fn record(&self, key: &str) -> Option<&JobRunState> {
        self.jobs.get(key)
    }
}

/// Result of one executed job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReport {
    pub key: String,
    pub trigger: TriggerKind,
    pub success: bool,
    pub summary: String,
    pub problems: u64,
    pub bytes: u64,
    pub error: Option<String>,
    pub duration_ms: u64,
}

impl JobReport {
    pub fn succeeded(&self) -> bool {
        self.success
    }
}

struct RegisteredJob {
    spec: JobSpec,
    job: Box<dyn Job>,
}

/// Deterministic scheduler with persisted last-run times and catch-up.
///
/// * `last_run` is stored per job in `scheduler-state.json`.
/// * An interval job with no last run is due immediately (the service starts
///   its maintenance pass on boot, as observed in `ASCService.log`).
/// * Once a job has run, the next due time is `last_run + interval + jitter`.
/// * If the service was stopped for several intervals, the job is due at the
///   first tick after start and runs once, not once per missed interval.
pub struct Scheduler {
    jobs: BTreeMap<String, RegisteredJob>,
    state: SchedulerState,
    state_path: PathBuf,
    data_dir: PathBuf,
    anchor: DateTime<Utc>,
    jitter_seed: u64,
}

impl Scheduler {
    /// Load (or initialise) a scheduler. `anchor` is the reference instant used
    /// for jobs that have never run; normally `Utc::now()`.
    pub fn new(state_path: impl Into<PathBuf>, anchor: DateTime<Utc>) -> Result<Self> {
        let state_path = state_path.into();
        let data_dir = state_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let state = SchedulerState::load_from(&state_path)?;
        Ok(Self {
            jobs: BTreeMap::new(),
            state,
            state_path,
            data_dir,
            anchor,
            jitter_seed: 0x4153_432d_5253,
        })
    }

    pub fn from_data_dir(data_dir: impl AsRef<Path>, anchor: DateTime<Utc>) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        Self::new(SchedulerState::path(data_dir), anchor)
    }

    /// Register a job. Registering the same key twice replaces the old job.
    pub fn add_job(&mut self, job: Box<dyn Job>) -> &mut Self {
        let spec = job.spec();
        self.jobs
            .insert(spec.key.clone(), RegisteredJob { spec, job });
        self
    }

    pub fn remove_job(&mut self, key: &str) -> bool {
        self.jobs.remove(key).is_some()
    }

    pub fn state(&self) -> &SchedulerState {
        &self.state
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn anchor(&self) -> DateTime<Utc> {
        self.anchor
    }

    pub fn set_anchor(&mut self, anchor: DateTime<Utc>) {
        self.anchor = anchor;
    }

    /// Change the deterministic jitter seed (tests use this).
    pub fn set_jitter_seed(&mut self, seed: u64) {
        self.jitter_seed = seed;
    }

    pub fn job_spec(&self, key: &str) -> Option<&JobSpec> {
        self.jobs.get(key).map(|r| &r.spec)
    }

    pub fn jobs(&self) -> impl Iterator<Item = &JobSpec> {
        self.jobs.values().map(|r| &r.spec)
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.jobs.keys().map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Deterministic offset in `[0, spec.jitter_secs]` for `key`.
    ///
    /// FNV-1a keeps the value stable across processes and platforms, unlike
    /// `DefaultHasher`. A job therefore keeps the same wake-up offset after a
    /// service restart, and tests can reproduce it exactly.
    pub fn jitter_offset(&self, key: &str) -> StdDuration {
        let Some(spec) = self.job_spec(key) else {
            return StdDuration::ZERO;
        };
        if spec.jitter_secs == 0 {
            return StdDuration::ZERO;
        }
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in key.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x1000_0000_01b3);
        }
        let mut seed = self.jitter_seed;
        for _ in 0..8 {
            hash ^= seed & 0xff;
            hash = hash.wrapping_mul(0x1000_0000_01b3);
            seed >>= 8;
        }
        StdDuration::from_secs(hash % (spec.jitter_secs + 1))
    }

    /// Next due instant for `key`, or `None` if the job is unknown or its
    /// schedule cannot be resolved.
    pub fn next_due(&self, key: &str) -> Option<DateTime<Utc>> {
        let registered = self.jobs.get(key)?;
        let last_run = self.state.jobs.get(key).and_then(|record| record.last_run);
        let jitter = ChronoDuration::from_std(self.jitter_offset(key)).ok()?;
        next_due_at(&registered.spec, last_run, self.anchor, jitter)
    }

    /// Keys due at `now`, ordered by due time then key.
    pub fn due_jobs(&self, now: DateTime<Utc>) -> Vec<String> {
        let mut due: Vec<(DateTime<Utc>, String)> = self
            .jobs
            .keys()
            .filter_map(|key| {
                let due = self.next_due(key)?;
                (due <= now).then(|| (due, key.clone()))
            })
            .collect();
        due.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        due.into_iter().map(|(_, key)| key).collect()
    }

    /// Earliest upcoming or overdue job.
    pub fn next_run(&self, _now: DateTime<Utc>) -> Option<(String, DateTime<Utc>)> {
        self.jobs
            .keys()
            .filter_map(|key| self.next_due(key).map(|due| (key.clone(), due)))
            .min_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
    }

    /// How long the loop may sleep before the next job (capped by the caller).
    pub fn time_until_next(&self, now: DateTime<Utc>) -> StdDuration {
        match self.next_run(now) {
            Some((_, due)) if due > now => (due - now).to_std().unwrap_or(StdDuration::ZERO),
            Some(_) => StdDuration::ZERO,
            None => StdDuration::from_secs(3600),
        }
    }

    /// Run every job that is due at `now`, persist the state and return one
    /// report per job. A job error or panic never prevents the other jobs from
    /// running.
    pub fn tick(&mut self, now: DateTime<Utc>) -> Result<Vec<JobReport>> {
        let due = self.due_jobs(now);
        if due.is_empty() {
            self.state.last_tick = Some(now);
            return Ok(Vec::new());
        }

        let mut reports = Vec::with_capacity(due.len());
        for key in due {
            let due_at = self.next_due(&key).unwrap_or(now);
            let late_by = now.signed_duration_since(due_at).num_seconds();
            let trigger = if late_by > 60 {
                TriggerKind::CatchUp
            } else {
                TriggerKind::Scheduled
            };
            reports.push(self.run_registered(&key, now, trigger));
        }
        self.state.last_tick = Some(now);
        self.save()?;
        Ok(reports)
    }

    /// Run one named job immediately (IPC `AutoClean`, CLI and tests).
    /// Missing jobs return [`AscError::NotFound`].
    pub fn run_named(&mut self, key: &str, now: DateTime<Utc>) -> Result<JobReport> {
        if !self.jobs.contains_key(key) {
            return Err(AscError::NotFound(format!("scheduler job {key}")));
        }
        let report = self.run_registered(key, now, TriggerKind::Manual);
        self.state.last_tick = Some(now);
        self.save()?;
        Ok(report)
    }

    pub fn save(&self) -> Result<()> {
        self.state.save_to(&self.state_path)
    }

    fn run_registered(&mut self, key: &str, now: DateTime<Utc>, trigger: TriggerKind) -> JobReport {
        let (summary, problems, bytes, error, duration_ms) = {
            let registered = self
                .jobs
                .get(key)
                .expect("run_registered called for an unknown job");
            let ctx = JobContext {
                now,
                data_dir: self.data_dir.clone(),
                trigger,
            };
            let started = Instant::now();
            let result = catch_unwind(AssertUnwindSafe(|| registered.job.run(&ctx)));
            let duration_ms = started.elapsed().as_millis() as u64;
            match result {
                Ok(Ok(outcome)) => (
                    outcome.summary,
                    outcome.problems,
                    outcome.bytes,
                    None,
                    duration_ms,
                ),
                Ok(Err(e)) => (String::new(), 0, 0, Some(e.to_string()), duration_ms),
                Err(payload) => (
                    String::new(),
                    0,
                    0,
                    Some(format!("job panicked: {}", panic_message(payload))),
                    duration_ms,
                ),
            }
        };

        let success = error.is_none();
        let record = self.state.jobs.entry(key.to_string()).or_default();
        record.last_run = Some(now);
        record.last_finished = Some(now);
        record.runs = record.runs.saturating_add(1);
        if success {
            record.last_success = Some(now);
            record.last_status = JobStatus::Success;
            record.last_error = None;
        } else {
            record.failures = record.failures.saturating_add(1);
            record.last_status = JobStatus::Failed;
            record.last_error = error.clone();
        }

        JobReport {
            key: key.to_string(),
            trigger,
            success,
            summary,
            problems,
            bytes,
            error,
            duration_ms,
        }
    }
}

fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Compute the next due instant.
///
/// The first interval run is anchored at `anchor` (immediate on service start);
/// subsequent interval runs use the actual finish time stored as `last_run`.
/// Daily and weekly jobs use the user's local wall clock.
fn next_due_at(
    spec: &JobSpec,
    last_run: Option<DateTime<Utc>>,
    anchor: DateTime<Utc>,
    jitter: ChronoDuration,
) -> Option<DateTime<Utc>> {
    match spec.schedule {
        Schedule::Every { interval_secs } => {
            let interval = ChronoDuration::seconds(interval_secs.max(1) as i64);
            match last_run {
                Some(last) => Some(last + interval + jitter),
                None => Some(anchor),
            }
        }
        Schedule::Daily { hour, minute } => {
            let reference = last_run.unwrap_or(anchor);
            Some(next_local_occurrence(reference, None, hour, minute)? + jitter)
        }
        Schedule::Weekly {
            weekday,
            hour,
            minute,
        } => {
            let reference = last_run.unwrap_or(anchor);
            Some(next_local_occurrence(reference, Some(weekday), hour, minute)? + jitter)
        }
    }
}

/// First local `hour:minute` strictly after `reference`, optionally limited to
/// a weekday. Falls back to the earliest valid local time across a DST gap.
fn next_local_occurrence(
    reference: DateTime<Utc>,
    weekday: Option<Weekday>,
    hour: u8,
    minute: u8,
) -> Option<DateTime<Utc>> {
    if hour > 23 || minute > 59 {
        return None;
    }
    let local = reference.with_timezone(&Local);
    let time = NaiveTime::from_hms_opt(u32::from(hour), u32::from(minute), 0)?;
    let mut date: NaiveDate = local.date_naive();

    if let Some(target) = weekday {
        let target = target.to_chrono();
        let current = local.weekday();
        let delta =
            (target.num_days_from_monday() as i64 - current.num_days_from_monday() as i64 + 7) % 7;
        date = date.checked_add_signed(ChronoDuration::days(delta))?;
    }

    let mut candidate = resolve_local(date.and_time(time))?;
    if candidate <= local {
        let step = if weekday.is_some() { 7 } else { 1 };
        date = date.checked_add_signed(ChronoDuration::days(step))?;
        candidate = resolve_local(date.and_time(time))?;
    }
    Some(candidate.with_timezone(&Utc))
}

fn resolve_local(naive: chrono::NaiveDateTime) -> Option<DateTime<Local>> {
    Local.from_local_datetime(&naive).earliest().or_else(|| {
        Local
            .from_local_datetime(&(naive + ChronoDuration::hours(1)))
            .earliest()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn anchor() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-26T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn counting_job(key: &str, schedule: Schedule, counter: Arc<AtomicU64>) -> Box<dyn Job> {
        Box::new(FnJob::new(key, schedule, move |_ctx| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(JobOutcome::new("ok"))
        }))
    }

    #[test]
    fn interval_job_runs_when_due_then_waits_for_the_next_tick() {
        let dir = tempfile::tempdir().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(counting_job(
            "AutoCare",
            Schedule::every(1800),
            counter.clone(),
        ));

        assert_eq!(scheduler.due_jobs(anchor()), vec!["AutoCare".to_string()]);
        let reports = scheduler.tick(anchor()).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].trigger, TriggerKind::Scheduled);
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        assert!(scheduler
            .due_jobs(anchor() + ChronoDuration::seconds(1799))
            .is_empty());
        assert_eq!(
            scheduler.next_due("AutoCare"),
            Some(anchor() + ChronoDuration::seconds(1800))
        );
        scheduler
            .tick(anchor() + ChronoDuration::seconds(1800))
            .unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn missed_intervals_are_caught_up_once() {
        let dir = tempfile::tempdir().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(counting_job(
            "AutoSweep",
            Schedule::every(60),
            counter.clone(),
        ));

        // Pretend the service last ran three hours ago, then restarted.
        scheduler
            .run_named("AutoSweep", anchor() - ChronoDuration::hours(3))
            .unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        let mut restarted = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        restarted.add_job(counting_job(
            "AutoSweep",
            Schedule::every(60),
            counter.clone(),
        ));
        assert_eq!(restarted.due_jobs(anchor()), vec!["AutoSweep".to_string()]);
        let reports = restarted.tick(anchor()).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].trigger, TriggerKind::CatchUp);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
        assert!(restarted
            .due_jobs(anchor() + ChronoDuration::seconds(30))
            .is_empty());
    }

    #[test]
    fn jitter_is_bounded_reproducible_and_applied_after_the_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let spec = JobSpec::every("AutoRamClean", 60).with_jitter(300);
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(Box::new(FnJob::with_spec(spec, move |_ctx| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(JobOutcome::new("ok"))
        })));

        let offset = scheduler.jitter_offset("AutoRamClean");
        assert!(offset <= StdDuration::from_secs(300));
        assert_eq!(offset, scheduler.jitter_offset("AutoRamClean"));
        // The first run is immediate; jitter only shifts later wake-ups.
        assert_eq!(scheduler.next_due("AutoRamClean"), Some(anchor()));

        scheduler.tick(anchor()).unwrap();
        let expected =
            anchor() + ChronoDuration::seconds(60) + ChronoDuration::from_std(offset).unwrap();
        assert_eq!(scheduler.next_due("AutoRamClean"), Some(expected));
    }

    #[test]
    fn a_failing_or_panicking_job_does_not_block_other_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let good_counter = Arc::new(AtomicU64::new(0));
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(counting_job(
            "Good",
            Schedule::every(60),
            good_counter.clone(),
        ));
        scheduler.add_job(Box::new(FnJob::new("Fails", Schedule::every(60), |_ctx| {
            Err(AscError::Other("simulated failure".into()))
        })));
        scheduler.add_job(Box::new(FnJob::new(
            "Panics",
            Schedule::every(60),
            |_ctx| -> Result<JobOutcome> { panic!("simulated panic") },
        )));

        let reports = scheduler.tick(anchor()).unwrap();
        assert_eq!(reports.len(), 3);
        assert_eq!(good_counter.load(Ordering::SeqCst), 1);
        let failed = reports.iter().find(|r| r.key == "Fails").unwrap();
        assert!(!failed.success);
        assert!(failed
            .error
            .as_deref()
            .unwrap()
            .contains("simulated failure"));
        let panicked = reports.iter().find(|r| r.key == "Panics").unwrap();
        assert!(!panicked.success);
        assert!(panicked.error.as_deref().unwrap().contains("job panicked"));
        assert_eq!(
            scheduler.state().jobs["Good"].last_status,
            JobStatus::Success
        );
        assert_eq!(
            scheduler.state().jobs["Fails"].last_status,
            JobStatus::Failed
        );
        assert_eq!(scheduler.state().jobs["Fails"].failures, 1);
    }

    #[test]
    fn scheduler_state_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(counting_job(
            "UpdateCheck",
            Schedule::every(3600),
            counter.clone(),
        ));
        scheduler.tick(anchor()).unwrap();
        assert!(SchedulerState::path(dir.path()).exists());

        let reloaded = SchedulerState::load(SchedulerState::path(dir.path())).unwrap();
        assert_eq!(reloaded.jobs["UpdateCheck"].runs, 1);
        assert_eq!(reloaded.jobs["UpdateCheck"].last_run, Some(anchor()));

        let mut restarted = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        restarted.add_job(counting_job(
            "UpdateCheck",
            Schedule::every(3600),
            counter.clone(),
        ));
        assert!(restarted
            .due_jobs(anchor() + ChronoDuration::seconds(10))
            .is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn daily_and_weekly_schedules_use_local_wall_clock() {
        let dir = tempfile::tempdir().unwrap();
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(Box::new(FnJob::new(
            "Daily",
            Schedule::daily(10, 30),
            |_| Ok(JobOutcome::new("daily")),
        )));
        scheduler.add_job(Box::new(FnJob::new(
            "Weekly",
            Schedule::weekly(Weekday::Sunday, 3, 0),
            |_| Ok(JobOutcome::new("weekly")),
        )));

        let daily = scheduler.next_due("Daily").unwrap().with_timezone(&Local);
        assert_eq!(daily.hour(), 10);
        assert_eq!(daily.minute(), 30);

        let weekly = scheduler.next_due("Weekly").unwrap().with_timezone(&Local);
        assert_eq!(weekly.weekday(), chrono::Weekday::Sun);
        assert_eq!(weekly.hour(), 3);
        assert_eq!(weekly.minute(), 0);
        assert!(scheduler.next_due("Weekly").unwrap() > anchor());
    }

    #[test]
    fn fixed_clock_catch_up_and_error_isolation_are_independent() {
        let dir = tempfile::tempdir().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        scheduler.add_job(counting_job(
            "AutoCare",
            Schedule::every(60),
            counter.clone(),
        ));
        scheduler.add_job(Box::new(FnJob::new(
            "AutoSweep",
            Schedule::every(60),
            |_ctx| Err(AscError::Other("simulated sweep failure".into())),
        )));

        // The service was down for three hours: one manual run seeds the
        // persisted state, then a fresh instance catches up exactly once.
        scheduler
            .run_named("AutoCare", anchor() - ChronoDuration::hours(3))
            .unwrap();
        scheduler
            .run_named("AutoSweep", anchor() - ChronoDuration::hours(3))
            .unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        let mut restarted = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        restarted.add_job(counting_job(
            "AutoCare",
            Schedule::every(60),
            counter.clone(),
        ));
        restarted.add_job(Box::new(FnJob::new(
            "AutoSweep",
            Schedule::every(60),
            |_ctx| Err(AscError::Other("simulated sweep failure".into())),
        )));
        let reports = restarted.tick(anchor()).unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(counter.load(Ordering::SeqCst), 2);

        let care = reports.iter().find(|r| r.key == "AutoCare").unwrap();
        assert!(care.success);
        assert_eq!(care.trigger, TriggerKind::CatchUp);
        let sweep = reports.iter().find(|r| r.key == "AutoSweep").unwrap();
        assert!(!sweep.success);
        assert!(sweep.error.as_deref().unwrap().contains("simulated sweep"));
        assert_eq!(
            restarted.state().jobs["AutoSweep"].last_status,
            JobStatus::Failed
        );
        assert!(restarted
            .due_jobs(anchor() + ChronoDuration::seconds(30))
            .is_empty());
    }

    #[test]
    fn unknown_jobs_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mut scheduler = Scheduler::from_data_dir(dir.path(), anchor()).unwrap();
        assert!(scheduler.run_named("missing", anchor()).is_err());
        assert!(scheduler.next_due("missing").is_none());
        assert!(scheduler.tick(anchor()).unwrap().is_empty());
    }
}
