//! What a running scan is doing, readable from any thread while it runs, and
//! still readable after it has stopped making progress, which is when it is
//! needed most. Pass an [`Activity`] to [`crate::run_with_activity`] or
//! [`crate::Scanner::with_activity`] and call [`Activity::snapshot`] whenever
//! you like: it takes a lock for a few microseconds and copies at most
//! [`SNAPSHOT_OPERATIONS`] operations.

use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

/// How many in-flight operations a snapshot lists, oldest first.
pub const SNAPSHOT_OPERATIONS: usize = 20;

/// A scan's live state. Cheap to update; see the module documentation.
#[derive(Debug, Default)]
pub struct Activity {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    phase: Doing,
    coordinator: Doing,
    queued: Queued,
    next_id: u64,
    // Ids only grow, so iteration order is oldest first.
    operations: BTreeMap<u64, Operation>,
}

#[derive(Debug)]
struct Doing {
    what: Cow<'static, str>,
    since: Instant,
}

impl Doing {
    fn new(what: Cow<'static, str>) -> Self {
        Self {
            what,
            since: Instant::now(),
        }
    }
}

impl Default for Doing {
    fn default() -> Self {
        Self::new(Cow::Borrowed("starting"))
    }
}

#[derive(Debug)]
struct Operation {
    label: String,
    started: Instant,
    step: Doing,
}

/// Work waiting in the scanner's queues.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub hosts: u64,
    pub shares: u64,
    pub directories: u64,
    pub files: u64,
}

/// One operation in flight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationSnapshot {
    /// What it is, as scan issues name it, such as `list \\host\share\dir`.
    pub operation: String,
    /// Where it is, such as `connecting` or `waiting for the server`.
    pub step: String,
    /// Seconds since it started.
    pub secs: u64,
    /// Seconds since it reached `step`.
    pub step_secs: u64,
}

/// A copy of a scan's live state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySnapshot {
    /// Such as `discovering computers`, `scanning` or `finished`.
    pub phase: String,
    pub phase_secs: u64,
    /// What the scan's coordinator, which starts operations and takes their
    /// results, is doing. `waiting for operations` is its normal state; any
    /// other state held for long is where a scan is stuck.
    pub coordinator: String,
    pub coordinator_secs: u64,
    pub queued: Queued,
    /// Operations in flight.
    pub in_flight: u64,
    /// The oldest of them, oldest first: at most [`SNAPSHOT_OPERATIONS`].
    pub oldest: Vec<OperationSnapshot>,
}

impl Activity {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn snapshot(&self) -> ActivitySnapshot {
        let now = Instant::now();
        let secs = |since: Instant| now.saturating_duration_since(since).as_secs();
        let state = self.lock();
        ActivitySnapshot {
            phase: state.phase.what.to_string(),
            phase_secs: secs(state.phase.since),
            coordinator: state.coordinator.what.to_string(),
            coordinator_secs: secs(state.coordinator.since),
            queued: state.queued,
            in_flight: state.operations.len() as u64,
            oldest: state
                .operations
                .values()
                .take(SNAPSHOT_OPERATIONS)
                .map(|operation| OperationSnapshot {
                    operation: operation.label.clone(),
                    step: operation.step.what.to_string(),
                    secs: secs(operation.started),
                    step_secs: secs(operation.step.since),
                })
                .collect(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn phase(&self, what: &'static str) {
        self.lock().phase = Doing::new(Cow::Borrowed(what));
    }

    /// A state the coordinator is already in keeps the time it entered it.
    pub(crate) fn coordinator(&self, what: impl Into<Cow<'static, str>>) {
        let what = what.into();
        let mut state = self.lock();
        if state.coordinator.what != what {
            state.coordinator = Doing::new(what);
        }
    }

    pub(crate) fn queued(&self, queued: Queued) {
        self.lock().queued = queued;
    }

    /// Track an operation until the returned guard drops, and let [`step`]
    /// calls made while `future` runs record where it is.
    pub(crate) async fn track<T>(
        self: &Arc<Self>,
        label: String,
        future: impl Future<Output = T>,
    ) -> T {
        let id = {
            let mut state = self.lock();
            state.next_id += 1;
            let id = state.next_id;
            state.operations.insert(
                id,
                Operation {
                    label,
                    started: Instant::now(),
                    step: Doing::new(Cow::Borrowed("starting")),
                },
            );
            id
        };
        let _tracked = Tracked {
            activity: self.clone(),
            id,
        };
        CURRENT.scope((self.clone(), id), future).await
    }

    fn step(&self, id: u64, what: &'static str) {
        if let Some(operation) = self.lock().operations.get_mut(&id)
            && operation.step.what != what
        {
            operation.step = Doing::new(Cow::Borrowed(what));
        }
    }
}

/// Removes an operation however its future ends: finished, timed out, or
/// dropped when the scan stops.
struct Tracked {
    activity: Arc<Activity>,
    id: u64,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.activity.lock().operations.remove(&self.id);
    }
}

tokio::task_local! {
    static CURRENT: (Arc<Activity>, u64);
}

/// Record where the current operation is. Outside a tracked operation, such
/// as in a backend used on its own, it does nothing.
pub(crate) fn step(what: &'static str) {
    let _ = CURRENT.try_with(|(activity, id)| activity.step(*id, what));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn operations_are_listed_oldest_first_with_their_step_until_they_end() {
        let activity = Activity::new();
        let (first_started, release_first) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        let first = {
            let (activity, started, release) = (
                activity.clone(),
                first_started.clone(),
                release_first.clone(),
            );
            tokio::spawn(async move {
                activity
                    .track("list \\\\one\\share".into(), async {
                        step("connecting");
                        started.notify_one();
                        release.notified().await;
                    })
                    .await;
            })
        };
        first_started.notified().await;
        let second = activity.track("enumerate shares on two".into(), async {
            let snapshot = activity.snapshot();
            assert_eq!(snapshot.in_flight, 2);
            let listed: Vec<_> = snapshot
                .oldest
                .iter()
                .map(|o| (o.operation.as_str(), o.step.as_str()))
                .collect();
            assert_eq!(
                listed,
                [
                    ("list \\\\one\\share", "connecting"),
                    ("enumerate shares on two", "starting")
                ]
            );
        });
        second.await;
        release_first.notify_one();
        first.await.unwrap();
        assert_eq!(activity.snapshot().in_flight, 0);
    }

    #[tokio::test]
    async fn a_dropped_operation_is_no_longer_listed() {
        let activity = Activity::new();
        let tracked = activity.track(
            "read \\\\host\\share\\file".into(),
            std::future::pending::<()>(),
        );
        let _ = tokio::time::timeout(std::time::Duration::from_millis(10), tracked).await;
        assert_eq!(activity.snapshot().in_flight, 0);
    }

    #[test]
    fn the_coordinator_keeps_the_time_it_entered_a_state() {
        let activity = Activity::default();
        activity.coordinator("waiting for operations");
        let entered = activity.lock().coordinator.since;
        activity.coordinator("waiting for operations");
        assert_eq!(activity.lock().coordinator.since, entered);
        activity.coordinator(format!("releasing {}", "host"));
        assert_eq!(activity.snapshot().coordinator, "releasing host");
    }

    #[test]
    fn a_step_outside_an_operation_does_nothing() {
        step("connecting");
    }
}
