//! The whole loop.

use std::convert::Infallible;
use std::time::{Duration as StdDuration, Instant};

use super::{Meter, Push, VenError, VenRuntime};
use crate::core::Segment;
use crate::pace::{Backoff, Spread, pause};

/// How often the `ven` object, its resources and the clock are looked at again.
const REGISTRATION_LASTS: StdDuration = StdDuration::from_secs(60 * 60);

/// The longest the schedule goes unlooked at, so that a clock set forward is noticed.
const LONGEST_LOOK_AWAY: StdDuration = StdDuration::from_secs(60);

impl<M: Meter> VenRuntime<M> {
    /// Register, follow the schedule and file reports, until told to stop by dropping this future.
    ///
    /// `on_change` is called with everything in force, at most one segment per programme: once when
    /// the schedule is first known and again whenever that changes. An empty slice means nothing is
    /// in force. It is called on time even while the VTN is slow or away, so it must not block.
    ///
    /// An outage is waited out, with the held schedule in force. It never returns `Ok`.
    ///
    /// # Errors
    ///
    /// Only before the VTN has accepted this VEN for the first time, and only for something a
    /// person has to put right: a wrong URL, a refused credential, a missing grant. Later refusals
    /// are logged and tried again, because a load that is following a schedule should go on
    /// following it.
    pub async fn run(&self, on_change: impl FnMut(&[Segment]) + Send) -> Result<(), VenError> {
        tokio::select! {
            stopped = self.keep_current() => stopped.map(|never| match never {}),
            never = self.announce(on_change) => match never {},
        }
    }

    /// Tell the caller of every change, when it happens.
    async fn announce(&self, mut on_change: impl FnMut(&[Segment]) + Send) -> Infallible {
        let mut told: Option<Vec<Segment>> = None;
        loop {
            let now = self.clock.now();
            self.refresh_timelines(now);
            if self.read().informed {
                let in_force = self.active_segments(now);
                if !told.as_ref().is_some_and(|told| same(told, &in_force)) {
                    on_change(&in_force);
                    told = Some(in_force);
                }
            }
            // To the nanosecond: whole seconds would either spin or act late.
            let wait = self
                .next_change(now)
                .and_then(|t| u64::try_from(t.as_nanosecond() - now.as_nanosecond()).ok())
                .map_or(LONGEST_LOOK_AWAY, |nanos| {
                    StdDuration::from_nanos(nanos).min(LONGEST_LOOK_AWAY)
                });
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.rescheduled.notified() => {}
            }
        }
    }

    /// Poll, file and stay connected.
    async fn keep_current(&self) -> Result<Infallible, VenError> {
        let seed = self.config.randomization_seed;
        let mut spread = Spread::new(seed);
        let longest = self.config.poll_interval.max(StdDuration::from_secs(60));
        let mut backoff = Backoff::new(StdDuration::from_secs(1), longest, seed);
        let mut push = Connections::default();
        let mut enrolment = Enrolment::default();
        loop {
            match self.cycle(&mut enrolment, &mut push).await {
                Ok(()) => {
                    backoff.reset();
                    let poll = self.config.poll_interval;
                    tokio::select! {
                        () = tokio::time::sleep(poll + spread.up_to(poll / 10)) => {}
                        () = self.wake.notified() => {
                            tokio::time::sleep(spread.up_to(self.config.push_spread)).await;
                        }
                    }
                }
                Err(e) if !enrolment.accepted && !e.is_temporary() => return Err(e),
                Err(e) => {
                    // It may come back as another VTN, with another broker, or without what it held.
                    enrolment.checked = None;
                    push = Connections::default();
                    let asked = match &e {
                        VenError::Client(e) => e.retry_after(),
                        _ => None,
                    };
                    let wait = backoff.next().max(pause(asked));
                    if e.is_temporary() {
                        tracing::warn!(error = %e, ?wait, "cannot reach the VTN; keeping the schedule held");
                    } else {
                        tracing::error!(error = %e, ?wait, "the VTN refuses this VEN; keeping the schedule held");
                    }
                    // Not cut short by a push: the VTN is in trouble, or asked for the time.
                    tokio::time::sleep(wait).await;
                }
            }
        }
    }

    async fn cycle(
        &self,
        enrolment: &mut Enrolment,
        push: &mut Connections,
    ) -> Result<(), VenError> {
        let checked = enrolment.checked;
        if checked.is_none_or(|at| at.elapsed() >= REGISTRATION_LASTS) {
            match self.check_clock().await {
                // Once it is following a schedule, being late with it beats not hearing of changes.
                Err(e @ VenError::ClockSkew { .. }) if enrolment.accepted => {
                    tracing::error!(error = %e, "this VEN acts at the wrong time");
                }
                skew => {
                    skew?;
                }
            }
            self.enrol().await?;
            enrolment.checked = Some(Instant::now());
        }
        self.sync().await?;
        enrolment.accepted = true;
        // Before filing, so that no report is offered to a broker this VTN no longer uses.
        push.connect(self).await;
        for (due, error) in self.submit_due_reports().await.failed {
            if error.concerns_every_request() {
                return Err(error);
            }
            tracing::warn!(event = %due.event_id, measures = due.payload_type.as_str(), %error,
                "a report was not filed; it stays due");
        }
        Ok(())
    }
}

/// What `run` knows of this VEN's standing at the VTN.
#[derive(Default)]
struct Enrolment {
    /// The VTN has answered everything once, so its later refusals are waited out.
    accepted: bool,
    /// When the VTN last had this VEN and its resources.
    checked: Option<Instant>,
}

/// Whether two answers to "what is in force" ask for the same thing. The start is left out: it
/// moves when an event that had cut into the segment ages out.
fn same(a: &[Segment], b: &[Segment]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a.end == b.end && a.payloads == b.payloads)
}

/// The push and upload connections `run` holds, made once the VTN has been reached.
#[derive(Default)]
struct Connections {
    /// The [`Inner::standing`](super::Inner) they belong to: topics are named after the `ven`
    /// object, and a VTN that lost the one has lost the subscription too.
    of: Option<u64>,
    /// What was asked for is connected, or the VTN does not offer it.
    settled: bool,
    #[cfg(feature = "mqtt")]
    mqtt: Option<super::MqttPush>,
    #[cfg(feature = "websocket")]
    websocket: Option<super::WebSocketPush>,
}

impl Connections {
    /// Never an error: without push the VEN polls, and without an upload it files over REST.
    async fn connect<M: Meter>(&mut self, ven: &VenRuntime<M>) {
        let standing = Some(ven.read().standing);
        if self.of != standing {
            *self = Self {
                of: standing,
                ..Self::default()
            };
        }
        if self.settled {
            return;
        }
        match self.try_connect(ven).await {
            Ok(()) => self.settled = true,
            Err(e) => tracing::warn!(error = %e, "no push yet; polling, and trying again"),
        }
    }

    async fn try_connect<M: Meter>(&mut self, ven: &VenRuntime<M>) -> Result<(), VenError> {
        match ven.config.push {
            Push::Off => {}
            #[cfg(feature = "mqtt")]
            Push::Mqtt => {
                if self.mqtt.is_none() {
                    self.mqtt = super::MqttPush::connect(ven, Default::default()).await?;
                }
            }
            #[cfg(feature = "websocket")]
            Push::WebSocket => {
                if self.websocket.is_none() {
                    self.websocket = super::WebSocketPush::connect(ven).await?;
                }
            }
        }
        #[cfg(feature = "mqtt")]
        if ven.config.reports_over_mqtt {
            // `None` too: the VTN may have stopped taking uploads.
            let upload = super::MqttUpload::connect(ven).await?;
            ven.write().uploader = upload.map(std::sync::Arc::new);
        }
        #[cfg(not(any(feature = "mqtt", feature = "websocket")))]
        let _ = ven;
        Ok(())
    }
}
