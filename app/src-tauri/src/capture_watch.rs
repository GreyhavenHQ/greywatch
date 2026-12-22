//! When the network capture stops and when it runs again: the changes the
//! Linux tray tells the user about (tray.rs). macOS (the host app) has
//! the same two notifications.

use std::time::Duration;

/// A notification for the user.
#[derive(Debug, PartialEq)]
pub struct Notice {
    pub title: &'static str,
    pub body: String,
    /// The notification has a button that restarts the service.
    pub restart: bool,
}

/// One read of the service's status.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Read<'a> {
    /// The capture runs.
    On,
    /// It does not, with the service's reason.
    Off(&'a str),
    /// It starts (the service just started): no news.
    Starting,
    /// The service gave no answer.
    NoAnswer,
}

/// The time that the capture must be off before the user is told. A restart
/// of the service (an upgrade) stops the capture and gives no answer for a
/// time: that is not news. The service has 20 s to stop
/// (greywatchd.service, TimeoutStopSec), then it starts.
pub const OFF_FOR: Duration = Duration::from_secs(40);

#[derive(Default)]
pub struct CaptureWatch {
    /// The capture ran at one read at least: only then is a service with no
    /// answer a change (the app can start before the service).
    seen_on: bool,
    /// The user was told that the capture is off.
    told_off: bool,
    /// The user asked for a restart: the result is news, good or bad.
    restart_asked: bool,
    /// The time of the first read that said "off", since the last one that
    /// said "on". A read that says "starting" does not end it: a service
    /// that fails at each start is off.
    off_since: Option<Duration>,
    /// "On again" notices given (restart_mark).
    on_notices: u32,
}

impl CaptureWatch {
    /// Returns what to tell the user after one read, if anything: one
    /// notice when the capture is off, one when it is back. `now` is the
    /// time of the read on a clock that only goes forward.
    pub fn step(&mut self, read: Read, now: Duration) -> Option<Notice> {
        let body = match read {
            Read::On => {
                self.off_since = None;
                self.seen_on = true;
                if !self.told_off && !self.restart_asked {
                    return None;
                }
                self.told_off = false;
                self.restart_asked = false;
                self.on_notices += 1;
                return Some(Notice {
                    title: "Greywatch network monitoring is on again",
                    body: "Network capture runs again.".into(),
                    restart: false,
                });
            }
            Read::Starting => return None,
            Read::Off("") => "Network capture does not run.".to_string(),
            Read::Off(reason) => format!("Not recording: {reason}."),
            Read::NoAnswer if self.seen_on => "The Greywatch service does not answer.".to_string(),
            Read::NoAnswer => return None,
        };
        let since = *self.off_since.get_or_insert(now);
        if self.told_off || now.saturating_sub(since) < OFF_FOR {
            return None;
        }
        self.told_off = true;
        self.restart_asked = false;
        Some(Notice {
            title: "Greywatch network monitoring is off",
            body,
            restart: true,
        })
    }

    /// Taken before a restart of the service starts, for restart_asked.
    pub fn restart_mark(&self) -> u32 {
        self.on_notices
    }

    /// A restart that the user asked for (the notification's button) ran. A
    /// capture that is still off after it is told again, and one that runs
    /// is told too: but not a second time, if a read during the restart
    /// (mark: restart_mark from before it) already told that it runs.
    pub fn restart_asked(&mut self, mark: u32) {
        if mark != self.on_notices {
            return;
        }
        self.told_off = false;
        self.off_since = None;
        self.restart_asked = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{CaptureWatch, Notice, Read, OFF_FOR};
    use std::time::Duration;

    /// The tray reads each 10 s.
    const EVERY: Duration = Duration::from_secs(10);
    /// Reads that say "off" until the notice: the first, then OFF_FOR.
    const READS: u32 = (OFF_FOR.as_secs() / EVERY.as_secs()) as u32 + 1;

    /// A watch with a clock that goes forward by EVERY at each read.
    #[derive(Default)]
    struct Clocked {
        w: CaptureWatch,
        now: Duration,
    }

    impl Clocked {
        fn step(&mut self, read: Read) -> Option<Notice> {
            self.now += EVERY;
            self.w.step(read, self.now)
        }
        fn restart_asked(&mut self) {
            let mark = self.w.restart_mark();
            self.w.restart_asked(mark);
        }
    }

    const FAILED: Read = Read::Off("network capture failed: no nftables");

    /// The same read until the watch gives a notice; the notice and the
    /// number of reads it took.
    fn until_notice(w: &mut Clocked, read: Read) -> (Notice, u32) {
        for n in 1..=READS {
            if let Some(notice) = w.step(read) {
                return (notice, n);
            }
        }
        panic!("no notice after {READS} reads");
    }

    #[test]
    fn a_capture_that_runs_gives_no_notice() {
        let mut w = Clocked::default();
        for _ in 0..10 {
            assert_eq!(w.step(Read::On), None);
        }
    }

    #[test]
    fn off_and_on_again_give_one_notice_each() {
        let mut w = Clocked::default();
        assert_eq!(w.step(Read::On), None);
        let (off, reads) = until_notice(&mut w, FAILED);
        assert_eq!(reads, READS);
        assert_eq!(off.title, "Greywatch network monitoring is off");
        assert!(off.restart);
        assert_eq!(
            off.body,
            "Not recording: network capture failed: no nftables."
        );
        for _ in 0..10 {
            assert_eq!(w.step(FAILED), None);
        }
        let on = w.step(Read::On).unwrap();
        assert_eq!(on.title, "Greywatch network monitoring is on again");
        assert!(!on.restart);
        assert_eq!(w.step(Read::On), None);
    }

    /// Off from the first read (the capture failed before the user logged in).
    #[test]
    fn off_at_the_start_is_told() {
        let mut w = Clocked::default();
        let (off, _) = until_notice(&mut w, Read::Off(""));
        assert_eq!(off.body, "Network capture does not run.");
    }

    /// The app can start before the service: no notice, however long.
    #[test]
    fn a_service_that_never_answered_gives_no_notice() {
        let mut w = Clocked::default();
        for _ in 0..10 {
            assert_eq!(w.step(Read::NoAnswer), None);
        }
        assert_eq!(w.step(Read::On), None); // and no "on again"
    }

    /// A restart of the service: the capture stops, the service gives no
    /// answer, it starts, then all runs again. No notice at all.
    #[test]
    fn a_restart_of_the_service_gives_no_notice() {
        let mut w = Clocked::default();
        assert_eq!(w.step(Read::On), None);
        assert_eq!(w.step(Read::Off("network capture stopped")), None);
        for _ in 0..READS - 2 {
            assert_eq!(w.step(Read::NoAnswer), None);
        }
        for _ in 0..10 {
            assert_eq!(w.step(Read::Starting), None);
        }
        assert_eq!(w.step(Read::On), None);
    }

    /// A capture that starts is not "on again": the user was told "off",
    /// the service starts again, and the capture fails again.
    #[test]
    fn starting_is_not_on_again() {
        let mut w = Clocked::default();
        w.step(Read::On);
        until_notice(&mut w, FAILED);
        for _ in 0..10 {
            assert_eq!(w.step(Read::Starting), None);
        }
        assert_eq!(w.step(FAILED), None); // still off: told already
        assert!(w.step(Read::On).is_some());
    }

    #[test]
    fn a_service_that_stops_is_off() {
        let mut w = Clocked::default();
        w.step(Read::On);
        let (off, _) = until_notice(&mut w, Read::NoAnswer);
        assert_eq!(off.body, "The Greywatch service does not answer.");
        assert_eq!(w.step(Read::NoAnswer), None);
        // It answers again, the capture still off: no second notice.
        assert_eq!(w.step(Read::Off("network capture stopped")), None);
        assert!(w.step(Read::On).is_some());
    }

    /// The user clicked "Restart Greywatch" and the capture stays off: the
    /// user is told again, after the same time.
    #[test]
    fn a_restart_that_does_not_help_is_told() {
        let mut w = Clocked::default();
        w.step(Read::On);
        until_notice(&mut w, FAILED);
        w.restart_asked();
        assert_eq!(w.step(Read::NoAnswer), None);
        assert_eq!(w.step(Read::Starting), None);
        let (off, reads) = until_notice(&mut w, FAILED);
        assert_eq!(reads, READS - 2); // the time runs from the read with no answer
        assert_eq!(off.title, "Greywatch network monitoring is off");
        assert_eq!(w.step(FAILED), None);
    }

    /// The user clicked "Restart Greywatch" and the capture runs: told.
    #[test]
    fn a_restart_that_helps_is_told() {
        let mut w = Clocked::default();
        w.step(Read::On);
        until_notice(&mut w, FAILED);
        w.restart_asked();
        assert_eq!(w.step(Read::Starting), None);
        let on = w.step(Read::On).unwrap();
        assert_eq!(on.title, "Greywatch network monitoring is on again");
        assert_eq!(w.step(Read::On), None);
    }

    /// A read during the restart already told that the capture runs: the
    /// end of the restart gives no second notice.
    #[test]
    fn a_restart_is_told_one_time() {
        let mut w = Clocked::default();
        w.step(Read::On);
        until_notice(&mut w, FAILED);
        let mark = w.w.restart_mark();
        assert!(w.step(Read::On).is_some());
        w.w.restart_asked(mark);
        assert_eq!(w.step(Read::On), None);
    }

    /// A service that fails at each start (no answer, starting, no answer)
    /// is off: the reads that say "starting" do not end the time.
    #[test]
    fn a_service_that_fails_at_each_start_is_off() {
        let mut w = Clocked::default();
        w.step(Read::On);
        let mut told = false;
        for _ in 0..READS {
            told |= w.step(Read::NoAnswer).is_some();
            assert_eq!(w.step(Read::Starting), None);
        }
        assert!(told);
    }

    /// Reads that come faster than the tray's interval do not make the
    /// notice come sooner.
    #[test]
    fn many_reads_in_a_short_time_give_no_notice() {
        let mut w = CaptureWatch::default();
        let t = Duration::from_secs(100);
        assert_eq!(w.step(Read::On, t), None);
        for ms in 0..50 {
            assert_eq!(w.step(FAILED, t + Duration::from_millis(ms * 100)), None);
        }
        assert!(w.step(FAILED, t + OFF_FOR).is_some());
    }
}
