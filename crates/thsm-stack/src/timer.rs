//! The engine's timers: one slot per purpose, each either off or set to a deadline in
//! milliseconds. The owner asks for the earliest deadline and calls back then; nothing ticks.

/// What a timer is for. Per-entry deadlines (children, cache entries, CoAP transactions) are
/// kept in their tables; one timer per table fires at the earliest of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum TimerId {
    /// A Spinel request or a transmission did not get its answer in time.
    RadioResponse = 0,
    /// The radio's start-up or recovery sequence waits (after a reset).
    RadioRecovery,
    /// The MLE attach state machine (parent request rounds, child ID request).
    Attach,
    /// The trickle timer of MLE advertisements.
    Advertisement,
    /// Delayed MLE messages (responses to multicast requests, retransmissions).
    MleDelayed,
    /// Children's timeouts and supervision.
    Children,
    /// Router neighbours' ages, router ID reuse, the leader's network ID timeout.
    Routers,
    /// The child's keep-alive to its parent (Child Update Request), and parent link loss.
    KeepAlive,
    /// Router selection: a REED's upgrade or a router's downgrade decision.
    RouterSelection,
    /// Reassembly of fragmented datagrams and other mesh forwarder housekeeping.
    Mesh,
    /// Address queries waiting for answers, and cache entries.
    AddressResolver,
    /// CoAP transactions waiting for responses or retransmission.
    Coap,
    /// Network data: context reuse, server data registration delay, leader timeouts.
    NetworkData,
    /// The pending dataset's delay timer, and the key rotation.
    Dataset,
    /// Key rotation: the next key sequence switch.
    KeyRotation,
    /// The border routing manager: router advertisements, prefix lifetimes.
    BorderRouting,
    /// The commissioner and joiner sessions, the border agent.
    MeshCop,
    /// Writing the settings again after a failure.
    Persist,
    /// Energy scans and other diagnostics waiting for answers.
    Diagnostics,
}

const COUNT: usize = TimerId::Diagnostics as usize + 1;

#[derive(Clone, Debug, Default)]
pub struct Timers {
    slots: [Option<u64>; COUNT],
}

impl Timers {
    pub fn set(&mut self, id: TimerId, at: u64) {
        self.slots[id as usize] = Some(at);
    }

    /// Sets the timer only when it is off or due later.
    pub fn set_earlier(&mut self, id: TimerId, at: u64) {
        let s = &mut self.slots[id as usize];
        if s.is_none_or(|t| at < t) {
            *s = Some(at);
        }
    }

    pub fn stop(&mut self, id: TimerId) {
        self.slots[id as usize] = None;
    }

    pub fn get(&self, id: TimerId) -> Option<u64> {
        self.slots[id as usize]
    }

    pub fn is_running(&self, id: TimerId) -> bool {
        self.slots[id as usize].is_some()
    }

    pub fn next(&self) -> Option<u64> {
        self.slots.iter().flatten().copied().min()
    }

    /// The timers due at `now`, cleared; the caller handles each.
    pub fn take_expired(&mut self, now: u64) -> Vec<TimerId> {
        let mut out = Vec::new();
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.is_some_and(|t| t <= now) {
                *s = None;
                if let Some(id) = id_from(i) {
                    out.push(id);
                }
            }
        }
        out
    }
}

fn id_from(i: usize) -> Option<TimerId> {
    use TimerId::*;
    const ALL: [TimerId; COUNT] = [
        RadioResponse,
        RadioRecovery,
        Attach,
        Advertisement,
        MleDelayed,
        Children,
        Routers,
        KeepAlive,
        RouterSelection,
        Mesh,
        AddressResolver,
        Coap,
        NetworkData,
        Dataset,
        KeyRotation,
        BorderRouting,
        MeshCop,
        Persist,
        Diagnostics,
    ];
    ALL.get(i).copied()
}

/// The Trickle algorithm (RFC 6206) as MLE advertisements use it.
#[derive(Clone, Debug, Default)]
pub struct Trickle {
    pub i_min: u64,
    pub i_max: u64,
    interval: u64,
    /// When the current interval ends.
    interval_end: u64,
    /// When to transmit within the interval, if not yet done.
    fire_at: Option<u64>,
}

impl Trickle {
    pub fn start(&mut self, now: u64, i_min: u64, i_max: u64, rnd: u64) {
        self.i_min = i_min;
        self.i_max = i_max.max(i_min);
        self.interval = i_min;
        self.begin(now, rnd);
    }

    fn begin(&mut self, now: u64, rnd: u64) {
        let half = self.interval / 2;
        self.interval_end = now + self.interval;
        self.fire_at = Some(now + half + rnd % (half.max(1)));
    }

    /// Back to the shortest interval (an inconsistency was heard).
    pub fn reset(&mut self, now: u64, rnd: u64) {
        if self.interval == self.i_min && self.fire_at.is_some() {
            return;
        }
        self.interval = self.i_min;
        self.begin(now, rnd);
    }

    /// The next time it wants to be called.
    pub fn deadline(&self) -> u64 {
        self.fire_at.unwrap_or(self.interval_end)
    }

    /// Called at the deadline: true when it is time to transmit.
    pub fn fire(&mut self, now: u64, rnd: u64) -> bool {
        if let Some(t) = self.fire_at
            && now >= t
        {
            self.fire_at = None;
            return true;
        }
        if now >= self.interval_end {
            self.interval = (self.interval * 2).min(self.i_max);
            self.begin(now, rnd);
        }
        false
    }

    pub fn is_running(&self) -> bool {
        self.interval > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timers_fire_in_order() {
        let mut t = Timers::default();
        t.set(TimerId::Mesh, 50);
        t.set(TimerId::Coap, 20);
        t.set_earlier(TimerId::Coap, 30);
        assert_eq!(t.next(), Some(20));
        assert_eq!(t.take_expired(25), vec![TimerId::Coap]);
        assert_eq!(t.next(), Some(50));
    }

    #[test]
    fn trickle_doubles() {
        let mut tr = Trickle::default();
        tr.start(0, 1000, 32000, 0);
        let mut now = 0;
        let mut sends = 0;
        for _ in 0..40 {
            now = tr.deadline();
            if tr.fire(now, 7) {
                sends += 1;
            }
        }
        assert!(sends >= 5);
        assert!(now > 32_000);
    }
}
