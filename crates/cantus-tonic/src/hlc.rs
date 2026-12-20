//! Bounded-drift Hybrid Logical Clock (HLC) for deterministic offline-first CRDT ordering.

use crate::error::TonicError;
use crate::id::DeviceId;

/// Default maximum permitted forward clock skew (5 minutes in milliseconds).
pub const DEFAULT_MAX_DRIFT_MS: u64 = 5 * 60 * 1000;

/// Maximum logical counter value adopted from a remote peer in [`Hlc::receive`], and the highest
/// logical counter a local clock ever holds or emits.
///
/// Prevents a malicious peer from sending `logical = u32::MAX - 1` at `now_ms + max_drift_ms`
/// to exhaust the local logical counter and block local writes until wall time catches up.
/// [`Hlc::tick`] and [`Hlc::receive`] carry into `physical_ms` instead of counting past this
/// value, so a timestamp produced by this clock is never refused by a peer for its counter.
pub const MAX_REMOTE_LOGICAL_COUNTER: u32 = 1 << 20;

/// Canonical encoded length of an `Hlc` in bytes (`8 + 4 + 16 = 28`).
pub const HLC_ENCODED_LEN: usize = 28;

/// Hybrid Logical Clock providing a strict total order across offline devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc {
    /// Physical time component in Unix epoch milliseconds.
    pub physical_ms: u64,
    /// Monotonic logical tie-breaker counter within the same millisecond.
    pub logical: u32,
    /// Originating device identifier for deterministic tie-breaking.
    pub device_id: DeviceId,
}

impl Hlc {
    /// Creates a new `Hlc` initialized at `physical_ms` with `logical = 0`.
    pub const fn new(physical_ms: u64, device_id: DeviceId) -> Self {
        Self {
            physical_ms,
            logical: 0,
            device_id,
        }
    }

    /// Advances the local clock for a newly generated local operation.
    ///
    /// The logical counter never passes [`MAX_REMOTE_LOGICAL_COUNTER`]: the next tick carries
    /// into `physical_ms` (one millisecond ahead, counter reset) so every returned timestamp
    /// stays within the counter range peers accept.
    pub fn tick(&mut self, now_ms: u64) -> Result<Self, TonicError> {
        if now_ms > self.physical_ms {
            self.physical_ms = now_ms;
            self.logical = 0;
        } else {
            (self.physical_ms, self.logical) = bump(self.physical_ms, self.logical)?;
        }
        Ok(*self)
    }

    /// Merges a remote `Hlc` timestamp into this local clock while enforcing a forward drift bound.
    ///
    /// A remote timestamp is refused (leaving this clock unmodified) when adopting it would move
    /// this clock past `now_ms + max_drift_ms`, so merging never pushes local timestamps outside
    /// the window peers accept.
    pub fn receive(
        &mut self,
        remote: Self,
        now_ms: u64,
        max_drift_ms: u64,
    ) -> Result<Self, TonicError> {
        let drift_limit = now_ms.saturating_add(max_drift_ms);
        if remote.physical_ms > drift_limit {
            return Err(TonicError::ClockDriftExceeded {
                remote_ms: remote.physical_ms,
                local_ms: now_ms,
                max_drift_ms,
            });
        }
        let max_phys = self.physical_ms.max(remote.physical_ms).max(now_ms);
        // The remote counter only matters when it has to be adopted (the remote is at the
        // latest physical time); a counter above the cap is refused there and nowhere else, so
        // such a timestamp is accepted once local time has moved past it.
        if max_phys == remote.physical_ms && remote.logical > MAX_REMOTE_LOGICAL_COUNTER {
            return Err(TonicError::ClockOverflow);
        }
        let (physical_ms, logical) =
            if max_phys == self.physical_ms && max_phys == remote.physical_ms {
                bump(max_phys, self.logical.max(remote.logical))?
            } else if max_phys == self.physical_ms {
                bump(max_phys, self.logical)?
            } else if max_phys == remote.physical_ms {
                bump(max_phys, remote.logical)?
            } else {
                (now_ms, 0)
            };
        if physical_ms > remote.physical_ms
            && physical_ms > self.physical_ms
            && physical_ms > drift_limit
        {
            return Err(TonicError::ClockDriftExceeded {
                remote_ms: physical_ms,
                local_ms: now_ms,
                max_drift_ms,
            });
        }
        self.physical_ms = physical_ms;
        self.logical = logical;
        Ok(*self)
    }

    /// Serializes this `Hlc` into its canonical 28-byte big-endian representation.
    pub fn to_bytes(&self) -> [u8; HLC_ENCODED_LEN] {
        let mut out = [0u8; HLC_ENCODED_LEN];
        out[0..8].copy_from_slice(&self.physical_ms.to_be_bytes());
        out[8..12].copy_from_slice(&self.logical.to_be_bytes());
        out[12..28].copy_from_slice(self.device_id.as_bytes());
        out
    }

    /// Parses an `Hlc` from its canonical 28-byte big-endian representation.
    pub fn from_bytes(bytes: &[u8; HLC_ENCODED_LEN]) -> Self {
        let mut phys = [0u8; 8];
        phys.copy_from_slice(&bytes[0..8]);
        let mut logical = [0u8; 4];
        logical.copy_from_slice(&bytes[8..12]);
        let mut dev = [0u8; 16];
        dev.copy_from_slice(&bytes[12..28]);
        Self {
            physical_ms: u64::from_be_bytes(phys),
            logical: u32::from_be_bytes(logical),
            device_id: DeviceId::from_bytes(dev),
        }
    }
}

/// Returns the successor of `(physical_ms, logical)`, carrying into `physical_ms` instead of
/// letting the counter pass [`MAX_REMOTE_LOGICAL_COUNTER`].
fn bump(physical_ms: u64, logical: u32) -> Result<(u64, u32), TonicError> {
    if logical < MAX_REMOTE_LOGICAL_COUNTER {
        Ok((physical_ms, logical + 1))
    } else {
        let next_ms = physical_ms
            .checked_add(1)
            .ok_or(TonicError::ClockOverflow)?;
        Ok((next_ms, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_tick_even_when_wall_clock_moves_backward() -> Result<(), TonicError> {
        let dev = DeviceId::from_bytes([1u8; 16]);
        let mut clock = Hlc::new(1_000, dev);
        let t1 = clock.tick(1_000)?;
        let t2 = clock.tick(900)?;
        let t3 = clock.tick(1_500)?;
        assert!(t1 < t2);
        assert!(t2 < t3);
        assert_eq!(t2.physical_ms, 1_000);
        assert_eq!(t2.logical, 2);
        assert_eq!(t3.physical_ms, 1_500);
        assert_eq!(t3.logical, 0);
        Ok(())
    }

    #[test]
    fn rejects_excessive_future_drift() {
        let dev_a = DeviceId::from_bytes([1u8; 16]);
        let dev_b = DeviceId::from_bytes([2u8; 16]);
        let mut local = Hlc::new(10_000, dev_a);
        let remote = Hlc::new(10_000 + DEFAULT_MAX_DRIFT_MS + 1, dev_b);
        assert!(matches!(
            local.receive(remote, 10_000, DEFAULT_MAX_DRIFT_MS),
            Err(TonicError::ClockDriftExceeded { .. })
        ));
    }

    #[test]
    fn canonical_bytes_roundtrip() {
        let dev = DeviceId::from_bytes([0x42; 16]);
        let hlc = Hlc {
            physical_ms: 1_765_800_000_000,
            logical: 7,
            device_id: dev,
        };
        assert_eq!(Hlc::from_bytes(&hlc.to_bytes()), hlc);
    }

    #[test]
    fn receive_overflow_leaves_local_clock_unmodified() {
        let local_dev = DeviceId::from_bytes([1; 16]);
        let remote_dev = DeviceId::from_bytes([2; 16]);
        let mut local = Hlc::new(10_000, local_dev);
        let before = local;

        let remote = Hlc {
            physical_ms: 15_000,
            logical: u32::MAX,
            device_id: remote_dev,
        };
        assert_eq!(
            local.receive(remote, 10_000, DEFAULT_MAX_DRIFT_MS),
            Err(TonicError::ClockOverflow)
        );
        assert_eq!(local, before);

        // Sending `u32::MAX - 1` (or anything above `MAX_REMOTE_LOGICAL_COUNTER`) must also fail
        // closed so a peer cannot pin our local clock near overflow for `max_drift_ms`.
        let near_max = Hlc {
            physical_ms: 15_000,
            logical: u32::MAX - 1,
            device_id: remote_dev,
        };
        assert_eq!(
            local.receive(near_max, 10_000, DEFAULT_MAX_DRIFT_MS),
            Err(TonicError::ClockOverflow)
        );
        assert_eq!(local, before);
        assert!(local.tick(10_001).is_ok());
    }

    #[test]
    fn merged_clock_never_emits_a_timestamp_peers_refuse() -> Result<(), TonicError> {
        let now = 1_000_000u64;
        let dev_a = DeviceId::from_bytes([1; 16]);
        let dev_b = DeviceId::from_bytes([2; 16]);
        let dev_c = DeviceId::from_bytes([3; 16]);

        for remote_logical in [
            MAX_REMOTE_LOGICAL_COUNTER,
            MAX_REMOTE_LOGICAL_COUNTER - 1,
            7,
        ] {
            let mut b = Hlc::new(now, dev_b);
            let mut c = Hlc::new(now, dev_c);
            let from_a = Hlc {
                physical_ms: now + DEFAULT_MAX_DRIFT_MS,
                logical: remote_logical,
                device_id: dev_a,
            };
            // A cap-valued counter at the drift limit cannot be adopted without leaving the
            // window; it is refused (retryable) rather than poisoning the local clock.
            let merged = b.receive(from_a, now, DEFAULT_MAX_DRIFT_MS);
            if remote_logical == MAX_REMOTE_LOGICAL_COUNTER {
                assert!(matches!(merged, Err(TonicError::ClockDriftExceeded { .. })));
            } else {
                assert!(merged.is_ok());
            }
            for _ in 0..2_000 {
                let ts = b.tick(now)?;
                assert!(ts.logical <= MAX_REMOTE_LOGICAL_COUNTER);
                // One millisecond of wall time is the most a carry can ever cost a peer.
                assert!(!matches!(
                    c.receive(ts, now + 1, DEFAULT_MAX_DRIFT_MS),
                    Err(TonicError::ClockOverflow)
                ));
                assert!(c.receive(ts, now + 1, DEFAULT_MAX_DRIFT_MS).is_ok());
            }
        }
        Ok(())
    }

    #[test]
    fn tick_carries_into_physical_time_at_the_counter_cap() -> Result<(), TonicError> {
        let dev = DeviceId::from_bytes([1; 16]);
        let mut clock = Hlc {
            physical_ms: 5_000,
            logical: MAX_REMOTE_LOGICAL_COUNTER,
            device_id: dev,
        };
        let before = clock;
        let next = clock.tick(1_000)?;
        assert!(next > before);
        assert_eq!((next.physical_ms, next.logical), (5_001, 0));
        Ok(())
    }
}
