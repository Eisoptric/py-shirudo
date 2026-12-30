//! A typed guard slot for an explicitly registered application entry point.
//! The host must authenticate and scope snapshots before calling replace().

use std::sync::{Arc, RwLock};

#[path = "method.rs"]
pub mod method;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Mode {
    Off,
    Observe,
    Enforce,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Decision {
    Pass,
    WouldBlock,
    Blocked,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Blocked {
    pub generation: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub generation: u32,
    pub decision: Decision,
}

impl Verdict {
    /// The outer Result records refusal. The original's return type, including
    /// references, futures and Result<T, E>, is preserved inside Ok.
    pub fn invoke<T>(self, original: impl FnOnce() -> T) -> Result<T, Blocked> {
        match self.decision {
            Decision::Blocked => Err(Blocked {
                generation: self.generation,
            }),
            Decision::Pass | Decision::WouldBlock => Ok(original()),
        }
    }
}

#[derive(Debug)]
pub struct Snapshot {
    generation: u32,
    mode: Mode,
    limit: usize,
    prefix: String,
}

impl Snapshot {
    pub fn generation(&self) -> u32 {
        self.generation
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn check(&self, label: &str) -> Verdict {
        let decision = match self.mode {
            Mode::Off => Decision::Pass,
            _ if label.len() <= self.limit && !label.starts_with(&self.prefix) => Decision::Pass,
            Mode::Observe => Decision::WouldBlock,
            Mode::Enforce => Decision::Blocked,
        };
        Verdict {
            generation: self.generation,
            decision,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    Invalid,
    Stale,
}

pub struct Slot {
    current: RwLock<Arc<Snapshot>>,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            current: RwLock::new(Arc::new(Snapshot {
                generation: 0,
                mode: Mode::Off,
                limit: 0,
                prefix: "-".to_owned(),
            })),
        }
    }
}

impl Slot {
    /// Keep this Arc for the lifetime of one call, including asynchronous work.
    pub fn pin(&self) -> Arc<Snapshot> {
        let version = self.current.read().expect("slot lock poisoned");
        Arc::clone(&version)
    }

    pub fn replace(
        &self,
        generation: u32,
        mode: Mode,
        limit: usize,
        prefix: &str,
    ) -> Result<(), UpdateError> {
        let valid = match mode {
            Mode::Off => limit == 0 && prefix == "-",
            Mode::Observe | Mode::Enforce => {
                (1..=4096).contains(&limit)
                    && (1..=16).contains(&prefix.len())
                    && prefix.bytes().all(|c| c.is_ascii_alphabetic())
            }
        };
        if !(1..=2_147_483_647).contains(&generation) || !valid {
            return Err(UpdateError::Invalid);
        }
        let next = Arc::new(Snapshot {
            generation,
            mode,
            limit,
            prefix: prefix.to_owned(),
        });
        let mut current = self.current.write().expect("slot lock poisoned");
        if generation <= current.generation {
            return Err(UpdateError::Stale);
        }
        *current = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_updates_preserve_every_field() {
        let slot = Slot::default();
        assert_eq!(slot.pin().generation(), 0);
        assert_eq!(slot.pin().mode(), Mode::Off);
        slot.replace(1, Mode::Observe, 4, "Ab").unwrap();
        let pin = slot.pin();
        for (gen, mode, limit, prefix) in [
            (0, Mode::Off, 0, "-"),
            (1, Mode::Enforce, 4, "Ab"),
            (2, Mode::Enforce, 0, "A"),
            (2, Mode::Observe, 4097, "A"),
            (2, Mode::Observe, 4, "Ä"),
            (2, Mode::Off, 0, "Ab"),
            (u32::MAX, Mode::Off, 0, "-"),
        ] {
            assert!(slot.replace(gen, mode, limit, prefix).is_err());
            assert!(Arc::ptr_eq(&pin, &slot.pin()));
        }
        assert_eq!(pin.check("😀").decision, Decision::Pass);
        assert_eq!(pin.check("中文").decision, Decision::WouldBlock);
        assert_eq!(pin.check("ab").decision, Decision::Pass);
    }

    #[test]
    fn old_calls_keep_their_pin_and_new_calls_use_the_current_slot() {
        let slot = Slot::default();
        let retained = |label: &str| slot.pin().check(label);
        slot.replace(1, Mode::Observe, 4, "Ab").unwrap();
        let pin = slot.pin();
        let value = String::from("unchanged");
        let mut calls = 0;
        let returned = retained("Ab")
            .invoke(|| {
                calls += 1;
                slot.replace(2, Mode::Enforce, 4, "Ab").unwrap();
                &value
            })
            .unwrap();
        assert!(std::ptr::eq(returned, &value));
        assert_eq!(calls, 1);
        let enforcing = slot.pin();
        assert_eq!(
            retained("Ab").invoke(|| calls += 1),
            Err(Blocked { generation: 2 })
        );
        assert_eq!(calls, 1);
        slot.replace(3, Mode::Off, 0, "-").unwrap();
        assert_eq!(pin.check("Ab").decision, Decision::WouldBlock);
        assert_eq!(enforcing.check("Ab").decision, Decision::Blocked);
        assert_eq!(retained("Ab").decision, Decision::Pass);
    }

    #[test]
    fn original_error_is_preserved() {
        let slot = Slot::default();
        slot.replace(1, Mode::Observe, 5, "A").unwrap();
        let error = String::from("original");
        let result = slot.pin().check("A").invoke(|| Err::<(), _>(&error));
        assert!(std::ptr::eq(result.unwrap().unwrap_err(), &error));
    }

    #[test]
    fn concurrent_readers_and_writers_never_see_a_partial_update() {
        let slot = Slot::default();
        std::thread::scope(|scope| {
            for first in [1, 2] {
                let slot = &slot;
                scope.spawn(move || {
                    for n in (first..=2000).step_by(2) {
                        let mode = if n % 2 == 0 {
                            Mode::Enforce
                        } else {
                            Mode::Observe
                        };
                        if let Err(e) = slot.replace(n, mode, 2, "A") {
                            assert_eq!(e, UpdateError::Stale);
                            assert!(slot.pin().generation() > n);
                        }
                    }
                });
            }
            let mut last = 0;
            for _ in 0..2000 {
                let v = slot.pin().check("A");
                assert!(v.generation >= last);
                last = v.generation;
                assert_eq!(
                    v.decision,
                    match last {
                        0 => Decision::Pass,
                        n if n % 2 == 0 => Decision::Blocked,
                        _ => Decision::WouldBlock,
                    }
                );
            }
        });
        assert_eq!(slot.pin().generation(), 2000);
    }
}
