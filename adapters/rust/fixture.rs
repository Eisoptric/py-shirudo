//! Local conformance fixture. No production control transport.
#[path = "src/lib.rs"]
mod guard;

use guard::method::MethodSlot;
use guard::{Decision, Mode, Slot, Snapshot};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || (s.starts_with('0') && s.len() > 1) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && !s.contains(char::is_whitespace)
}

fn valid_id(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn result(pin: &Snapshot, label: &str) -> String {
    let verdict = pin.check(label);
    let decision = match verdict.decision {
        Decision::Blocked => "blocked",
        Decision::WouldBlock => "would_block",
        Decision::Pass => "pass",
    };
    let mut calls = 0;
    let _outcome = verdict.invoke(|| calls += 1);
    format!("RESULT {} {decision} {calls}", pin.generation())
}

type Price = fn(i32) -> i32;

struct Fixture {
    slot: Slot,
    pending: HashMap<String, (Arc<Snapshot>, String)>,
    unit: MethodSlot<Price>,
    held: Option<Price>,
}

impl Fixture {
    fn total(&self) -> i32 {
        (self.unit.pin().body)(7)
    }

    fn execute(&mut self, line: &str) -> Option<String> {
        let words: Vec<_> = line.split(' ').take(6).collect();
        match words.as_slice() {
            ["MSET", gen, mode, variant, extra @ ..] if extra.len() <= 1 => {
                let action = match *mode {
                    "observe" => Mode::Observe,
                    "enforce" => Mode::Enforce,
                    "off" => Mode::Off,
                    _ => return None,
                };
                let ok = if extra.is_empty() {
                    self.unit.apply(decimal(gen)?, action, decimal(variant)?)
                } else {
                    self.unit.install(
                        decimal(gen)?,
                        action,
                        decimal(variant)?,
                        Some(decimal(extra[0])?),
                    )
                };
                ok.then(|| format!("OK {gen}"))
            }
            ["MGET"] => Some(format!("VALUE {}", self.total())),
            ["MSTATE"] => {
                let m = self.unit.pin();
                let mode = format!("{:?}", m.mode).to_lowercase();
                Some(format!(
                    "METHOD {} {mode} {} {}",
                    m.generation, m.variant, m.active
                ))
            }
            ["MPIN"] if self.held.is_none() => {
                let old = self.unit.pin();
                debug_assert_eq!(old.mode == Mode::Off, old.variant == 0);
                self.held = Some(old.body);
                Some(format!("HELD {}", old.generation))
            }
            ["MEND"] => Some(format!("VALUE {}", (self.held.take()?)(7))),
            ["APPLY", gen, mode, limit, prefix] => {
                let generation = decimal(gen)?;
                let mode = match *mode {
                    "observe" => Mode::Observe,
                    "enforce" => Mode::Enforce,
                    "off" => Mode::Off,
                    _ => return None,
                };
                self.slot
                    .replace(generation, mode, decimal(limit)? as usize, prefix)
                    .ok()?;
                Some(format!("OK {generation}"))
            }
            ["BEGIN", id, label] if valid_id(id) && valid_label(label) => {
                if self.pending.contains_key(*id) {
                    return None;
                }
                let pin = self.slot.pin();
                let generation = pin.generation();
                self.pending
                    .insert(id.to_string(), (pin, label.to_string()));
                Some(format!("PIN {generation}"))
            }
            ["END", id] => {
                let (pin, label) = self.pending.remove(*id)?;
                Some(result(&pin, &label))
            }
            ["CALL", label] if valid_label(label) => Some(result(&self.slot.pin(), label)),
            ["STATE"] => {
                let pin = self.slot.pin();
                let mode = match pin.mode() {
                    Mode::Off => "off",
                    Mode::Observe => "observe",
                    Mode::Enforce => "enforce",
                };
                Some(format!("STATE {} {mode}", pin.generation()))
            }
            ["QUIT"] => Some("BYE".to_owned()),
            _ => None,
        }
    }
}

fn main() -> io::Result<()> {
    let mut fixture = Fixture {
        slot: Slot::default(),
        pending: HashMap::new(),
        unit: MethodSlot::<Price>::new(|x| x, &[|x| 2 * x, |x| 3 * x]),
        held: None,
    };
    let mut out = io::stdout().lock();
    for input in io::stdin().lock().split(b'\n') {
        let bytes = input?;
        let reply = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| fixture.execute(line.strip_suffix('\r').unwrap_or(line)))
            .unwrap_or_else(|| "ERROR".to_owned());
        writeln!(out, "{reply}")?;
        out.flush()?;
        if reply == "BYE" {
            break;
        }
    }
    Ok(())
}
