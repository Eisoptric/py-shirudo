//! Typed method bodies. Pinning copies a function pointer, never a lock guard.
use super::Mode;
use std::sync::RwLock;

#[derive(Clone, Copy)]
pub struct MethodRevision<F> {
    pub generation: u32,
    pub mode: Mode,
    pub variant: u32,
    pub active: u32,
    pub body: F,
}

pub struct MethodSlot<F> {
    table: Vec<F>,
    current: RwLock<MethodRevision<F>>,
}

impl<F: Copy> MethodSlot<F> {
    pub fn new(original: F, variants: &[F]) -> Self {
        assert!(variants.len() <= 65535);
        let mut table = vec![original];
        table.extend_from_slice(variants);
        Self {
            table,
            current: RwLock::new(MethodRevision {
                generation: 0,
                mode: Mode::Off,
                variant: 0,
                active: 0,
                body: original,
            }),
        }
    }

    pub fn pin(&self) -> MethodRevision<F> {
        *self.current.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn apply(&self, generation: u32, mode: Mode, variant: u32) -> bool {
        self.install(generation, mode, variant, None)
    }

    pub fn install(
        &self,
        generation: u32,
        mode: Mode,
        variant: u32,
        previous: Option<u32>,
    ) -> bool {
        if generation > i32::MAX as u32
            || previous.map_or(false, |v| v as usize >= self.table.len())
            || variant as usize >= self.table.len()
            || (mode == Mode::Off) != (variant == 0)
        {
            return false;
        }
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        if generation <= current.generation {
            return false;
        }
        let active = if mode == Mode::Observe {
            previous.unwrap_or(current.active)
        } else {
            variant
        };
        *current = MethodRevision {
            generation,
            mode,
            variant,
            active,
            body: self.table[active as usize],
        };
        true
    }
}
