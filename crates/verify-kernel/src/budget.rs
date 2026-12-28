// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic fuel, epoch, and memory budget metering hooks.
//!
//! Every fault (`FuelExhausted`, `MemoryLimit`, `EpochInterrupted`, `Trap`,
//! `InvalidInput`) is explicit and MUST fail closed to `Verdict::Unknown` —
//! never `Verdict::Pass`.

use core::fmt;

/// Deterministic fault raised by the bounded verification kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelFault {
    /// Guest exhausted its deterministic instruction/step fuel quota.
    FuelExhausted { consumed: u64, limit: u64 },
    /// Guest attempted to exceed its deterministic memory budget (`StoreLimits`).
    MemoryLimit {
        requested_bytes: usize,
        allocated_bytes: usize,
        limit_bytes: usize,
    },
    /// Guest exceeded its epoch interruption deadline.
    EpochInterrupted { epoch: u64, deadline: u64 },
    /// Explicit trap (unreachable, divide-by-zero, OOB, NaN violation, injected fault).
    Trap { code: &'static str, detail: &'static str },
    /// Malformed or oversized input rejected before or during verification.
    InvalidInput { code: &'static str },
}

impl KernelFault {
    /// Stable machine-readable fault code string.
    pub fn code(&self) -> &'static str {
        match self {
            Self::FuelExhausted { .. } => "fuel_exhausted",
            Self::MemoryLimit { .. } => "memory_limit",
            Self::EpochInterrupted { .. } => "epoch_interrupted",
            Self::Trap { code, .. } => code,
            Self::InvalidInput { code } => code,
        }
    }
}

impl fmt::Display for KernelFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FuelExhausted { consumed, limit } => {
                write!(f, "fuel_exhausted(consumed={consumed}, limit={limit})")
            }
            Self::MemoryLimit {
                requested_bytes,
                allocated_bytes,
                limit_bytes,
            } => write!(
                f,
                "memory_limit(requested={requested_bytes}, allocated={allocated_bytes}, limit={limit_bytes})"
            ),
            Self::EpochInterrupted { epoch, deadline } => {
                write!(f, "epoch_interrupted(epoch={epoch}, deadline={deadline})")
            }
            Self::Trap { code, detail } => write!(f, "trap({code}: {detail})"),
            Self::InvalidInput { code } => write!(f, "invalid_input({code})"),
        }
    }
}

/// Result type for all bounded kernel operations.
pub type KernelResult<T> = core::result::Result<T, KernelFault>;

/// Optional deterministic trap injection hook for negative-control testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapInjection {
    None,
    /// Trigger an `unreachable` guest trap after `after_steps` fuel steps.
    UnreachableAfter { after_steps: u64 },
    /// Trigger an integer divide-by-zero trap after `after_steps` fuel steps.
    DivByZeroAfter { after_steps: u64 },
    /// Trigger an out-of-bounds memory trap after `after_steps` fuel steps.
    OutOfBoundsAfter { after_steps: u64 },
}

/// Deterministic fuel & epoch counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuelMeter {
    limit: u64,
    consumed: u64,
    epoch: u64,
    epoch_deadline: Option<u64>,
    trap: TrapInjection,
}

impl FuelMeter {
    /// Create a fuel meter with a strict step budget.
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            consumed: 0,
            epoch: 0,
            epoch_deadline: None,
            trap: TrapInjection::None,
        }
    }

    /// Create a fuel meter with both fuel and epoch interruption deadlines.
    pub const fn with_epoch_deadline(limit: u64, epoch_deadline: u64) -> Self {
        Self {
            limit,
            consumed: 0,
            epoch: 0,
            epoch_deadline: Some(epoch_deadline),
            trap: TrapInjection::None,
        }
    }

    /// Configure a deterministic trap injection for negative testing.
    pub const fn with_trap(mut self, trap: TrapInjection) -> Self {
        self.trap = trap;
        self
    }

    /// Deduct `cost` fuel units and check trap/fuel bounds.
    #[inline]
    pub fn consume(&mut self, cost: u64) -> KernelResult<()> {
        let next = self.consumed.saturating_add(cost);
        match self.trap {
            TrapInjection::None => {}
            TrapInjection::UnreachableAfter { after_steps } if next >= after_steps => {
                self.consumed = next;
                return Err(KernelFault::Trap {
                    code: "wasm_unreachable",
                    detail: "deterministic guest unreachable trap",
                });
            }
            TrapInjection::DivByZeroAfter { after_steps } if next >= after_steps => {
                self.consumed = next;
                return Err(KernelFault::Trap {
                    code: "wasm_div_by_zero",
                    detail: "deterministic integer divide-by-zero trap",
                });
            }
            TrapInjection::OutOfBoundsAfter { after_steps } if next >= after_steps => {
                self.consumed = next;
                return Err(KernelFault::Trap {
                    code: "wasm_oob_memory",
                    detail: "deterministic out-of-bounds linear memory access",
                });
            }
            _ => {}
        }
        if next > self.limit {
            self.consumed = self.limit;
            return Err(KernelFault::FuelExhausted {
                consumed: next,
                limit: self.limit,
            });
        }
        self.consumed = next;
        Ok(())
    }

    /// Advance the cooperative epoch counter and fail closed if `deadline` is reached.
    #[inline]
    pub fn tick_epoch(&mut self) -> KernelResult<()> {
        self.epoch = self.epoch.saturating_add(1);
        if let Some(deadline) = self.epoch_deadline
            && self.epoch >= deadline
        {
            return Err(KernelFault::EpochInterrupted {
                epoch: self.epoch,
                deadline,
            });
        }
        Ok(())
    }

    /// Total fuel consumed so far.
    #[inline]
    pub const fn consumed(&self) -> u64 {
        self.consumed
    }

    /// Configured fuel ceiling.
    #[inline]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Remaining fuel units.
    #[inline]
    pub const fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.consumed)
    }

    /// Current cooperative epoch tick count.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// Deterministic linear/heap memory budget tracker (mirrors Wasmtime `StoreLimits`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    limit_bytes: usize,
    allocated_bytes: usize,
    peak_bytes: usize,
}

impl MemoryBudget {
    /// Minimum recommended sandbox store limit (16 MiB).
    pub const MIN_SANDBOX_LIMIT_BYTES: usize = 16 * 1024 * 1024;
    /// Maximum recommended sandbox store limit (64 MiB).
    pub const MAX_SANDBOX_LIMIT_BYTES: usize = 64 * 1024 * 1024;

    /// Create a memory budget with an explicit byte limit.
    pub const fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            allocated_bytes: 0,
            peak_bytes: 0,
        }
    }

    /// Reserve `bytes` against the budget; returns `KernelFault::MemoryLimit` on overflow.
    #[inline]
    pub fn reserve(&mut self, bytes: usize) -> KernelResult<()> {
        let Some(next) = self.allocated_bytes.checked_add(bytes) else {
            return Err(KernelFault::MemoryLimit {
                requested_bytes: bytes,
                allocated_bytes: self.allocated_bytes,
                limit_bytes: self.limit_bytes,
            });
        };
        if next > self.limit_bytes {
            return Err(KernelFault::MemoryLimit {
                requested_bytes: bytes,
                allocated_bytes: self.allocated_bytes,
                limit_bytes: self.limit_bytes,
            });
        }
        self.allocated_bytes = next;
        if next > self.peak_bytes {
            self.peak_bytes = next;
        }
        Ok(())
    }

    /// Release previously reserved bytes.
    #[inline]
    pub fn release(&mut self, bytes: usize) {
        self.allocated_bytes = self.allocated_bytes.saturating_sub(bytes);
    }

    #[inline]
    pub const fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    #[inline]
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    #[inline]
    pub const fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }
}

/// Combined deterministic resource budget passed into bounded kernel entry points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelBudget {
    pub fuel: FuelMeter,
    pub memory: MemoryBudget,
}

impl KernelBudget {
    /// Standard bounded kernel budget: 5M fuel steps, 16 MiB memory, 1M epoch ticks.
    pub const fn standard() -> Self {
        Self {
            fuel: FuelMeter::with_epoch_deadline(5_000_000, 1_000_000),
            memory: MemoryBudget::new(MemoryBudget::MIN_SANDBOX_LIMIT_BYTES),
        }
    }

    /// Construct a custom budget with explicit fuel and memory ceilings.
    pub const fn new(fuel_limit: u64, memory_limit_bytes: usize) -> Self {
        Self {
            fuel: FuelMeter::new(fuel_limit),
            memory: MemoryBudget::new(memory_limit_bytes),
        }
    }

    /// Construct a custom budget with explicit fuel, epoch deadline, and memory ceilings.
    pub const fn with_epoch(
        fuel_limit: u64,
        epoch_deadline: u64,
        memory_limit_bytes: usize,
    ) -> Self {
        Self {
            fuel: FuelMeter::with_epoch_deadline(fuel_limit, epoch_deadline),
            memory: MemoryBudget::new(memory_limit_bytes),
        }
    }

    /// Attach a deterministic trap injector for negative controls.
    pub const fn with_trap(mut self, trap: TrapInjection) -> Self {
        self.fuel = self.fuel.with_trap(trap);
        self
    }

    #[inline]
    pub fn charge_step(&mut self, cost: u64) -> KernelResult<()> {
        self.fuel.consume(cost)
    }

    #[inline]
    pub fn tick_epoch(&mut self) -> KernelResult<()> {
        self.fuel.tick_epoch()
    }

    #[inline]
    pub fn reserve_memory(&mut self, bytes: usize) -> KernelResult<()> {
        self.memory.reserve(bytes)
    }
}
