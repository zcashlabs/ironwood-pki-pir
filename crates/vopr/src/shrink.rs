//! Deterministic, bounded-budget, failure-class-preserving delta-debugging shrinker for PIR-VOPR.
//!
//! Design:
//! - Phase 1: Binary chunk range removal (`ddmin`-style, largest chunks first, halving to `1`).
//! - Phase 2: Per-operation simplification (reorg depth reduction toward `1`, replacement block
//!   trimming, inner `SimAction` removal, coordinate normalization).
//! - Phase 3: Final single-op cleanup pass after simplification.
//! - Phase 4: Stable replay verification asserting exact `FailureClass` preservation (never
//!   sliding across distinct failure classes).
//! - Zero recursion, zero wall-clock reads, strictly bounded evaluation budget.

use std::fmt::Write as _;

use ironwood_pki_discovery::{
    BlockAction as DiscoveryBlockAction, DiscoveryConfig, DiscoveryError, DiscoveryStateMachine,
};
use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, DISCOVERY_ACTION_BYTES,
    DISCOVERY_SPAN_BLOCKS_MAX, FINALITY_DEPTH_BLOCKS, REGISTRATION_ACTION_BYTES,
    REPLAY_BLOCKS_PER_TICK_MAX, ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX,
    const_assert, div_floor_u32, is_publish_tick, u32_to_usize, usize_to_u32,
};
use ironwood_pki_state::{
    BlockAction, RegistryConfig, RegistryStateMachine, ReplayBlock, StateError,
};

use crate::discovery_vopr::DiscoveryGenesisOracle;
use crate::oracle::PkiGenesisOracle;
use crate::prng::{SimAction, SimBlock, VoprPrng, deterministic_block_hash};
use crate::swarm::MalformedProbeKind;

const_assert!(FINALITY_DEPTH_BLOCKS == 1_000);
const_assert!(REPLAY_BLOCKS_PER_TICK_MAX == 256);

/// Default maximum evaluator invocations per shrink run.
pub const DEFAULT_SHRINK_MAX_EVALS: u32 = 512;
/// Default maximum delta-debugging outer chunk-removal passes.
pub const DEFAULT_SHRINK_MAX_PASSES: u32 = 6;
/// Default maximum per-op simplification attempts before moving to the next op.
pub const DEFAULT_MAX_SIMPLIFY_TRIES_PER_OP: u32 = 24;

/// Distinct failure classes preserved strictly across shrinking (candidates that slide to a
/// different class are rejected).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum FailureClass {
    None,
    PkiIngestRejected,
    PkiPublisherDivergence,
    PkiOracleEntryCountMismatch,
    PkiOracleRunningHashMismatch,
    PkiOracleRankMismatch,
    PkiOracleRegHeightMismatch,
    PkiReorgRollbackMismatch,
    PkiStateMutatedOnReject,
    DiscoveryIngestRejected,
    DiscoveryPublisherDivergence,
    DiscoveryOracleEntryCountMismatch,
    DiscoveryOracleOverflowMismatch,
    DiscoveryOracleRunningHashMismatch,
    DiscoveryOracleEpochBoundsMismatch,
    DiscoveryReorgRollbackMismatch,
    DiscoveryStateMutatedOnReject,
    SyntheticBugA,
    SyntheticBugB,
    InvariantViolation(&'static str),
}

/// Strictly bounded evaluation budget for deterministic shrinking.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ShrinkBudget {
    pub max_evals: u32,
    pub max_passes: u32,
    pub max_simplify_tries_per_op: u32,
}

impl Default for ShrinkBudget {
    fn default() -> Self {
        Self {
            max_evals: DEFAULT_SHRINK_MAX_EVALS,
            max_passes: DEFAULT_SHRINK_MAX_PASSES,
            max_simplify_tries_per_op: DEFAULT_MAX_SIMPLIFY_TRIES_PER_OP,
        }
    }
}

/// Deterministic summary and minimal counterexample produced by the shrinker.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ShrinkOutcome<T> {
    pub seed: u64,
    pub original_len: u32,
    pub minimized_len: u32,
    pub evals_used: u32,
    pub failure_class: FailureClass,
    pub trace: Vec<T>,
}

impl<T: std::fmt::Debug> ShrinkOutcome<T> {
    /// Formats a compact human-readable counterexample report with 64-bit replay seed.
    pub fn format_report(&self) -> String {
        assert!(self.minimized_len <= self.original_len);
        assert!(u32_to_usize(self.minimized_len) == self.trace.len());
        let mut out = String::new();
        let _ = writeln!(
            out,
            "SHRINK REPORT: seed=0x{:016x} ({}) class={:?} steps={}->{} evals={}",
            self.seed,
            self.seed,
            self.failure_class,
            self.original_len,
            self.minimized_len,
            self.evals_used
        );
        for (idx, step) in self.trace.iter().enumerate() {
            let _ = writeln!(out, "  [{idx}] {step:?}");
        }
        out
    }
}

/// High-level deterministic simulation trace step supporting chunk removal, single-op removal,
/// inner `SimAction` trimming, and reorg depth simplification.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum SimTraceAction {
    /// Ingest one canonical block containing `actions` on `fork_id`.
    IngestBlock {
        fork_id: u32,
        actions: Vec<SimAction>,
    },
    /// Roll back by `depth` blocks and replay `replacement_blocks` on `fork_id`.
    Reorg {
        depth: u32,
        fork_id: u32,
        replacement_blocks: Vec<Vec<SimAction>>,
    },
    /// Verify a publication tick / oracle equivalence checkpoint.
    PublishTick,
    /// Crash secondary publisher and replay from genesis.
    CrashRecover,
    /// Inject a malformed/invalid probe and assert strict state non-mutation.
    MalformedProbe(MalformedProbeKind),
}

impl SimTraceAction {
    /// Formats a compact one-line summary of this trace action without dumping raw key bytes.
    pub fn compact_summary(&self) -> String {
        let line = match self {
            Self::IngestBlock { fork_id, actions } => {
                let bytes: usize = actions.iter().map(|a| a.opaque_bytes.len()).sum();
                format!("IngestBlock(fork={fork_id}, actions={}, bytes={bytes})", actions.len())
            }
            Self::Reorg {
                depth,
                fork_id,
                replacement_blocks,
            } => {
                let repl_actions: usize = replacement_blocks.iter().map(Vec::len).sum();
                let blocks = replacement_blocks.len();
                format!(
                    "Reorg(depth={depth}, fork={fork_id}, \
                     repl_blocks={blocks}, repl_acts={repl_actions})"
                )
            }
            Self::PublishTick => "PublishTick".to_owned(),
            Self::CrashRecover => "CrashRecover".to_owned(),
            Self::MalformedProbe(kind) => format!("MalformedProbe({kind:?})"),
        };
        assert!(!line.is_empty());
        assert!(line.len() <= 160);
        line
    }
}

/// Formats a compact multi-line shrink report for `ShrinkOutcome<SimTraceAction>`.
pub fn format_trace_report(outcome: &ShrinkOutcome<SimTraceAction>) -> String {
    assert!(outcome.minimized_len <= outcome.original_len);
    assert!(u32_to_usize(outcome.minimized_len) == outcome.trace.len());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "SHRINK REPORT: seed=0x{:016x} ({}) class={:?} steps={}->{} evals={}",
        outcome.seed,
        outcome.seed,
        outcome.failure_class,
        outcome.original_len,
        outcome.minimized_len,
        outcome.evals_used
    );
    for (idx, step) in outcome.trace.iter().enumerate() {
        let _ = writeln!(out, "  [{idx}] {}", step.compact_summary());
    }
    out
}

/// Trait implemented by shrinkable trace operations for Phase 2 argument/structure simplification.
pub trait ShrinkableOp: Clone {
    /// Returns a strictly simpler candidate for `step`, or `None` if `step` does not apply.
    fn simplify(&self, step: u32) -> Option<Self>;
}

impl ShrinkableOp for SimAction {
    fn simplify(&self, step: u32) -> Option<Self> {
        assert!(step < 16);
        let out = match step {
            0 if self.tx_index > 1 => Some(Self {
                tx_index: 1,
                ..self.clone()
            }),
            1 if self.tx_index > 2 => Some(Self {
                tx_index: (self.tx_index / 2).max(1),
                ..self.clone()
            }),
            2 if self.action_index > 0 => Some(Self {
                action_index: 0,
                ..self.clone()
            }),
            3 if self.action_index > 1 => Some(Self {
                action_index: self.action_index - 1,
                ..self.clone()
            }),
            4 => simplify_action_payload(self),
            _ => None,
        };
        if let Some(ref cand) = out {
            assert!(cand != self);
        }
        out
    }
}

fn simplify_action_payload(action: &SimAction) -> Option<SimAction> {
    let len = usize_to_u32(action.opaque_bytes.len()).expect("len fits u32");
    assert!(u32_to_usize(len) == action.opaque_bytes.len());
    if len <= 4 || len == REGISTRATION_ACTION_BYTES || len == DISCOVERY_ACTION_BYTES {
        return None;
    }
    let mut cand = action.clone();
    cand.opaque_bytes.truncate(action.opaque_bytes.len() / 2);
    assert!(cand.opaque_bytes.len() < action.opaque_bytes.len());
    Some(cand)
}

impl ShrinkableOp for SimTraceAction {
    fn simplify(&self, step: u32) -> Option<Self> {
        assert!(step < 16);
        let out = match self {
            Self::IngestBlock { fork_id, actions } => {
                simplify_ingest_block(*fork_id, actions, step)
            }
            Self::Reorg {
                depth,
                fork_id,
                replacement_blocks,
            } => simplify_reorg(*depth, *fork_id, replacement_blocks, step),
            Self::PublishTick | Self::CrashRecover | Self::MalformedProbe(_) => None,
        };
        if let Some(ref cand) = out {
            assert!(cand != self);
        }
        out
    }
}

fn simplify_ingest_block(fork_id: u32, actions: &[SimAction], step: u32) -> Option<SimTraceAction> {
    assert!(step < 16);
    let cand = match step {
        0 if fork_id > 0 => Some(SimTraceAction::IngestBlock {
            fork_id: 0,
            actions: actions.to_vec(),
        }),
        1 if !actions.is_empty() => Some(SimTraceAction::IngestBlock {
            fork_id,
            actions: Vec::new(),
        }),
        2 if actions.len() >= 2 => Some(SimTraceAction::IngestBlock {
            fork_id,
            actions: actions[actions.len() / 2..].to_vec(),
        }),
        3 if actions.len() >= 2 => Some(SimTraceAction::IngestBlock {
            fork_id,
            actions: actions[..actions.len() / 2].to_vec(),
        }),
        s if (4..16).contains(&s) => {
            let remove_idx = u32_to_usize(s - 4);
            if remove_idx >= actions.len() {
                None
            } else {
                let mut shrunk = Vec::with_capacity(actions.len() - 1);
                shrunk.extend_from_slice(&actions[..remove_idx]);
                shrunk.extend_from_slice(&actions[remove_idx + 1..]);
                Some(SimTraceAction::IngestBlock {
                    fork_id,
                    actions: shrunk,
                })
            }
        }
        _ => None,
    };
    assert!(step < 16);
    cand
}

fn simplify_reorg(
    depth: u32,
    fork_id: u32,
    replacement_blocks: &[Vec<SimAction>],
    step: u32,
) -> Option<SimTraceAction> {
    assert!(step < 16);
    if step <= 5 {
        return shrink_reorg_depth(depth, fork_id, replacement_blocks, step);
    }
    if step == 6 && fork_id > 1 {
        return Some(SimTraceAction::Reorg {
            depth,
            fork_id: 1,
            replacement_blocks: replacement_blocks.to_vec(),
        });
    }
    if (7..15).contains(&step) {
        let block_idx = u32_to_usize(step - 7);
        if block_idx < replacement_blocks.len() && !replacement_blocks[block_idx].is_empty() {
            let mut next_repl = replacement_blocks.to_vec();
            next_repl[block_idx].clear();
            assert!(next_repl[block_idx].is_empty());
            return Some(SimTraceAction::Reorg {
                depth,
                fork_id,
                replacement_blocks: next_repl,
            });
        }
    }
    None
}

fn shrink_reorg_depth(
    depth: u32,
    fork_id: u32,
    repl: &[Vec<SimAction>],
    step: u32,
) -> Option<SimTraceAction> {
    assert!(step <= 5);
    if depth <= 1 {
        return None;
    }
    let (new_depth, slice) = match step {
        0 => (1, &repl[..repl.len().min(1)]),
        1 if repl.len() >= 2 => (1, &repl[repl.len() - 1..]),
        2 if depth > 2 => {
            let d = depth / 2;
            (d, &repl[..u32_to_usize(d).min(repl.len())])
        }
        3 if depth > 2 && repl.len() > u32_to_usize(depth / 2) => {
            let d = depth / 2;
            (d, &repl[repl.len() - u32_to_usize(d)..])
        }
        4 => {
            let d = depth - 1;
            (d, &repl[..u32_to_usize(d).min(repl.len())])
        }
        5 if repl.len() > 1 => {
            let d = depth - 1;
            let start = repl.len().saturating_sub(u32_to_usize(d));
            (d, &repl[start..])
        }
        _ => return None,
    };
    assert!(new_depth < depth);
    assert!(new_depth >= 1);
    Some(SimTraceAction::Reorg {
        depth: new_depth,
        fork_id,
        replacement_blocks: slice.to_vec(),
    })
}

/// Core deterministic, bounded-budget, failure-class-preserving delta-debugging shrinker.
pub fn delta_debug_shrink<T, F>(
    seed: u64,
    trace: &[T],
    budget: ShrinkBudget,
    mut eval: F,
) -> ShrinkOutcome<T>
where
    T: ShrinkableOp,
    F: FnMut(&[T]) -> FailureClass,
{
    assert!(!trace.is_empty());
    assert!(budget.max_evals >= 1);
    assert!(budget.max_passes >= 1);

    let original_len = usize_to_u32(trace.len()).expect("trace len fits u32");
    let target_class = eval(trace);
    assert!(
        target_class != FailureClass::None,
        "cannot shrink a passing trace (seed={seed})"
    );

    let mut best: Vec<T> = trace.to_vec();
    let mut evals_used: u32 = 0;

    remove_chunks(&mut best, target_class, budget, &mut evals_used, &mut eval);
    simplify_ops(&mut best, target_class, budget, &mut evals_used, &mut eval);
    if remove_single_pass(&mut best, target_class, budget, &mut evals_used, &mut eval) {
        let _ = remove_single_pass(&mut best, target_class, budget, &mut evals_used, &mut eval);
    }

    let verified = eval(&best);
    assert!(
        verified == target_class,
        "shrunk trace changed failure class: expected {target_class:?}, got {verified:?}"
    );
    let minimized_len = usize_to_u32(best.len()).expect("minimized len fits u32");
    assert!(minimized_len >= 1);
    assert!(minimized_len <= original_len);
    assert!(evals_used <= budget.max_evals);

    ShrinkOutcome {
        seed,
        original_len,
        minimized_len,
        evals_used,
        failure_class: verified,
        trace: best,
    }
}

/// Deterministic bounded delta-debugging shrinker directly over `Vec<SimAction>`.
pub fn shrink_sim_actions<F>(
    seed: u64,
    actions: &[SimAction],
    budget: ShrinkBudget,
    eval: F,
) -> ShrinkOutcome<SimAction>
where
    F: FnMut(&[SimAction]) -> FailureClass,
{
    assert!(!actions.is_empty());
    assert!(budget.max_evals >= 1);
    delta_debug_shrink(seed, actions, budget, eval)
}

/// Deterministic bounded delta-debugging shrinker over `Vec<SimTraceAction>` (blocks + reorgs +
/// publish ticks + crashes + malformed probes).
pub fn shrink_trace<F>(
    seed: u64,
    trace: &[SimTraceAction],
    budget: ShrinkBudget,
    eval: F,
) -> ShrinkOutcome<SimTraceAction>
where
    F: FnMut(&[SimTraceAction]) -> FailureClass,
{
    assert!(!trace.is_empty());
    assert!(budget.max_evals >= 1);
    delta_debug_shrink(seed, trace, budget, eval)
}

fn remove_chunks<T, F>(
    best: &mut Vec<T>,
    target: FailureClass,
    budget: ShrinkBudget,
    evals_used: &mut u32,
    eval: &mut F,
) where
    T: Clone,
    F: FnMut(&[T]) -> FailureClass,
{
    assert!(target != FailureClass::None);
    assert!(!best.is_empty());

    let mut pass: u32 = 0;
    while pass < budget.max_passes && *evals_used < budget.max_evals && best.len() > 1 {
        let mut improved = false;
        let mut chunk = (best.len() / 2).max(1);
        let mut halvings: u32 = 0;

        while chunk >= 1 && halvings < 16 && *evals_used < budget.max_evals {
            let mut pos: usize = 0;
            while pos < best.len() && best.len() > 1 && *evals_used < budget.max_evals {
                let count = chunk.min(best.len() - pos);
                if count >= best.len() {
                    pos += count;
                    continue;
                }
                let cand = remove_range(best, pos, count);
                *evals_used += 1;
                if eval(&cand) == target {
                    *best = cand;
                    improved = true;
                } else {
                    pos += count;
                }
            }
            if chunk == 1 {
                break;
            }
            chunk /= 2;
            halvings += 1;
        }
        if !improved {
            break;
        }
        pass += 1;
    }
    assert!(!best.is_empty());
}

fn simplify_ops<T, F>(
    best: &mut [T],
    target: FailureClass,
    budget: ShrinkBudget,
    evals_used: &mut u32,
    eval: &mut F,
) where
    T: ShrinkableOp,
    F: FnMut(&[T]) -> FailureClass,
{
    assert!(target != FailureClass::None);
    assert!(!best.is_empty());

    for idx in 0..best.len() {
        let mut step: u32 = 0;
        let mut tries: u32 = 0;
        while step < 16
            && tries < budget.max_simplify_tries_per_op
            && *evals_used < budget.max_evals
        {
            tries += 1;
            let Some(simplified) = best[idx].simplify(step) else {
                step += 1;
                continue;
            };
            let mut cand = best.to_vec();
            cand[idx] = simplified.clone();
            *evals_used += 1;
            if eval(&cand) == target {
                best[idx] = simplified;
                step = 0;
            } else {
                step += 1;
            }
        }
    }
}

fn remove_single_pass<T, F>(
    best: &mut Vec<T>,
    target: FailureClass,
    budget: ShrinkBudget,
    evals_used: &mut u32,
    eval: &mut F,
) -> bool
where
    T: Clone,
    F: FnMut(&[T]) -> FailureClass,
{
    assert!(target != FailureClass::None);
    assert!(!best.is_empty());

    let mut improved = false;
    let mut pos: usize = 0;
    while pos < best.len() && best.len() > 1 && *evals_used < budget.max_evals {
        let cand = remove_range(best, pos, 1);
        *evals_used += 1;
        if eval(&cand) == target {
            *best = cand;
            improved = true;
        } else {
            pos += 1;
        }
    }
    improved
}

fn remove_range<T: Clone>(slice: &[T], start: usize, count: usize) -> Vec<T> {
    assert!(count >= 1);
    assert!(start + count <= slice.len());
    let mut out = Vec::with_capacity(slice.len() - count);
    out.extend_from_slice(&slice[..start]);
    out.extend_from_slice(&slice[start + count..]);
    assert!(out.len() == slice.len() - count);
    out
}

struct PkiReplayCtx {
    seed: u64,
    genesis_hash: [u8; 32],
    activation_height: u32,
    data_tables_capacity_max: u32,
    prng: VoprPrng,
    oracle: PkiGenesisOracle,
    state_a: RegistryStateMachine,
    state_b: RegistryStateMachine,
}

/// Deterministically replays a recorded or shrunk `SimTraceAction` slice against two independent
/// `RegistryStateMachine` instances and `PkiGenesisOracle`, returning `FailureClass::None` when
/// every invariant holds or the exact `FailureClass` on divergence.
pub fn replay_pki_trace(
    seed: u64,
    activation_height: u32,
    data_tables_capacity_max: u32,
    trace: &[SimTraceAction],
) -> FailureClass {
    assert!(data_tables_capacity_max >= 1);
    let mut prng = VoprPrng::new(seed);
    let genesis_hash = prng.next_bytes32();
    let seed_a = (prng.next_u64(), prng.next_u64());
    let seed_b = (prng.next_u64(), prng.next_u64());
    let mut ctx = PkiReplayCtx {
        seed,
        genesis_hash,
        activation_height,
        data_tables_capacity_max,
        prng,
        oracle: PkiGenesisOracle::new(genesis_hash, activation_height),
        state_a: RegistryStateMachine::new(
            RegistryConfig::new(
                "regtest",
                genesis_hash,
                activation_height,
                data_tables_capacity_max,
            )
            .with_dedup_seed(seed_a),
        )
        .expect("valid replay registry config"),
        state_b: RegistryStateMachine::new(
            RegistryConfig::new(
                "regtest",
                genesis_hash,
                activation_height,
                data_tables_capacity_max,
            )
            .with_dedup_seed(seed_b),
        )
        .expect("valid replay registry config"),
    };
    assert!(ctx.state_a.total_entries_count() == 0);
    for step in trace {
        let class = replay_pki_step(&mut ctx, step);
        if class != FailureClass::None {
            return class;
        }
    }
    FailureClass::None
}

fn replay_pki_step(ctx: &mut PkiReplayCtx, step: &SimTraceAction) -> FailureClass {
    assert!(ctx.data_tables_capacity_max >= 1);
    let class = match step {
        SimTraceAction::IngestBlock { fork_id, actions } => {
            replay_pki_ingest(ctx, *fork_id, actions)
        }
        SimTraceAction::Reorg {
            depth,
            fork_id,
            replacement_blocks,
        } => replay_pki_reorg(ctx, *depth, *fork_id, replacement_blocks),
        SimTraceAction::PublishTick => replay_pki_publish(ctx),
        SimTraceAction::CrashRecover => replay_pki_crash(ctx),
        SimTraceAction::MalformedProbe(kind) => {
            if probe_pki_non_mutation(&mut ctx.state_a, *kind, ctx.activation_height) {
                FailureClass::None
            } else {
                FailureClass::PkiStateMutatedOnReject
            }
        }
    };
    assert!(ctx.genesis_hash.len() == 32);
    class
}

fn replay_pki_ingest(ctx: &mut PkiReplayCtx, fork_id: u32, actions: &[SimAction]) -> FailureClass {
    let height = ctx
        .state_a
        .current_height()
        .map_or(ctx.activation_height, |h| h + 1);
    assert!(height >= ctx.activation_height);
    let block = SimBlock {
        height,
        block_hash: deterministic_block_hash(ctx.seed, fork_id, height),
        actions: actions.to_vec(),
    };
    let borrowed = block.as_block_actions();
    let res_a = ctx
        .state_a
        .ingest_block(block.height, block.block_hash, &borrowed);
    let res_b = ctx
        .state_b
        .ingest_block(block.height, block.block_hash, &borrowed);
    match (res_a, res_b) {
        (Ok(oa), Ok(ob)) => {
            if oa != ob {
                return FailureClass::PkiPublisherDivergence;
            }
            ctx.oracle.push_block(block);
        }
        (Err(_), Err(_)) => return FailureClass::PkiIngestRejected,
        _ => return FailureClass::PkiPublisherDivergence,
    }
    assert!(ctx.state_a.current_height() == Some(height));
    check_pki_oracle_equivalence(&ctx.state_a, &ctx.state_b, &ctx.oracle)
}

fn replay_pki_reorg(
    ctx: &mut PkiReplayCtx,
    depth: u32,
    fork_id: u32,
    replacement_blocks: &[Vec<SimAction>],
) -> FailureClass {
    let Some(tip) = ctx.state_a.current_height() else {
        return FailureClass::None;
    };
    let effective_depth = depth
        .min(tip - ctx.activation_height)
        .min(FINALITY_DEPTH_BLOCKS);
    if effective_depth == 0 {
        return FailureClass::None;
    }
    let h_common = tip - effective_depth;
    assert!(h_common >= ctx.activation_height);
    match (
        ctx.state_a.reorg_to(h_common),
        ctx.state_b.reorg_to(h_common),
    ) {
        (Ok(oa), Ok(ob)) if oa == ob => {}
        _ => return FailureClass::PkiReorgRollbackMismatch,
    }
    ctx.oracle.truncate_to(h_common);
    let snap_after = ctx.oracle.recompute();
    if ctx.state_a.total_entries_count() != snap_after.total_entries_count()
        || ctx.state_a.running_hash() != snap_after.running_hash
    {
        return FailureClass::PkiReorgRollbackMismatch;
    }
    let repl: Vec<SimBlock> = (0..effective_depth)
        .map(|idx| {
            let h = h_common + 1 + idx;
            SimBlock {
                height: h,
                block_hash: deterministic_block_hash(ctx.seed, fork_id, h),
                actions: replacement_blocks
                    .get(u32_to_usize(idx))
                    .cloned()
                    .unwrap_or_default(),
            }
        })
        .collect();
    if !replay_pki_chunks(&mut ctx.state_a, &mut ctx.state_b, &mut ctx.oracle, &repl) {
        return FailureClass::PkiReorgRollbackMismatch;
    }
    assert!(!ctx.state_a.is_catching_up());
    check_pki_oracle_equivalence(&ctx.state_a, &ctx.state_b, &ctx.oracle)
}

fn replay_pki_publish(ctx: &mut PkiReplayCtx) -> FailureClass {
    assert!(ctx.genesis_hash.len() == 32);
    if let Some(h) = ctx.state_a.current_height()
        && is_publish_tick(h, ctx.activation_height)
        && !ctx.state_a.is_catching_up()
    {
        let pa = ctx.state_a.publish_tick().cloned();
        let pb = ctx.state_b.publish_tick().cloned();
        match (pa, pb) {
            (Ok(sa), Ok(sb))
                if sa.running_hash == sb.running_hash
                    && sa.total_entries_count == sb.total_entries_count => {}
            _ => return FailureClass::PkiPublisherDivergence,
        }
    }
    assert!(ctx.data_tables_capacity_max >= 1);
    FailureClass::None
}

fn replay_pki_crash(ctx: &mut PkiReplayCtx) -> FailureClass {
    let Some(tip) = ctx.state_a.current_height() else {
        return FailureClass::None;
    };
    assert!(tip >= ctx.activation_height);
    let fresh_seed = (ctx.prng.next_u64(), ctx.prng.next_u64());
    ctx.state_b = RegistryStateMachine::new(
        RegistryConfig::new(
            "regtest",
            ctx.genesis_hash,
            ctx.activation_height,
            ctx.data_tables_capacity_max,
        )
        .with_dedup_seed(fresh_seed),
    )
    .expect("valid crash recovery config");
    ctx.state_b.begin_catch_up(tip);
    let blocks = ctx.oracle.blocks().to_vec();
    let mut cursor = 0usize;
    while cursor < blocks.len() {
        let chunk = (blocks.len() - cursor).min(u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX));
        let slice = &blocks[cursor..cursor + chunk];
        let act_vecs: Vec<Vec<BlockAction<'_>>> =
            slice.iter().map(SimBlock::as_block_actions).collect();
        let replay: Vec<ReplayBlock<'_>> = slice
            .iter()
            .zip(act_vecs.iter())
            .map(|(b, acts)| ReplayBlock {
                height: b.height,
                block_hash: b.block_hash,
                actions: acts,
            })
            .collect();
        if ctx.state_b.replay_blocks_tick(&replay).is_err() {
            return FailureClass::PkiPublisherDivergence;
        }
        cursor += chunk;
    }
    assert!(cursor == blocks.len());
    if ctx.state_b.running_hash() != ctx.state_a.running_hash()
        || ctx.state_b.total_entries_count() != ctx.state_a.total_entries_count()
    {
        return FailureClass::PkiPublisherDivergence;
    }
    FailureClass::None
}

struct DiscoveryReplayCtx {
    seed: u64,
    genesis_hash: [u8; 32],
    activation_height: u32,
    epochs_cap: u32,
    oracle: DiscoveryGenesisOracle,
    state_a: DiscoveryStateMachine,
    state_b: DiscoveryStateMachine,
}

/// Deterministically replays a `SimTraceAction` slice against two `DiscoveryStateMachine`
/// instances and `DiscoveryGenesisOracle`, returning `FailureClass::None` or exact failure class.
pub fn replay_discovery_trace(
    seed: u64,
    activation_height: u32,
    trace: &[SimTraceAction],
) -> FailureClass {
    let mut prng = VoprPrng::new(seed ^ 0x4449_5343_564f_5052);
    let genesis_hash = prng.next_bytes32();
    let blocks_upper = usize_to_u32(trace.len()).expect("trace len fits u32") + 64;
    let epochs_cap = div_floor_u32(blocks_upper, DISCOVERY_SPAN_BLOCKS_MAX) + 4;
    assert!(epochs_cap >= 4);

    let mut ctx = DiscoveryReplayCtx {
        seed,
        genesis_hash,
        activation_height,
        epochs_cap,
        oracle: DiscoveryGenesisOracle::new(genesis_hash, activation_height),
        state_a: DiscoveryStateMachine::new(DiscoveryConfig::new(
            genesis_hash,
            activation_height,
            epochs_cap,
        )),
        state_b: DiscoveryStateMachine::new(DiscoveryConfig::new(
            genesis_hash,
            activation_height,
            epochs_cap,
        )),
    };
    assert!(ctx.state_a.total_entries_count() == 0);
    for step in trace {
        let class = replay_discovery_step(&mut ctx, step);
        if class != FailureClass::None {
            return class;
        }
    }
    FailureClass::None
}

fn replay_discovery_step(ctx: &mut DiscoveryReplayCtx, step: &SimTraceAction) -> FailureClass {
    assert!(ctx.epochs_cap >= 4);
    let class = match step {
        SimTraceAction::IngestBlock { fork_id, actions } => {
            replay_discovery_ingest(ctx, *fork_id, actions)
        }
        SimTraceAction::Reorg {
            depth,
            fork_id,
            replacement_blocks,
        } => replay_discovery_reorg(ctx, *depth, *fork_id, replacement_blocks),
        SimTraceAction::PublishTick => FailureClass::None,
        SimTraceAction::CrashRecover => replay_discovery_crash(ctx),
        SimTraceAction::MalformedProbe(kind) => {
            if probe_discovery_non_mutation(&mut ctx.state_a, *kind, ctx.activation_height) {
                FailureClass::None
            } else {
                FailureClass::DiscoveryStateMutatedOnReject
            }
        }
    };
    assert!(ctx.genesis_hash.len() == 32);
    class
}

fn replay_discovery_ingest(
    ctx: &mut DiscoveryReplayCtx,
    fork_id: u32,
    actions: &[SimAction],
) -> FailureClass {
    let height = ctx
        .state_a
        .last_height()
        .map_or(ctx.activation_height, |h| h + 1);
    assert!(height >= ctx.activation_height);
    let block = SimBlock {
        height,
        block_hash: deterministic_block_hash(ctx.seed, fork_id, height),
        actions: actions.to_vec(),
    };
    let disc_actions = to_disc_actions(&block);
    let res_a = ctx
        .state_a
        .ingest_block(block.height, block.block_hash, &disc_actions);
    let res_b = ctx
        .state_b
        .ingest_block(block.height, block.block_hash, &disc_actions);
    match (res_a, res_b) {
        (Ok(oa), Ok(ob)) => {
            if oa != ob {
                return FailureClass::DiscoveryPublisherDivergence;
            }
            ctx.oracle.push_block(block);
        }
        (Err(_), Err(_)) => return FailureClass::DiscoveryIngestRejected,
        _ => return FailureClass::DiscoveryPublisherDivergence,
    }
    assert!(ctx.state_a.last_height() == Some(height));
    check_discovery_oracle_equivalence(&ctx.state_a, &ctx.state_b, &ctx.oracle)
}

fn replay_discovery_reorg(
    ctx: &mut DiscoveryReplayCtx,
    depth: u32,
    fork_id: u32,
    replacement_blocks: &[Vec<SimAction>],
) -> FailureClass {
    let Some(tip) = ctx.state_a.last_height() else {
        return FailureClass::None;
    };
    let effective_depth = depth
        .min(tip - ctx.activation_height)
        .min(FINALITY_DEPTH_BLOCKS);
    if effective_depth == 0 {
        return FailureClass::None;
    }
    let h_common = tip - effective_depth;
    assert!(h_common >= ctx.activation_height);
    match (
        ctx.state_a.reorg_to(h_common),
        ctx.state_b.reorg_to(h_common),
    ) {
        (Ok(oa), Ok(ob)) if oa == ob => {}
        _ => return FailureClass::DiscoveryReorgRollbackMismatch,
    }
    ctx.oracle.truncate_to(h_common);
    let after = ctx.oracle.recompute();
    if ctx.state_a.total_entries_count() != after.total_entries_count
        || ctx.state_a.total_overflow_count() != after.total_overflow_count
        || ctx.state_a.running_hash() != after.running_hash
    {
        return FailureClass::DiscoveryReorgRollbackMismatch;
    }
    for idx in 0..effective_depth {
        let h = h_common + 1 + idx;
        let acts = replacement_blocks
            .get(u32_to_usize(idx))
            .cloned()
            .unwrap_or_default();
        let block = SimBlock {
            height: h,
            block_hash: deterministic_block_hash(ctx.seed, fork_id, h),
            actions: acts,
        };
        let disc_actions = to_disc_actions(&block);
        if ctx
            .state_a
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .is_err()
            || ctx
                .state_b
                .ingest_block(block.height, block.block_hash, &disc_actions)
                .is_err()
        {
            return FailureClass::DiscoveryReorgRollbackMismatch;
        }
        ctx.oracle.push_block(block);
    }
    ctx.state_a.finish_catchup();
    ctx.state_b.finish_catchup();
    assert!(!ctx.state_a.is_catching_up());
    check_discovery_oracle_equivalence(&ctx.state_a, &ctx.state_b, &ctx.oracle)
}

fn replay_discovery_crash(ctx: &mut DiscoveryReplayCtx) -> FailureClass {
    assert!(ctx.epochs_cap >= 4);
    if ctx.state_a.last_height().is_none() {
        return FailureClass::None;
    }
    ctx.state_b = DiscoveryStateMachine::new(DiscoveryConfig::new(
        ctx.genesis_hash,
        ctx.activation_height,
        ctx.epochs_cap,
    ));
    for block in ctx.oracle.blocks() {
        let disc_actions = to_disc_actions(block);
        if ctx
            .state_b
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .is_err()
        {
            return FailureClass::DiscoveryPublisherDivergence;
        }
    }
    assert!(ctx.state_b.last_height() == ctx.state_a.last_height());
    if ctx.state_b.running_hash() != ctx.state_a.running_hash()
        || ctx.state_b.total_overflow_count() != ctx.state_a.total_overflow_count()
    {
        return FailureClass::DiscoveryPublisherDivergence;
    }
    FailureClass::None
}

/// Injects a deterministic multi-step synthetic bug into a 100-step `Vec<SimTraceAction>` trace
/// (including deep reorg simplification and failure-class preservation against a decoy bug) and
/// runs the shrinker, returning the minimal counterexample (`<= 5` steps).
pub fn run_shrinker_self_test(seed: u64) -> ShrinkOutcome<SimTraceAction> {
    let mut prng = VoprPrng::new(seed ^ 0x5348_5249_4e4b_5453);
    let setup_ek = prng.next_valid_ek();
    let setup_payload = ironwood_pki_protocol::encode_registration_action(&setup_ek).to_vec();
    let trigger_payload =
        ironwood_pki_protocol::encode_registration_action(&prng.next_valid_ek()).to_vec();
    let trace = build_synthetic_100_step_trace(&mut prng, &setup_payload, &trigger_payload);
    assert!(trace.len() == 100);

    let outcome = shrink_trace(seed, &trace, ShrinkBudget::default(), |cand| {
        eval_synthetic_trace_bug(cand, &setup_payload, &trigger_payload)
    });
    assert!(outcome.original_len == 100);
    assert!(outcome.minimized_len <= 5);
    assert!(outcome.failure_class == FailureClass::SyntheticBugA);
    outcome
}

fn build_synthetic_100_step_trace(
    prng: &mut VoprPrng,
    setup_payload: &[u8],
    trigger_payload: &[u8],
) -> Vec<SimTraceAction> {
    assert!(!setup_payload.is_empty());
    assert!(!trigger_payload.is_empty());
    let mut trace: Vec<SimTraceAction> = Vec::with_capacity(100);
    for step_idx in 0..100u32 {
        let op = match step_idx {
            17 => SimTraceAction::IngestBlock {
                fork_id: 0,
                actions: vec![
                    SimAction {
                        tx_index: 1,
                        action_index: 0,
                        opaque_bytes: prng.next_ignored_action(),
                    },
                    SimAction {
                        tx_index: 2,
                        action_index: 0,
                        opaque_bytes: setup_payload.to_vec(),
                    },
                    SimAction {
                        tx_index: 3,
                        action_index: 0,
                        opaque_bytes: prng.next_invalid_modulus_zkr1_action(),
                    },
                ],
            },
            53 => build_synthetic_reorg(prng),
            84 => SimTraceAction::IngestBlock {
                fork_id: 4,
                actions: vec![
                    SimAction {
                        tx_index: 1,
                        action_index: 0,
                        opaque_bytes: prng.next_malformed_length_zkr1_action(),
                    },
                    SimAction {
                        tx_index: 2,
                        action_index: 0,
                        opaque_bytes: trigger_payload.to_vec(),
                    },
                ],
            },
            i if i.is_multiple_of(11) => SimTraceAction::PublishTick,
            i if i.is_multiple_of(19) => SimTraceAction::CrashRecover,
            i if i.is_multiple_of(23) => {
                SimTraceAction::MalformedProbe(MalformedProbeKind::NonCanonicalActionOrder)
            }
            _ => SimTraceAction::IngestBlock {
                fork_id: 0,
                actions: vec![SimAction {
                    tx_index: 1,
                    action_index: 0,
                    opaque_bytes: prng.next_ignored_action(),
                }],
            },
        };
        trace.push(op);
    }
    assert!(trace.len() == 100);
    trace
}

fn build_synthetic_reorg(prng: &mut VoprPrng) -> SimTraceAction {
    let mut repl = Vec::with_capacity(12);
    for r in 0..12u32 {
        let acts = if r == 0 {
            vec![SimAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: prng.next_ignored_action(),
            }]
        } else {
            Vec::new()
        };
        repl.push(acts);
    }
    assert!(repl.len() == 12);
    assert!(!repl[0].is_empty());
    SimTraceAction::Reorg {
        depth: 12,
        fork_id: 4,
        replacement_blocks: repl,
    }
}

fn eval_synthetic_trace_bug(
    cand: &[SimTraceAction],
    setup_payload: &[u8],
    trigger_payload: &[u8],
) -> FailureClass {
    assert!(!setup_payload.is_empty());
    assert!(!trigger_payload.is_empty());
    let mut saw_setup = false;
    let mut saw_reorg_after_setup = false;
    for step in cand {
        match step {
            SimTraceAction::IngestBlock { actions, .. } => {
                for a in actions {
                    if a.opaque_bytes == setup_payload {
                        saw_setup = true;
                    }
                    if a.opaque_bytes == trigger_payload {
                        return if saw_setup && saw_reorg_after_setup {
                            FailureClass::SyntheticBugA
                        } else {
                            FailureClass::SyntheticBugB
                        };
                    }
                }
            }
            SimTraceAction::Reorg { depth, .. } => {
                if saw_setup && *depth >= 3 {
                    saw_reorg_after_setup = true;
                }
            }
            SimTraceAction::PublishTick
            | SimTraceAction::CrashRecover
            | SimTraceAction::MalformedProbe(_) => {}
        }
    }
    FailureClass::None
}

fn check_pki_oracle_equivalence(
    state_a: &RegistryStateMachine,
    state_b: &RegistryStateMachine,
    oracle: &PkiGenesisOracle,
) -> FailureClass {
    if state_a.total_entries_count() != state_b.total_entries_count()
        || state_a.running_hash() != state_b.running_hash()
    {
        return FailureClass::PkiPublisherDivergence;
    }
    if oracle.blocks().is_empty() {
        return FailureClass::None;
    }
    let snap = oracle.recompute();
    assert!(snap.entries.len() == snap.reg_heights.len());
    if state_a.total_entries_count() != snap.total_entries_count() {
        return FailureClass::PkiOracleEntryCountMismatch;
    }
    if state_a.running_hash() != snap.running_hash {
        return FailureClass::PkiOracleRunningHashMismatch;
    }
    for (rank, (digest, _)) in snap.entries.iter().enumerate() {
        let expected_rank = usize_to_u32(rank).expect("rank fits u32");
        if state_a.lookup_rank(digest) != Some(expected_rank)
            || state_b.lookup_rank(digest) != Some(expected_rank)
        {
            return FailureClass::PkiOracleRankMismatch;
        }
        let expected_height = snap.reg_heights[rank];
        if let Some(bs) = state_a.block_state(expected_height) {
            if bs.total_entries_count <= expected_rank {
                return FailureClass::PkiOracleRegHeightMismatch;
            }
            if expected_height > oracle.activation_height()
                && let Some(prev_bs) = state_a.block_state(expected_height - 1)
                && prev_bs.total_entries_count > expected_rank
            {
                return FailureClass::PkiOracleRegHeightMismatch;
            }
        }
    }
    assert!(state_a.running_hash() == snap.running_hash);
    FailureClass::None
}

fn check_discovery_oracle_equivalence(
    state_a: &DiscoveryStateMachine,
    state_b: &DiscoveryStateMachine,
    oracle: &DiscoveryGenesisOracle,
) -> FailureClass {
    if state_a.total_entries_count() != state_b.total_entries_count()
        || state_a.total_overflow_count() != state_b.total_overflow_count()
        || state_a.running_hash() != state_b.running_hash()
    {
        return FailureClass::DiscoveryPublisherDivergence;
    }
    if oracle.blocks().is_empty() {
        return FailureClass::None;
    }
    let snap = oracle.recompute();
    assert!(!snap.epochs.is_empty());
    if state_a.total_entries_count() != snap.total_entries_count {
        return FailureClass::DiscoveryOracleEntryCountMismatch;
    }
    if state_a.total_overflow_count() != snap.total_overflow_count {
        return FailureClass::DiscoveryOracleOverflowMismatch;
    }
    if state_a.running_hash() != snap.running_hash {
        return FailureClass::DiscoveryOracleRunningHashMismatch;
    }
    if state_a.active_epochs_count() != usize_to_u32(snap.epochs.len()).expect("len fits") {
        return FailureClass::DiscoveryOracleEpochBoundsMismatch;
    }
    for ep in &snap.epochs {
        let Ok((start_h, end_h, closed)) = state_a.epoch_bounds(ep.epoch_id) else {
            return FailureClass::DiscoveryOracleEpochBoundsMismatch;
        };
        if start_h != ep.start_height || end_h != ep.end_height || closed != ep.closed {
            return FailureClass::DiscoveryOracleEpochBoundsMismatch;
        }
    }
    assert!(state_a.running_hash() == snap.running_hash);
    FailureClass::None
}

fn replay_pki_chunks(
    state_a: &mut RegistryStateMachine,
    state_b: &mut RegistryStateMachine,
    oracle: &mut PkiGenesisOracle,
    blocks: &[SimBlock],
) -> bool {
    assert!(!blocks.is_empty());
    let mut idx = 0usize;
    while idx < blocks.len() {
        let chunk = (blocks.len() - idx).min(u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX));
        let slice = &blocks[idx..idx + chunk];
        let act_vecs: Vec<Vec<BlockAction<'_>>> =
            slice.iter().map(SimBlock::as_block_actions).collect();
        let replay: Vec<ReplayBlock<'_>> = slice
            .iter()
            .zip(act_vecs.iter())
            .map(|(b, acts)| ReplayBlock {
                height: b.height,
                block_hash: b.block_hash,
                actions: acts,
            })
            .collect();
        if state_a.replay_blocks_tick(&replay).is_err()
            || state_b.replay_blocks_tick(&replay).is_err()
        {
            return false;
        }
        for b in slice {
            oracle.push_block(b.clone());
        }
        idx += chunk;
    }
    assert!(idx == blocks.len());
    !state_a.is_catching_up() && !state_b.is_catching_up()
}

/// Runs a malformed/rejected probe against `RegistryStateMachine` and returns `true` iff the
/// call was rejected with the expected error AND every observable state field remained untouched.
pub fn probe_pki_non_mutation(
    state: &mut RegistryStateMachine,
    kind: MalformedProbeKind,
    activation_height: u32,
) -> bool {
    let pre_height = state.current_height();
    let pre_hash = state.current_block_hash();
    let pre_entries = state.total_entries_count();
    let pre_running = state.running_hash();
    let pre_catching = state.is_catching_up();
    assert!(pre_running.len() == 32);

    let rejected = eval_pki_malformed_probe(state, kind, activation_height, pre_height);
    let unchanged = state.current_height() == pre_height
        && state.current_block_hash() == pre_hash
        && state.total_entries_count() == pre_entries
        && state.running_hash() == pre_running
        && state.is_catching_up() == pre_catching;
    assert!(state.running_hash().len() == 32);
    rejected && unchanged
}

fn eval_pki_malformed_probe(
    state: &mut RegistryStateMachine,
    kind: MalformedProbeKind,
    activation_height: u32,
    pre_height: Option<u32>,
) -> bool {
    let next_h = pre_height.map_or(activation_height, |h| h + 1);
    let dummy_hash = [0xaa; 32];
    assert!(next_h >= activation_height);
    assert!(dummy_hash.len() == 32);

    match kind {
        MalformedProbeKind::NonContiguousBlockHeight => matches!(
            state.ingest_block(next_h + 2, dummy_hash, &[]),
            Err(StateError::NonContiguousBlockHeight { .. }
                | StateError::FirstBlockAboveActivation { .. })
        ),
        MalformedProbeKind::NonCanonicalActionOrder => {
            let acts = [
                BlockAction {
                    tx_index: 2,
                    action_index: 1,
                    opaque_bytes: b"ZKR2",
                },
                BlockAction {
                    tx_index: 2,
                    action_index: 0,
                    opaque_bytes: b"ZKR2",
                },
            ];
            matches!(
                state.ingest_block(next_h, dummy_hash, &acts),
                Err(StateError::NonCanonicalActionOrder { .. })
            )
        }
        MalformedProbeKind::OversizedBlockOpaqueBytes
        | MalformedProbeKind::OversizedSingleAction
        | MalformedProbeKind::TooManyBlockActions => {
            eval_pki_size_probe(state, kind, next_h, dummy_hash)
        }
        MalformedProbeKind::ReorgBeyondFinality => eval_pki_reorg_probe(state, pre_height, true),
        MalformedProbeKind::ReorgCommonAncestorAboveTip => {
            eval_pki_reorg_probe(state, pre_height, false)
        }
    }
}

fn eval_pki_size_probe(
    state: &mut RegistryStateMachine,
    kind: MalformedProbeKind,
    next_h: u32,
    dummy_hash: [u8; 32],
) -> bool {
    assert!(dummy_hash.len() == 32);
    let ok = match kind {
        MalformedProbeKind::OversizedBlockOpaqueBytes => {
            let big = vec![0x55u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX)];
            let count = (BLOCK_OPAQUE_BYTES_MAX / ACTION_OPAQUE_BYTES_MAX) + 1;
            let actions: Vec<BlockAction<'_>> = (1..=count)
                .map(|tx| BlockAction {
                    tx_index: tx,
                    action_index: 0,
                    opaque_bytes: &big,
                })
                .collect();
            matches!(
                state.ingest_block(next_h, dummy_hash, &actions),
                Err(StateError::BlockOpaqueBytesExceeded { .. })
            )
        }
        MalformedProbeKind::OversizedSingleAction => {
            let too_big = vec![0x77u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX) + 1];
            let actions = [BlockAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: &too_big,
            }];
            matches!(
                state.ingest_nu9_block(next_h, dummy_hash, &actions),
                Err(StateError::InvalidDeliveryBounds)
            )
        }
        MalformedProbeKind::TooManyBlockActions => {
            let count = ZIP218_BLOCK_ACTIONS_MAX + 1;
            let actions: Vec<BlockAction<'_>> = (1..=count)
                .map(|tx| BlockAction {
                    tx_index: tx,
                    action_index: 0,
                    opaque_bytes: b"x",
                })
                .collect();
            matches!(
                state.ingest_nu9_block(next_h, dummy_hash, &actions),
                Err(StateError::InvalidDeliveryBounds)
            )
        }
        _ => false,
    };
    assert!(next_h >= 1);
    ok
}

fn eval_pki_reorg_probe(
    state: &mut RegistryStateMachine,
    pre_height: Option<u32>,
    beyond_finality: bool,
) -> bool {
    const { assert!(FINALITY_DEPTH_BLOCKS == 1_000) };
    let ok = match pre_height {
        None => matches!(state.reorg_to(0), Err(StateError::NoBlocksIngested)),
        Some(tip) if beyond_finality && tip > FINALITY_DEPTH_BLOCKS => matches!(
            state.reorg_to(tip - FINALITY_DEPTH_BLOCKS - 1),
            Err(StateError::ReorgExceedsFinalityDepth { .. })
        ),
        Some(tip) => matches!(
            state.reorg_to(tip + 1),
            Err(StateError::CommonAncestorAboveTip { .. })
        ),
    };
    assert!(state.current_height() == pre_height);
    ok
}

/// Runs a malformed/rejected probe against `DiscoveryStateMachine` and returns `true` iff the
/// call was rejected AND every observable state field remained strictly unmutated.
pub fn probe_discovery_non_mutation(
    state: &mut DiscoveryStateMachine,
    kind: MalformedProbeKind,
    activation_height: u32,
) -> bool {
    let pre_height = state.last_height();
    let pre_hash = state.last_block_hash();
    let pre_entries = state.total_entries_count();
    let pre_overflow = state.total_overflow_count();
    let pre_running = state.running_hash();
    let pre_epochs = state.active_epochs_count();
    let pre_catching = state.is_catching_up();
    assert!(pre_running.len() == 32);

    let rejected = eval_discovery_malformed_probe(state, kind, activation_height, pre_height);
    let unchanged = state.last_height() == pre_height
        && state.last_block_hash() == pre_hash
        && state.total_entries_count() == pre_entries
        && state.total_overflow_count() == pre_overflow
        && state.running_hash() == pre_running
        && state.active_epochs_count() == pre_epochs
        && state.is_catching_up() == pre_catching;
    assert!(state.running_hash().len() == 32);
    rejected && unchanged
}

fn eval_discovery_malformed_probe(
    state: &mut DiscoveryStateMachine,
    kind: MalformedProbeKind,
    activation_height: u32,
    pre_height: Option<u32>,
) -> bool {
    let next_h = pre_height.map_or(activation_height, |h| h + 1);
    let dummy_hash = [0xbb; 32];
    assert!(next_h >= activation_height);
    assert!(dummy_hash.len() == 32);

    match kind {
        MalformedProbeKind::NonContiguousBlockHeight => pre_height.is_none_or(|_| {
            matches!(
                state.ingest_block(next_h + 2, dummy_hash, &[]),
                Err(DiscoveryError::InvalidHeight { .. })
            )
        }),
        MalformedProbeKind::NonCanonicalActionOrder => {
            let actions = [
                DiscoveryBlockAction {
                    tx_index: 3,
                    action_index: 1,
                    opaque_bytes: b"bad".to_vec(),
                },
                DiscoveryBlockAction {
                    tx_index: 3,
                    action_index: 0,
                    opaque_bytes: b"bad".to_vec(),
                },
            ];
            matches!(
                state.ingest_block(next_h, dummy_hash, &actions),
                Err(DiscoveryError::NonCanonicalActionOrder { .. })
            )
        }
        MalformedProbeKind::OversizedBlockOpaqueBytes => {
            let count = (ZIP218_BLOCK_DELIVERY_BYTES_MAX / ACTION_OPAQUE_BYTES_MAX) + 1;
            let actions: Vec<DiscoveryBlockAction> = (1..=count)
                .map(|tx| DiscoveryBlockAction {
                    tx_index: tx,
                    action_index: 0,
                    opaque_bytes: vec![0x44u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX)],
                })
                .collect();
            matches!(
                state.ingest_block(next_h, dummy_hash, &actions),
                Err(DiscoveryError::BlockOpaqueBytesExceeded { .. })
            )
        }
        MalformedProbeKind::OversizedSingleAction | MalformedProbeKind::TooManyBlockActions => {
            let actions = [DiscoveryBlockAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: vec![0x66u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX) + 1],
            }];
            matches!(
                state.ingest_block(next_h, dummy_hash, &actions),
                Err(DiscoveryError::ActionOpaqueBytesExceeded { .. })
            )
        }
        MalformedProbeKind::ReorgBeyondFinality => {
            eval_discovery_reorg_probe(state, pre_height, true)
        }
        MalformedProbeKind::ReorgCommonAncestorAboveTip => {
            eval_discovery_reorg_probe(state, pre_height, false)
        }
    }
}

fn eval_discovery_reorg_probe(
    state: &mut DiscoveryStateMachine,
    pre_height: Option<u32>,
    beyond_finality: bool,
) -> bool {
    const { assert!(FINALITY_DEPTH_BLOCKS == 1_000) };
    let ok = match pre_height {
        Some(tip) if beyond_finality && tip > FINALITY_DEPTH_BLOCKS => matches!(
            state.reorg_to(tip - FINALITY_DEPTH_BLOCKS - 1),
            Err(DiscoveryError::ReorgBeyondFinality { .. })
        ),
        Some(tip) => matches!(
            state.reorg_to(tip + 1),
            Err(DiscoveryError::InvalidReorgAncestor { .. })
        ),
        None => matches!(
            state.reorg_to(0),
            Err(DiscoveryError::InvalidReorgAncestor { .. })
        ),
    };
    assert!(state.last_height() == pre_height);
    ok
}

fn to_disc_actions(block: &SimBlock) -> Vec<DiscoveryBlockAction> {
    assert!(block.height >= 1);
    let out: Vec<DiscoveryBlockAction> = block
        .actions
        .iter()
        .map(|a| DiscoveryBlockAction {
            tx_index: a.tx_index,
            action_index: a.action_index,
            opaque_bytes: a.opaque_bytes.clone(),
        })
        .collect();
    assert!(out.len() == block.actions.len());
    out
}
