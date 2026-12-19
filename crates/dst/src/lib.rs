//! Zero-wall-clock, zero-OS-I/O, single-threaded 64-bit-seed TigerStyle deterministic simulation
//! testing (`ironwood-dst`) for the Ironwood PKI PIR, Payment Discovery PIR, and Benefactor Relay
//! stack.
//!
//! Two complementary harnesses are provided:
//! - [`powercut`]: In-memory sector/file [`powercut::FaultStore`] and durable journal/snapshot
//!   wrapper around both `RegistryStateMachine` and `DiscoveryStateMachine`, injecting torn writes,
//!   `ENOSPC`, sync failures, read failures, unflushed-drop crashes, and reordered durability
//!   crashes across multi-block + reorg schedules and asserting byte-for-byte genesis-replay parity
//!   and tear-free reader visibility.
//! - [`network_dst`]: Full-stack adversarial in-memory network connecting a forked chain generator,
//!   two independent PKI + Discovery publishers, a Benefactor Relay, and online + cold seed-restore
//!   wallets, asserting safety (zero silent corruption), privacy-schedule invariants, and
//!   post-healing convergence/liveness every tick.

pub mod network_dst;
pub mod powercut;
pub mod prng;
