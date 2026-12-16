//! Independent Rust NU9 v7 Ironwood delivery differential oracle for
//! `tools/fuzz/diff_nu9_delivery.py`.
//!
//! Reads raw transaction file paths (one CLI arg or newline-delimited stdin paths)
//! and prints one TSV line per case:
//!   decode_ok \t bundle_variant \t delivery_len \t delivery_digest \t txid \t
//!   zip317_rev4_logical_actions \t conventional_fee \t
//!   pki_valid \t pki_malformed \t pki_ignored \t disc_valid \t disc_ignored \t reason

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use blake2b_simd::Params;
use ironwood_pki_discovery::chain::rpc_delivery;
use ironwood_pki_protocol::{
    DiscoveryActionOutcome, IRONWOOD_BUNDLE_TYPE, IRONWOOD_DELIVERY_VARIANT_REGTEST,
    MAX_DELIVERY_LEN, NU9_BRANCH_ID_REGTEST, RegistrationActionOutcome, ZIP218_BLOCK_ACTIONS_MAX,
    ZIP317_MARGINAL_FEE_ZAT, ironwood_delivery_digest_from_entries, parse_discovery_action,
    parse_registration_action, zip317_delivery_logical_actions,
};
use serde_json::json;

const MAX_CASES: u32 = 200_000;
const MAX_BLOCK_BYTES: usize = 2_000_000;
const MAX_MONEY: i64 = 21_000_000 * 100_000_000;
const HEADER_WORD: u32 = 0x8000_0007;
const VERSION_GROUP_ID: u32 = 0x8787_a320;
const NU8_BRANCH_ID: u32 = 0x42e1_3092;
const NU9_BRANCH_ID: u32 = NU9_BRANCH_ID_REGTEST;
const MAX_BUNDLE_ID: u32 = 0x0200_0000;
const MAX_INPUT_COUNT: u32 = 65_536;
const MAX_EXPIRY_HEIGHT: u32 = 499_999_999;
const MAX_COINBASE_DATA: usize = 94;
const MAX_PQ_INPUT_SCRIPT: usize = 170 * 1024;
const PQ_FORMAT_0: u8 = 0;
const PQ_SCHEME_BONSAI: u8 = 1;
const ORCHARD_FLAG_MASK: u8 = 0x03;
const IRONWOOD_FLAG_MASK: u8 = 0x07;
const HALO2_PROOF_BASE: usize = 2_720;
const HALO2_PROOF_PER_ACTION: usize = 2_272;
const GRACE_ACTIONS: u32 = 2;
const PQ_LEGACY_INPUT_MULTIPLIER: u64 = 5;
const PQ_INPUT_WEIGHT_DENOMINATOR: u64 = 800;
const P2PKH_OUTPUT_SIZE: u64 = 34;
const PQ_OUTPUT_BYTES: u64 = 42;

const BUNDLE_TRANSPARENT: u32 = 0;
const BUNDLE_COINBASE: u32 = 1;
const BUNDLE_SAPLING: u32 = 2;
const BUNDLE_ORCHARD: u32 = 3;
const BUNDLE_IRONWOOD: u32 = IRONWOOD_BUNDLE_TYPE;
const BUNDLE_FEE: u32 = 5;
const BUNDLE_NSM: u32 = 6;
const DELIVERY_VARIANT: u32 = IRONWOOD_DELIVERY_VARIANT_REGTEST;

type Hash = [u8; 32];
type DeliveryCounts = (u32, u32, u32, u32, u32);
type DeltaEntries = Vec<(BundleId, i64)>;
type BundleEntries<'a> = Vec<(BundleId, &'a [u8])>;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct BundleId {
    bundle_type: u32,
    variant: u32,
}

impl BundleId {
    fn is_registered(self) -> bool {
        assert!(self.bundle_type <= MAX_BUNDLE_ID);
        assert!(self.variant <= MAX_BUNDLE_ID);
        (self.bundle_type == BUNDLE_IRONWOOD && self.variant == DELIVERY_VARIANT)
            || (self.variant == 0 && self.bundle_type <= BUNDLE_NSM)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err("Limit");
        }
        let r = Self { bytes, pos: 0 };
        assert!(r.pos == 0);
        assert!(r.left() == bytes.len());
        Ok(r)
    }

    fn left(&self) -> usize {
        assert!(self.pos <= self.bytes.len());
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let before = self.left();
        if n > before {
            return Err("Truncated");
        }
        let start = self.pos;
        self.pos += n;
        assert!(self.left() == before - n);
        assert!(self.pos == start + n);
        Ok(&self.bytes[start..self.pos])
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        let before = self.pos;
        let b = self.take(1)?;
        assert!(b.len() == 1);
        assert!(self.pos == before + 1);
        Ok(b[0])
    }

    fn read_u16(&mut self) -> Result<u16, &'static str> {
        let before = self.pos;
        let s = self.take(2)?;
        assert!(s.len() == 2);
        assert!(self.pos == before + 2);
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let before = self.pos;
        let s = self.take(4)?;
        assert!(s.len() == 4);
        assert!(self.pos == before + 4);
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let before = self.pos;
        let s = self.take(8)?;
        assert!(s.len() == 8);
        assert!(self.pos == before + 8);
        Ok(u64::from_le_bytes(s.try_into().expect("8 bytes")))
    }

    fn read_i64(&mut self) -> Result<i64, &'static str> {
        let before = self.pos;
        let s = self.take(8)?;
        assert!(s.len() == 8);
        assert!(self.pos == before + 8);
        Ok(i64::from_le_bytes(s.try_into().expect("8 bytes")))
    }

    fn read_compact(&mut self) -> Result<u64, &'static str> {
        let start = self.pos;
        let tag = self.read_u8()?;
        let (val, expected_len) = match tag {
            0..=252 => (u64::from(tag), 1usize),
            253 => (u64::from(self.read_u16()?), 3usize),
            254 => (u64::from(self.read_u32()?), 5usize),
            255 => (self.read_u64()?, 9usize),
        };
        assert!(self.pos - start == expected_len);
        if compact_len(val) != expected_len {
            return Err("NonCanonical");
        }
        assert!(expected_len <= 9);
        Ok(val)
    }

    fn read_count(&mut self, stride: usize) -> Result<u32, &'static str> {
        assert!(stride > 0);
        let n = self.read_compact()?;
        if n > (self.left() / stride) as u64 {
            return Err("Truncated");
        }
        let count = u32::try_from(n).map_err(|_| "Truncated")?;
        assert!((count as usize) * stride <= self.left());
        Ok(count)
    }

    fn read_vector(&mut self, stride: usize) -> Result<&'a [u8], &'static str> {
        assert!(stride > 0);
        let count = self.read_count(stride)? as usize;
        let out = self.take(count * stride)?;
        assert!(out.len() == count * stride);
        Ok(out)
    }

    fn read_bundle_id(&mut self) -> Result<BundleId, &'static str> {
        let btype = self.read_compact()?;
        if btype > u64::from(MAX_BUNDLE_ID) {
            return Err("IdRange");
        }
        let variant = self.read_compact()?;
        if variant > u64::from(MAX_BUNDLE_ID) {
            return Err("IdRange");
        }
        let id = BundleId {
            bundle_type: btype as u32,
            variant: variant as u32,
        };
        assert!(id.bundle_type <= MAX_BUNDLE_ID);
        assert!(id.variant <= MAX_BUNDLE_ID);
        Ok(id)
    }
}

fn compact_len(val: u64) -> usize {
    let len = match val {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    };
    assert!((1..=9).contains(&len));
    assert!((len == 1) == (val <= 252));
    len
}

fn write_compact(dst: &mut Vec<u8>, val: u64) {
    let before = dst.len();
    match val {
        0..=252 => dst.push(val as u8),
        253..=0xffff => {
            dst.push(253);
            dst.extend_from_slice(&(val as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            dst.push(254);
            dst.extend_from_slice(&(val as u32).to_le_bytes());
        }
        _ => {
            dst.push(255);
            dst.extend_from_slice(&val.to_le_bytes());
        }
    }
    assert!(dst.len() - before == compact_len(val));
}

fn blake2b_personal(personal: &[u8; 16], parts: &[&[u8]]) -> Hash {
    assert!(personal.len() == 16);
    let mut state = Params::new().hash_length(32).personal(personal).to_state();
    for part in parts {
        state.update(part);
    }
    let out: Hash = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("32-byte BLAKE2b-256");
    assert!(out.len() == 32);
    out
}

#[derive(Default)]
struct Deltas {
    transparent: i64,
    coinbase: i64,
    sapling: i64,
    orchard: i64,
    ironwood: i64,
    fee: i64,
    nsm: i64,
    opaque_count: u32,
    has_out_of_range: bool,
}

impl Deltas {
    fn sum(&self) -> i128 {
        assert!(self.opaque_count <= MAX_BUNDLE_ID);
        i128::from(self.transparent)
            + i128::from(self.coinbase)
            + i128::from(self.sapling)
            + i128::from(self.orchard)
            + i128::from(self.ironwood)
            + i128::from(self.fee)
            + i128::from(self.nsm)
    }
}

#[derive(Default)]
struct Transparent<'a> {
    present: bool,
    auth_present: bool,
    input_count: u32,
    inputs: &'a [u8],
    output_count: u32,
    outputs: &'a [u8],
    output_value: u64,
    output_value_overflow: bool,
    pq_input_count: u32,
    pq_inputs: &'a [u8],
    pq_output_count: u32,
    pq_output_value: u64,
    pq_output_overflow: bool,
    pq_effects_raw: &'a [u8],
    has_lock_time: bool,
    lock_time: u32,
    legacy_auth_raw: &'a [u8],
    pq_auth_raw: &'a [u8],
    max_pq_script_len: usize,
    has_non_v0_sighash: bool,
}

impl Transparent<'_> {
    fn has_inputs(&self) -> bool {
        assert!(self.inputs.len() == self.input_count as usize * 40);
        assert!(self.pq_inputs.len() == self.pq_input_count as usize * 40);
        self.input_count > 0 || self.pq_input_count > 0
    }
}

#[derive(Default)]
struct Coinbase<'a> {
    present: bool,
    raw: &'a [u8],
    block_height: u32,
    block_subsidy: u64,
    lockbox_total: u64,
    fields_valid: bool,
    has_unassigned_lockbox: bool,
}

#[derive(Default)]
struct Sapling<'a> {
    present: bool,
    auth_present: bool,
    spend_count: u32,
    spends: &'a [u8],
    output_count: u32,
    outputs: &'a [u8],
    has_non_v0_sighash: bool,
}

struct Delivery<'a> {
    len: u32,
    entries: Vec<&'a [u8]>,
}

#[derive(Default)]
struct Actions<'a> {
    present: bool,
    auth_present: bool,
    count: u32,
    items: &'a [u8],
    flags: u8,
    proof_len: usize,
    delivery: Option<Delivery<'a>>,
    has_non_v0_sighash: bool,
}

struct Envelope<'a> {
    header: &'a [u8],
    branch: u32,
    expiry: u32,
    deltas_raw: &'a [u8],
    delta_entries: Vec<(BundleId, i64)>,
    effect_entries: Vec<(BundleId, &'a [u8])>,
    auth_entries: Vec<(BundleId, &'a [u8])>,
    has_coinbase_type: bool,
}

#[derive(Default)]
struct DecodedBundles<'a> {
    deltas: Deltas,
    transparent: Transparent<'a>,
    coinbase: Coinbase<'a>,
    sapling: Sapling<'a>,
    orchard: Actions<'a>,
    ironwood: Actions<'a>,
    opaque_effect_count: u32,
    opaque_auth_count: u32,
    unexpected_map_count: u32,
}

struct ParsedOutcome {
    bundle_variant: Option<u32>,
    delivery_len: u32,
    delivery_digest: Option<Hash>,
    txid_display: String,
    logical_actions: u32,
    conventional_fee: u64,
    counts: DeliveryCounts,
}

fn read_sighash_is_v0(r: &mut Reader<'_>) -> Result<(u8, bool), &'static str> {
    let body = r.read_vector(1)?;
    if body.is_empty() {
        return Err("SighashInfo");
    }
    let variant = body[0];
    let is_v0 = body.len() == 1 && variant == 0;
    assert!(!body.is_empty());
    assert!(!is_v0 || variant == 0);
    Ok((variant, is_v0))
}

fn read_input_list<'a>(r: &mut Reader<'a>) -> Result<(u32, &'a [u8]), &'static str> {
    let count_raw = r.read_compact()?;
    if count_raw > u64::from(MAX_INPUT_COUNT) {
        return Err("InputLimit");
    }
    if count_raw > (r.left() / 40) as u64 {
        return Err("Truncated");
    }
    let count = count_raw as u32;
    let raw = r.take(count as usize * 40)?;
    assert!(count <= MAX_INPUT_COUNT);
    assert!(raw.len() == count as usize * 40);
    Ok((count, raw))
}

fn decode_pq_effects<'a>(
    sub: &mut Reader<'a>,
    out: &mut Transparent<'a>,
) -> Result<(), &'static str> {
    let pq_start = sub.pos;
    let (pq_in_count, pq_in_raw) = read_input_list(sub)?;
    out.pq_input_count = pq_in_count;
    out.pq_inputs = pq_in_raw;
    out.pq_output_count = sub.read_count(42)?;
    let money_max = MAX_MONEY as u64;
    for _ in 0..out.pq_output_count {
        let value = sub.read_u64()?;
        if value > money_max {
            return Err("Money");
        }
        let format = sub.read_u8()?;
        let scheme = sub.read_u8()?;
        if format != PQ_FORMAT_0 || scheme != PQ_SCHEME_BONSAI {
            return Err("PqParameters");
        }
        let _commitment = sub.take(32)?;
        let (sum, ovf) = out.pq_output_value.overflowing_add(value);
        out.pq_output_value = sum;
        if ovf {
            out.pq_output_overflow = true;
        }
    }
    out.pq_effects_raw = &sub.bytes[pq_start..sub.pos];
    assert!(out.pq_effects_raw.len() >= 2);
    assert!(out.pq_inputs.len() == out.pq_input_count as usize * 40);
    Ok(())
}

fn decode_transparent_effects<'a>(payload: &'a [u8]) -> Result<Transparent<'a>, &'static str> {
    let mut sub = Reader::new(payload)?;
    let mut out = Transparent {
        present: true,
        ..Transparent::default()
    };
    let (in_count, in_raw) = read_input_list(&mut sub)?;
    out.input_count = in_count;
    out.inputs = in_raw;
    out.output_count = sub.read_count(9)?;
    let outs_start = sub.pos;
    for _ in 0..out.output_count {
        let value = sub.read_i64()?;
        if !(0..=MAX_MONEY).contains(&value) {
            return Err("Money");
        }
        let _script = sub.read_vector(1)?;
        let (sum, ovf) = out.output_value.overflowing_add(value as u64);
        out.output_value = sum;
        if ovf {
            out.output_value_overflow = true;
        }
    }
    out.outputs = &sub.bytes[outs_start..sub.pos];
    decode_pq_effects(&mut sub, &mut out)?;
    let total = u64::from(out.input_count)
        + u64::from(out.output_count)
        + u64::from(out.pq_input_count)
        + u64::from(out.pq_output_count);
    if total == 0 {
        return Err("EmptyBundle");
    }
    if out.has_inputs() {
        out.has_lock_time = true;
        out.lock_time = sub.read_u32()?;
    }
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    assert!(out.has_lock_time == out.has_inputs());
    assert!(out.present);
    Ok(out)
}

fn decode_transparent_auth<'a>(
    out: &mut Transparent<'a>,
    payload: &'a [u8],
) -> Result<(), &'static str> {
    assert!(out.present);
    let mut sub = Reader::new(payload)?;
    let legacy_start = sub.pos;
    for _ in 0..out.input_count {
        let (_, is_v0) = read_sighash_is_v0(&mut sub)?;
        if !is_v0 {
            out.has_non_v0_sighash = true;
        }
        let _script_sig = sub.read_vector(1)?;
    }
    out.legacy_auth_raw = &sub.bytes[legacy_start..sub.pos];
    let pq_start = sub.pos;
    for _ in 0..out.pq_input_count {
        let (_, is_v0) = read_sighash_is_v0(&mut sub)?;
        if !is_v0 {
            out.has_non_v0_sighash = true;
        }
        let script_sig = sub.read_vector(1)?;
        if script_sig.len() > out.max_pq_script_len {
            out.max_pq_script_len = script_sig.len();
        }
    }
    out.pq_auth_raw = &sub.bytes[pq_start..sub.pos];
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    out.auth_present = true;
    assert!(out.legacy_auth_raw.len() + out.pq_auth_raw.len() == payload.len());
    Ok(())
}

fn decode_coinbase_lockboxes(
    sub: &mut Reader<'_>,
    cb: &mut Coinbase<'_>,
    money_max: u64,
) -> Result<(), &'static str> {
    assert!(cb.present);
    let lockbox_count = sub.read_count(9)?;
    let mut prev_id: u32 = 0;
    for idx in 0..lockbox_count {
        let id_raw = sub.read_compact()?;
        if id_raw > u64::from(MAX_BUNDLE_ID) {
            return Err("IdRange");
        }
        let id = id_raw as u32;
        let value = sub.read_u64()?;
        if idx > 0 && id <= prev_id {
            cb.fields_valid = false;
        }
        prev_id = id;
        if id > 1 {
            cb.has_unassigned_lockbox = true;
        }
        if value == 0 || value > money_max {
            cb.fields_valid = false;
        }
        let (sum, ovf) = cb.lockbox_total.overflowing_add(value);
        cb.lockbox_total = sum;
        if ovf || cb.lockbox_total > cb.block_subsidy {
            cb.fields_valid = false;
        }
    }
    assert!(money_max == MAX_MONEY as u64);
    Ok(())
}

fn decode_coinbase_effects<'a>(payload: &'a [u8]) -> Result<Coinbase<'a>, &'static str> {
    let mut sub = Reader::new(payload)?;
    let mut cb = Coinbase {
        present: true,
        raw: payload,
        fields_valid: true,
        ..Coinbase::default()
    };
    cb.block_height = sub.read_u32()?;
    cb.block_subsidy = sub.read_u64()?;
    let money_max = MAX_MONEY as u64;
    if cb.block_height == 0 || cb.block_subsidy > money_max {
        cb.fields_valid = false;
    }
    decode_coinbase_lockboxes(&mut sub, &mut cb, money_max)?;
    let data = sub.read_vector(1)?;
    if data.len() > MAX_COINBASE_DATA {
        cb.fields_valid = false;
    }
    let signal_count = sub.read_count(2)?;
    let signals = sub.take(signal_count as usize * 2)?;
    let mut prev_code = 0u8;
    for idx in 0..signal_count as usize {
        let code = signals[idx * 2];
        if idx > 0 && code <= prev_code {
            cb.fields_valid = false;
        }
        prev_code = code;
    }
    if signal_count > 0 {
        let _poll_digest = sub.take(16)?;
    }
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    assert!(cb.present);
    assert!(cb.raw.len() == payload.len());
    Ok(cb)
}

fn decode_sapling_effects<'a>(payload: &'a [u8]) -> Result<Sapling<'a>, &'static str> {
    let mut sub = Reader::new(payload)?;
    let spends = sub.read_vector(96)?;
    let outputs = sub.read_vector(756)?;
    let spend_count = (spends.len() / 96) as u32;
    let output_count = (outputs.len() / 756) as u32;
    if spend_count + output_count == 0 {
        return Err("EmptyBundle");
    }
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    assert!(spends.len() == spend_count as usize * 96);
    assert!(outputs.len() == output_count as usize * 756);
    Ok(Sapling {
        present: true,
        auth_present: false,
        spend_count,
        spends,
        output_count,
        outputs,
        has_non_v0_sighash: false,
    })
}

fn decode_sapling_auth(out: &mut Sapling<'_>, payload: &[u8]) -> Result<(), &'static str> {
    assert!(out.present);
    let mut sub = Reader::new(payload)?;
    if out.spend_count > 0 {
        let _anchor = sub.take(32)?;
    }
    let _spend_proofs = sub.take(out.spend_count as usize * 192)?;
    for _ in 0..out.spend_count {
        let (_, is_v0) = read_sighash_is_v0(&mut sub)?;
        if !is_v0 {
            out.has_non_v0_sighash = true;
        }
        let _sig = sub.take(64)?;
    }
    let _output_proofs = sub.take(out.output_count as usize * 192)?;
    let (_, is_v0) = read_sighash_is_v0(&mut sub)?;
    if !is_v0 {
        out.has_non_v0_sighash = true;
    }
    let _bind_sig = sub.take(64)?;
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    out.auth_present = true;
    assert!(out.auth_present);
    Ok(())
}

fn decode_actions_effects<'a>(
    payload: &'a [u8],
    has_delivery: bool,
) -> Result<Actions<'a>, &'static str> {
    let mut sub = Reader::new(payload)?;
    let items = sub.read_vector(820)?;
    let count = (items.len() / 820) as u32;
    if count == 0 {
        return Err("EmptyBundle");
    }
    let flags = sub.read_u8()?;
    let delivery = if has_delivery {
        let size = sub.read_compact()?;
        if size == 0 || size > u64::from(MAX_DELIVERY_LEN) {
            return Err("DeliveryLength");
        }
        let len = size as u32;
        let total = count.checked_mul(len).ok_or("PayloadLength")? as usize;
        let raw = sub.take(total)?;
        let entries = raw.chunks_exact(len as usize).collect::<Vec<_>>();
        assert!(entries.len() == count as usize);
        Some(Delivery { len, entries })
    } else {
        None
    };
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    assert!(count > 0);
    assert!(items.len() == count as usize * 820);
    Ok(Actions {
        present: true,
        auth_present: false,
        count,
        items,
        flags,
        proof_len: 0,
        delivery,
        has_non_v0_sighash: false,
    })
}

fn decode_actions_auth(out: &mut Actions<'_>, payload: &[u8]) -> Result<(), &'static str> {
    assert!(out.present);
    assert!(out.count > 0);
    let mut sub = Reader::new(payload)?;
    let _anchor = sub.take(32)?;
    let proof = sub.read_vector(1)?;
    out.proof_len = proof.len();
    for _ in 0..(out.count as usize + 1) {
        let (variant, is_v0) = read_sighash_is_v0(&mut sub)?;
        if !is_v0 && variant == 0 && out.delivery.is_some() {
            return Err("SighashInfo");
        }
        if !is_v0 {
            out.has_non_v0_sighash = true;
        }
        let _sig = sub.take(64)?;
    }
    if sub.left() != 0 {
        return Err("PayloadLength");
    }
    out.auth_present = true;
    Ok(())
}

fn parse_deltas_map<'a>(
    r: &mut Reader<'a>,
    raw: &'a [u8],
) -> Result<(&'a [u8], DeltaEntries), &'static str> {
    let count = r.read_count(10)?;
    let start = r.pos;
    let mut entries = Vec::with_capacity(count as usize);
    let mut prev_type = 0u32;
    for idx in 0..count {
        let id = r.read_bundle_id()?;
        if idx > 0 && id.bundle_type <= prev_type {
            return Err("UnorderedMap");
        }
        prev_type = id.bundle_type;
        let value = r.read_i64()?;
        if value == 0 {
            return Err("ZeroDelta");
        }
        entries.push((id, value));
    }
    let span = &raw[start..r.pos];
    assert!(entries.len() == count as usize);
    assert!((count == 0) == span.is_empty());
    Ok((span, entries))
}

fn parse_bundle_map<'a>(
    r: &mut Reader<'a>,
    track_coinbase: bool,
) -> Result<(BundleEntries<'a>, bool), &'static str> {
    let count = r.read_count(3)?;
    let mut entries = Vec::with_capacity(count as usize);
    let mut prev_type = 0u32;
    let mut has_coinbase = false;
    for idx in 0..count {
        let id = r.read_bundle_id()?;
        if idx > 0 && id.bundle_type <= prev_type {
            return Err("UnorderedMap");
        }
        prev_type = id.bundle_type;
        if track_coinbase && id.bundle_type == BUNDLE_COINBASE {
            has_coinbase = true;
        }
        let data = r.read_vector(1)?;
        entries.push((id, data));
    }
    assert!(entries.len() == count as usize);
    assert!(!has_coinbase || track_coinbase);
    Ok((entries, has_coinbase))
}

fn check_map_alignment(
    deltas: &[(BundleId, i64)],
    effects: &[(BundleId, &[u8])],
    auths: &[(BundleId, &[u8])],
) -> Result<(), &'static str> {
    let (mut di, mut ei, mut ai) = (0usize, 0usize, 0usize);
    let bound = deltas.len() + effects.len() + auths.len();
    for _ in 0..bound {
        let mut min_type = u32::MAX;
        if di < deltas.len() {
            min_type = min_type.min(deltas[di].0.bundle_type);
        }
        if ei < effects.len() {
            min_type = min_type.min(effects[ei].0.bundle_type);
        }
        if ai < auths.len() {
            min_type = min_type.min(auths[ai].0.bundle_type);
        }
        if min_type == u32::MAX {
            break;
        }
        let mut expected_variant: Option<u32> = None;
        let mut has_effect = false;
        let mut has_auth = false;
        if di < deltas.len() && deltas[di].0.bundle_type == min_type {
            expected_variant = Some(deltas[di].0.variant);
            di += 1;
        }
        if ei < effects.len() && effects[ei].0.bundle_type == min_type {
            has_effect = true;
            if let Some(v) = expected_variant {
                if effects[ei].0.variant != v {
                    return Err("InconsistentVariant");
                }
            } else {
                expected_variant = Some(effects[ei].0.variant);
            }
            ei += 1;
        }
        if ai < auths.len() && auths[ai].0.bundle_type == min_type {
            has_auth = true;
            if let Some(v) = expected_variant
                && auths[ai].0.variant != v
            {
                return Err("InconsistentVariant");
            }
            ai += 1;
        }
        if has_auth && !has_effect {
            return Err("AuthWithoutEffect");
        }
    }
    assert!(di == deltas.len() && ei == effects.len() && ai == auths.len());
    Ok(())
}

fn parse_envelope<'a>(raw: &'a [u8]) -> Result<Envelope<'a>, &'static str> {
    let mut r = Reader::new(raw)?;
    if r.read_u32()? != HEADER_WORD {
        return Err("Version");
    }
    if r.read_u32()? != VERSION_GROUP_ID {
        return Err("Group");
    }
    let branch = r.read_u32()?;
    if branch == 0 {
        return Err("Branch");
    }
    let expiry = r.read_u32()?;
    let header = &raw[0..16];
    let (deltas_raw, delta_entries) = parse_deltas_map(&mut r, raw)?;
    let (effect_entries, has_coinbase_type) = parse_bundle_map(&mut r, true)?;
    let (auth_entries, _) = parse_bundle_map(&mut r, false)?;
    if r.left() != 0 {
        return Err("TrailingData");
    }
    check_map_alignment(&delta_entries, &effect_entries, &auth_entries)?;
    assert!(header.len() == 16);
    assert!(branch != 0);
    Ok(Envelope {
        header,
        branch,
        expiry,
        deltas_raw,
        delta_entries,
        effect_entries,
        auth_entries,
        has_coinbase_type,
    })
}

fn decode_deltas(entries: &[(BundleId, i64)]) -> Deltas {
    assert!(entries.len() <= MAX_BLOCK_BYTES / 10);
    let mut deltas = Deltas::default();
    for &(id, value) in entries {
        if !id.is_registered() {
            deltas.opaque_count += 1;
            continue;
        }
        if !(-MAX_MONEY..=MAX_MONEY).contains(&value) {
            deltas.has_out_of_range = true;
        }
        match id.bundle_type {
            BUNDLE_TRANSPARENT => deltas.transparent = value,
            BUNDLE_COINBASE => deltas.coinbase = value,
            BUNDLE_SAPLING => deltas.sapling = value,
            BUNDLE_ORCHARD => deltas.orchard = value,
            BUNDLE_IRONWOOD => deltas.ironwood = value,
            BUNDLE_FEE => deltas.fee = value,
            BUNDLE_NSM => deltas.nsm = value,
            _ => unreachable!(),
        }
    }
    assert!(deltas.opaque_count as usize <= entries.len());
    deltas
}

fn decode_bundles<'a>(env: &Envelope<'a>) -> Result<DecodedBundles<'a>, &'static str> {
    let mut b = DecodedBundles {
        deltas: decode_deltas(&env.delta_entries),
        ..DecodedBundles::default()
    };
    for &(id, data) in &env.effect_entries {
        match (id.bundle_type, id.variant) {
            (BUNDLE_TRANSPARENT, 0) => b.transparent = decode_transparent_effects(data)?,
            (BUNDLE_COINBASE, 0) => b.coinbase = decode_coinbase_effects(data)?,
            (BUNDLE_SAPLING, 0) => b.sapling = decode_sapling_effects(data)?,
            (BUNDLE_ORCHARD, 0) => b.orchard = decode_actions_effects(data, false)?,
            (BUNDLE_IRONWOOD, 0) => b.ironwood = decode_actions_effects(data, false)?,
            (BUNDLE_IRONWOOD, DELIVERY_VARIANT) => b.ironwood = decode_actions_effects(data, true)?,
            _ => {
                b.opaque_effect_count += 1;
                if id.is_registered() {
                    b.unexpected_map_count += 1;
                }
            }
        }
    }
    for &(id, data) in &env.auth_entries {
        match (id.bundle_type, id.variant) {
            (BUNDLE_TRANSPARENT, 0) => decode_transparent_auth(&mut b.transparent, data)?,
            (BUNDLE_SAPLING, 0) => decode_sapling_auth(&mut b.sapling, data)?,
            (BUNDLE_ORCHARD, 0) => decode_actions_auth(&mut b.orchard, data)?,
            (BUNDLE_IRONWOOD, 0) | (BUNDLE_IRONWOOD, DELIVERY_VARIANT) => {
                decode_actions_auth(&mut b.ironwood, data)?;
            }
            _ => {
                b.opaque_auth_count += 1;
                if id.is_registered() {
                    b.unexpected_map_count += 1;
                }
            }
        }
    }
    assert!(b.opaque_effect_count as usize <= env.effect_entries.len());
    assert!(b.opaque_auth_count as usize <= env.auth_entries.len());
    Ok(b)
}

fn check_transparent_rules(t: &Transparent<'_>, delta: i64) -> Result<(), &'static str> {
    if t.max_pq_script_len > MAX_PQ_INPUT_SCRIPT {
        return Err("PqInputScriptSize");
    }
    if t.output_value_overflow || t.pq_output_overflow {
        return Err("Money");
    }
    let money_max = MAX_MONEY as u64;
    let total_out = t
        .output_value
        .checked_add(t.pq_output_value)
        .filter(|&v| v <= money_max)
        .ok_or("Money")?;
    let delta_i128 = i128::from(delta);
    if delta_i128 < -i128::from(total_out) {
        return Err("BadBalance");
    }
    if !t.has_inputs() && delta_i128 != -i128::from(total_out) {
        return Err("BadBalance");
    }
    let total_in = (t.input_count + t.pq_input_count) as usize;
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(total_in);
    for slice in [t.inputs, t.pq_inputs] {
        for entry in slice.chunks_exact(40) {
            let prev = &entry[0..36];
            if prev[0..32] == [0u8; 32] && prev[32..36] == [0xff; 4] {
                return Err("NullPrevout");
            }
            if !seen.insert(prev) {
                return Err("DuplicatePrevout");
            }
        }
    }
    assert!(seen.len() == total_in);
    assert!(total_out <= money_max);
    Ok(())
}

fn check_actions_bundle(a: &Actions<'_>, delta: i64, ironwood: bool) -> Result<(), &'static str> {
    if !a.present {
        return Ok(());
    }
    assert!(a.count > 0);
    assert!(a.auth_present);
    let allowed = if ironwood {
        IRONWOOD_FLAG_MASK
    } else {
        ORCHARD_FLAG_MASK
    };
    if a.flags & !allowed != 0 || a.flags & 0x03 == 0 {
        return Err("Flags");
    }
    if (a.flags & 1 == 0 && delta > 0) || (a.flags & 2 == 0 && delta < 0) {
        return Err("BadBalance");
    }
    let expected_proof = HALO2_PROOF_BASE + HALO2_PROOF_PER_ACTION * a.count as usize;
    if a.proof_len != expected_proof {
        return Err("ProofLength");
    }
    Ok(())
}

fn validate_bundle_presence(b: &DecodedBundles<'_>) -> Result<(), &'static str> {
    assert!(b.deltas.opaque_count == 0);
    if b.transparent.present {
        if b.transparent.has_inputs() && !b.transparent.auth_present {
            return Err("MissingAuth");
        }
        if !b.transparent.has_inputs() && b.transparent.auth_present {
            return Err("UnexpectedAuth");
        }
    }
    if (b.sapling.present && !b.sapling.auth_present)
        || (b.orchard.present && !b.orchard.auth_present)
        || (b.ironwood.present && !b.ironwood.auth_present)
    {
        return Err("MissingAuth");
    }
    if (b.deltas.transparent != 0 && !b.transparent.present)
        || (b.deltas.coinbase != 0 && !b.coinbase.present)
        || (b.deltas.sapling != 0 && !b.sapling.present)
        || (b.deltas.orchard != 0 && !b.orchard.present)
        || (b.deltas.ironwood != 0 && !b.ironwood.present)
    {
        return Err("DeltaWithoutBundle");
    }
    assert!(!b.ironwood.present || b.ironwood.auth_present);
    Ok(())
}

fn validate_coinbase_and_fee(
    env: &Envelope<'_>,
    b: &DecodedBundles<'_>,
) -> Result<(), &'static str> {
    assert!(!b.deltas.has_out_of_range);
    if !b.coinbase.present {
        if env.has_coinbase_type {
            return Err("CoinbaseRule");
        }
        if env.expiry > MAX_EXPIRY_HEIGHT {
            return Err("Expiry");
        }
        if b.deltas.fee > 0 {
            return Err("BadBalance");
        }
        return Ok(());
    }
    if !b.coinbase.fields_valid {
        return Err("CoinbaseField");
    }
    if b.coinbase.has_unassigned_lockbox || b.deltas.fee < 0 {
        return Err("CoinbaseRule");
    }
    let gross_fees = b.deltas.fee as u64;
    let nsm_contrib = (gross_fees * 6) / 10;
    let expected_delta = i128::from(b.coinbase.block_subsidy)
        - i128::from(b.coinbase.lockbox_total)
        - i128::from(nsm_contrib);
    if i128::from(b.deltas.coinbase) != expected_delta {
        return Err("CoinbaseRule");
    }
    if env.expiry != b.coinbase.block_height {
        return Err("Expiry");
    }
    if b.transparent.has_inputs()
        || b.sapling.spend_count > 0
        || b.sapling.output_count > 0
        || b.orchard.present
        || (b.ironwood.present && (b.ironwood.flags & 1 != 0))
    {
        return Err("CoinbaseRule");
    }
    assert!(b.coinbase.block_height > 0);
    Ok(())
}

fn validate_consensus_rules(
    env: &Envelope<'_>,
    b: &DecodedBundles<'_>,
) -> Result<(), &'static str> {
    if env.branch != NU8_BRANCH_ID && env.branch != NU9_BRANCH_ID {
        return Err("Branch");
    }
    if b.ironwood.delivery.is_some() {
        if env.branch != NU9_BRANCH_ID {
            return Err("UnregisteredBundle");
        }
        if env.has_coinbase_type {
            return Err("CoinbaseRule");
        }
    }
    if b.unexpected_map_count != 0 {
        return Err("UnexpectedBundleMap");
    }
    if b.deltas.opaque_count > 0 || b.opaque_effect_count > 0 || b.opaque_auth_count > 0 {
        return Err("UnregisteredBundle");
    }
    if b.deltas.has_out_of_range {
        return Err("Money");
    }
    if b.transparent.has_non_v0_sighash
        || b.sapling.has_non_v0_sighash
        || b.orchard.has_non_v0_sighash
        || b.ironwood.has_non_v0_sighash
    {
        return Err("SighashInfo");
    }
    validate_bundle_presence(b)?;
    if b.deltas.sapling < 0 || b.deltas.orchard < 0 || b.deltas.nsm > 0 {
        return Err("BadBalance");
    }
    if b.sapling.present
        && ((b.sapling.spend_count == 0 && b.deltas.sapling > 0)
            || (b.sapling.output_count == 0 && b.deltas.sapling < 0))
    {
        return Err("BadBalance");
    }
    check_actions_bundle(&b.orchard, b.deltas.orchard, false)?;
    check_actions_bundle(&b.ironwood, b.deltas.ironwood, true)?;
    validate_coinbase_and_fee(env, b)?;
    check_transparent_rules(&b.transparent, b.deltas.transparent)?;
    let has_inputs = b.coinbase.present
        || b.transparent.has_inputs()
        || b.sapling.spend_count > 0
        || (b.orchard.present && (b.orchard.flags & 1 != 0))
        || (b.ironwood.present && (b.ironwood.flags & 1 != 0));
    if !has_inputs {
        return Err("NoInputs");
    }
    let has_outputs = b.transparent.output_count > 0
        || b.transparent.pq_output_count > 0
        || b.sapling.output_count > 0
        || (b.orchard.present && (b.orchard.flags & 2 != 0))
        || (b.ironwood.present && (b.ironwood.flags & 2 != 0))
        || b.deltas.nsm < 0;
    if !has_outputs {
        return Err("NoOutputs");
    }
    if b.deltas.sum() != 0 {
        return Err("Unbalanced");
    }
    assert!(has_inputs && has_outputs);
    Ok(())
}

fn transparent_effects_digest(t: &Transparent<'_>) -> Hash {
    assert!(t.present);
    assert!(t.inputs.len() == t.input_count as usize * 40);
    let mut prev_h = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdPrevoutHash")
        .to_state();
    let mut seq_h = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSequencHash")
        .to_state();
    for entry in t.inputs.chunks_exact(40) {
        prev_h.update(&entry[0..36]);
        seq_h.update(&entry[36..40]);
    }
    let prevouts: Hash = prev_h.finalize().as_bytes().try_into().expect("32B");
    let sequences: Hash = seq_h.finalize().as_bytes().try_into().expect("32B");
    let outputs = blake2b_personal(b"ZTxIdOutputsHash", &[t.outputs]);
    let pq_effects = blake2b_personal(b"ZTxIdPqTrnspHash", &[t.pq_effects_raw]);
    let mut state = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdTranspaH_v7")
        .to_state();
    state.update(&prevouts);
    state.update(&sequences);
    state.update(&outputs);
    state.update(&pq_effects);
    if t.has_lock_time {
        state.update(&t.lock_time.to_le_bytes());
    }
    state.finalize().as_bytes().try_into().expect("32B")
}

fn sapling_effects_digest(s: &Sapling<'_>) -> Hash {
    assert!(s.present);
    assert!(s.spend_count + s.output_count > 0);
    let mut spends = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSSpendsHash")
        .to_state();
    if s.spend_count > 0 {
        let mut compact = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdSSpendCHash")
            .to_state();
        let mut rest = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdSSpendNH_v6")
            .to_state();
        for spend in s.spends.chunks_exact(96) {
            compact.update(&spend[32..64]);
            rest.update(&spend[0..32]);
            rest.update(&spend[64..96]);
        }
        spends.update(compact.finalize().as_bytes());
        spends.update(rest.finalize().as_bytes());
    }
    let mut outputs = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSOutputHash")
        .to_state();
    if s.output_count > 0 {
        let mut compact = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdSOutC__Hash")
            .to_state();
        let mut memo = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdSOutM__Hash")
            .to_state();
        let mut rest = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdSOutN__Hash")
            .to_state();
        for out in s.outputs.chunks_exact(756) {
            compact.update(&out[32..148]);
            memo.update(&out[148..660]);
            rest.update(&out[0..32]);
            rest.update(&out[660..756]);
        }
        outputs.update(compact.finalize().as_bytes());
        outputs.update(memo.finalize().as_bytes());
        outputs.update(rest.finalize().as_bytes());
    }
    let sp_h = spends.finalize();
    let out_h = outputs.finalize();
    blake2b_personal(b"ZTxIdSaplingH_v7", &[sp_h.as_bytes(), out_h.as_bytes()])
}

fn actions_effects_digest(a: &Actions<'_>, ironwood: bool, delivery_digest: Option<Hash>) -> Hash {
    assert!(a.present && a.count > 0);
    assert!(a.items.len() == a.count as usize * 820);
    let (root_tag, c_tag, m_tag, n_tag) = if ironwood {
        (
            b"ZTxIdIronwd_Hash",
            b"ZTxIdIrnActCH_v6",
            b"ZTxIdIrnActMH_v6",
            b"ZTxIdIrnActNH_v6",
        )
    } else {
        (
            b"ZTxIdOrchardH_v7",
            b"ZTxIdOrcActCHash",
            b"ZTxIdOrcActMHash",
            b"ZTxIdOrcActNHash",
        )
    };
    let mut compact = Params::new().hash_length(32).personal(c_tag).to_state();
    let mut memo = Params::new().hash_length(32).personal(m_tag).to_state();
    let mut rest = Params::new().hash_length(32).personal(n_tag).to_state();
    for action in a.items.chunks_exact(820) {
        compact.update(&action[32..64]);
        compact.update(&action[96..212]);
        memo.update(&action[212..724]);
        rest.update(&action[0..32]);
        rest.update(&action[64..96]);
        rest.update(&action[724..820]);
    }
    let mut root = Params::new().hash_length(32).personal(root_tag).to_state();
    root.update(compact.finalize().as_bytes());
    root.update(memo.finalize().as_bytes());
    root.update(rest.finalize().as_bytes());
    root.update(&[a.flags]);
    if let Some(d_hash) = delivery_digest {
        assert!(ironwood);
        root.update(&d_hash);
    }
    root.finalize().as_bytes().try_into().expect("32B")
}

fn compute_txid_display(
    env: &Envelope<'_>,
    b: &DecodedBundles<'_>,
    delivery_digest: Option<Hash>,
) -> Result<String, &'static str> {
    assert!(env.header.len() == 16);
    assert!(env.branch != 0);
    let header_hash = blake2b_personal(b"ZTxIdHeadersH_v7", &[env.header]);
    let deltas_hash = blake2b_personal(b"ZTxIdVPDeltaHash", &[env.deltas_raw]);
    let mut eff_buf = Vec::new();
    for &(id, _) in &env.effect_entries {
        let b_hash = match (id.bundle_type, id.variant) {
            (BUNDLE_TRANSPARENT, 0) => transparent_effects_digest(&b.transparent),
            (BUNDLE_COINBASE, 0) => blake2b_personal(b"ZTxIdCoinbasHash", &[b.coinbase.raw]),
            (BUNDLE_SAPLING, 0) => sapling_effects_digest(&b.sapling),
            (BUNDLE_ORCHARD, 0) => actions_effects_digest(&b.orchard, false, None),
            (BUNDLE_IRONWOOD, 0) => actions_effects_digest(&b.ironwood, true, None),
            (BUNDLE_IRONWOOD, DELIVERY_VARIANT) => {
                actions_effects_digest(&b.ironwood, true, delivery_digest)
            }
            _ => return Err("MissingDigest"),
        };
        write_compact(&mut eff_buf, u64::from(id.bundle_type));
        write_compact(&mut eff_buf, u64::from(id.variant));
        eff_buf.extend_from_slice(&b_hash);
    }
    let effects_hash = blake2b_personal(b"ZTxIdEffBnd_Hash", &[&eff_buf]);
    let mut tx_personal = *b"ZcashTxHash_0000";
    tx_personal[12..16].copy_from_slice(&env.branch.to_le_bytes());
    let mut txid = blake2b_personal(&tx_personal, &[&header_hash, &deltas_hash, &effects_hash]);
    txid.reverse();
    let display = hex::encode(txid);
    assert!(display.len() == 64);
    Ok(display)
}

fn div_ceil_u64(n: u64, d: u64) -> u32 {
    assert!(d > 0);
    if n == 0 {
        return 0;
    }
    let q = (n - 1) / d + 1;
    assert!(q <= u64::from(u32::MAX));
    q as u32
}

fn compute_zip317_rev4_fee(b: &DecodedBundles<'_>) -> Result<(u32, u64), &'static str> {
    let legacy_in_bytes = (b.transparent.inputs.len() + b.transparent.legacy_auth_raw.len()) as u64;
    let pq_in_bytes = (b.transparent.pq_inputs.len() + b.transparent.pq_auth_raw.len()) as u64;
    let t_in = div_ceil_u64(
        PQ_LEGACY_INPUT_MULTIPLIER * legacy_in_bytes + pq_in_bytes,
        PQ_INPUT_WEIGHT_DENOMINATOR,
    );
    let t_out_bytes = b.transparent.outputs.len() as u64
        + u64::from(b.transparent.pq_output_count) * PQ_OUTPUT_BYTES;
    let t_out = div_ceil_u64(t_out_bytes, P2PKH_OUTPUT_SIZE);
    let transparent_actions = t_in.max(t_out);
    let sapling_actions = b.sapling.spend_count.max(b.sapling.output_count);
    let orchard_actions = b.orchard.count;
    let delivery_len = b.ironwood.delivery.as_ref().map_or(0, |d| d.len);
    let ironwood_actions = if delivery_len > 0 {
        b.ironwood
            .count
            .checked_add(zip317_delivery_logical_actions(
                b.ironwood.count,
                delivery_len,
            ))
            .ok_or("Overflow")?
    } else {
        b.ironwood.count
    };
    let logical_actions = transparent_actions
        .checked_add(sapling_actions)
        .and_then(|v| v.checked_add(orchard_actions))
        .and_then(|v| v.checked_add(ironwood_actions))
        .ok_or("Overflow")?;
    let billable = logical_actions.max(GRACE_ACTIONS);
    let conventional_fee = u64::from(billable)
        .checked_mul(ZIP317_MARGINAL_FEE_ZAT)
        .filter(|&f| f <= MAX_MONEY as u64)
        .ok_or("Overflow")?;
    assert!(billable >= GRACE_ACTIONS);
    assert!(conventional_fee >= u64::from(GRACE_ACTIONS) * ZIP317_MARGINAL_FEE_ZAT);
    Ok((logical_actions, conventional_fee))
}

fn evaluate_delivery_parsers(
    delivery: &Delivery<'_>,
    digest: Hash,
) -> Result<DeliveryCounts, &'static str> {
    assert!(delivery.len >= 1 && delivery.len <= MAX_DELIVERY_LEN);
    assert!(!delivery.entries.is_empty());
    let (mut pki_valid, mut pki_malformed, mut pki_ignored) = (0u32, 0u32, 0u32);
    let (mut disc_valid, mut disc_ignored) = (0u32, 0u32);
    for entry in &delivery.entries {
        let pki_1 = parse_registration_action(entry);
        let pki_2 = parse_registration_action(entry);
        if pki_1 != pki_2 {
            return Err("NonDeterministicPkiParser");
        }
        match pki_1 {
            RegistrationActionOutcome::Valid(_) => pki_valid += 1,
            RegistrationActionOutcome::Malformed(_) => pki_malformed += 1,
            RegistrationActionOutcome::Ignored => pki_ignored += 1,
        }
        let disc_1 = parse_discovery_action(entry);
        let disc_2 = parse_discovery_action(entry);
        if disc_1 != disc_2 {
            return Err("NonDeterministicDiscoveryParser");
        }
        match disc_1 {
            DiscoveryActionOutcome::Valid(_) => disc_valid += 1,
            DiscoveryActionOutcome::Ignored => disc_ignored += 1,
        }
    }
    if delivery.entries.len() <= ZIP218_BLOCK_ACTIONS_MAX as usize {
        let v_delivery: Vec<String> = delivery.entries.iter().map(hex::encode).collect();
        let actions_stub: Vec<serde_json::Value> =
            (0..delivery.entries.len()).map(|_| json!({})).collect();
        let iw_json = json!({
            "bundleVariant": DELIVERY_VARIANT,
            "deliveryLen": delivery.len,
            "vDelivery": v_delivery,
            "actions": actions_stub,
            "ironwood_delivery_digest": hex::encode(digest),
        });
        let extracted = rpc_delivery(&iw_json).map_err(|_| "RpcDeliveryMismatch")?;
        if extracted.len() != delivery.entries.len()
            || extracted
                .iter()
                .zip(delivery.entries.iter())
                .any(|(got, exp)| got.as_slice() != *exp)
        {
            return Err("RpcDeliveryBytesMismatch");
        }
    }
    assert!(pki_valid + pki_malformed + pki_ignored == delivery.entries.len() as u32);
    assert!(disc_valid + disc_ignored == delivery.entries.len() as u32);
    Ok((
        pki_valid,
        pki_malformed,
        pki_ignored,
        disc_valid,
        disc_ignored,
    ))
}

fn evaluate_tx(raw: &[u8]) -> Result<ParsedOutcome, &'static str> {
    let env = parse_envelope(raw)?;
    let bundles = decode_bundles(&env)?;
    validate_consensus_rules(&env, &bundles)?;
    let delivery_digest = match &bundles.ironwood.delivery {
        Some(d) => Some(
            ironwood_delivery_digest_from_entries(d.len, &d.entries)
                .map_err(|_| "DeliveryDigestError")?,
        ),
        None => None,
    };
    let txid_display = compute_txid_display(&env, &bundles, delivery_digest)?;
    let (logical_actions, conventional_fee) = compute_zip317_rev4_fee(&bundles)?;
    let counts = if let (Some(d), Some(dig)) = (&bundles.ironwood.delivery, delivery_digest) {
        evaluate_delivery_parsers(d, dig)?
    } else {
        (0, 0, 0, 0, 0)
    };
    let bundle_variant = if bundles.ironwood.present {
        Some(if bundles.ironwood.delivery.is_some() {
            DELIVERY_VARIANT
        } else {
            0
        })
    } else {
        None
    };
    let delivery_len = bundles.ironwood.delivery.as_ref().map_or(0, |d| d.len);
    assert!(txid_display.len() == 64);
    assert!((delivery_len > 0) == delivery_digest.is_some());
    Ok(ParsedOutcome {
        bundle_variant,
        delivery_len,
        delivery_digest,
        txid_display,
        logical_actions,
        conventional_fee,
        counts,
    })
}

fn eval_file(path: &Path) -> String {
    assert!(!path.as_os_str().is_empty());
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return "0\t-\t0\t-\t-\t0\t0\t0\t0\t0\t0\t0\tIoError".to_string(),
    };
    let line = match evaluate_tx(&raw) {
        Ok(o) => {
            let var_str = o
                .bundle_variant
                .map_or_else(|| "-".to_string(), |v| v.to_string());
            let dig_str = o
                .delivery_digest
                .map_or_else(|| "-".to_string(), hex::encode);
            let (pv, pm, pi, dv, di) = o.counts;
            format!(
                "1\t{var_str}\t{}\t{dig_str}\t{}\t{}\t{}\t{pv}\t{pm}\t{pi}\t{dv}\t{di}\tok",
                o.delivery_len, o.txid_display, o.logical_actions, o.conventional_fee,
            )
        }
        Err(reason) => format!("0\t-\t0\t-\t-\t0\t0\t0\t0\t0\t0\t0\t{reason}"),
    };
    assert!(!line.is_empty());
    line
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 {
        println!("{}", eval_file(Path::new(&args[1])));
        return;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut lines = stdin.lock().lines();
    let mut count = 0u32;
    for _ in 0..MAX_CASES {
        let Some(line) = lines.next() else {
            break;
        };
        let line = line.expect("stdin line");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        writeln!(out, "{}", eval_file(Path::new(trimmed))).expect("write stdout");
        count += 1;
    }
    assert!(count <= MAX_CASES);
    assert!(!args.is_empty());
    out.flush().expect("flush stdout");
}
