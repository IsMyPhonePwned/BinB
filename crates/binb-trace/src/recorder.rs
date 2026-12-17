//! Ring-buffer [`TraceRecorder`] and per-instruction [`TraceEntry`].
//!
//! Taken from elfbrowser (`crates/core/src/trace.rs`). Eviction when the buffer
//! is full is O(1) via a ring (overwrite oldest slot).

use std::borrow::Cow;

use binb_mem::MemAccess;

use crate::DEFAULT_MAX_ENTRIES;

/// Bit flags painted into a dense access window (see [`TraceRecorder::paint_access_window`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessMark;
impl AccessMark {
    /// Written by an earlier instruction (before `through_local`).
    pub const PRIOR_WRITE: u8 = 1 << 0;
    /// Read by the instruction at `through_local`.
    pub const READ: u8 = 1 << 1;
    /// Written by the instruction at `through_local`.
    pub const WRITE: u8 = 1 << 2;

    /// True if any access bit is set.
    #[inline]
    pub fn any(mark: u8) -> bool {
        mark != 0
    }
}

/// Per-instruction snapshot stored in the trace buffer.
#[derive(Clone, Debug)]
pub struct TraceEntry {
    /// Instruction address (PC/RIP *before* execution).
    pub rip: u64,
    /// General-purpose registers *after* the instruction executed (padded to 32).
    pub gpr: [u64; 32],
    /// Flags word *after* the instruction (RFLAGS / PSTATE).
    pub rflags: u64,
    /// Memory accesses performed by this instruction.
    pub mem_accesses: Vec<MemAccess>,
    /// True if this instruction was a syscall (e.g. `syscall`, `svc #0`).
    pub is_syscall: bool,
}

/// Ring-buffer trace recorder. Keeps at most `max_entries` entries.
/// When full, the oldest entry is overwritten in O(1) (no shift).
pub struct TraceRecorder {
    /// Storage. When not yet full, length grows; when full, length == max_entries
    /// and we overwrite at `ring_head`.
    entries: Vec<TraceEntry>,
    /// When we have max_entries entries, physical index of the oldest (logical 0).
    ring_head: usize,
    /// Maximum entries to keep (oldest are evicted when full).
    pub max_entries: usize,
    /// Whether recording is active.
    pub enabled: bool,
    /// Global instruction index of the first entry in the logical buffer.
    pub base_index: u64,
    /// Total instructions recorded (may exceed stored count when evicted).
    pub total_recorded: u64,
}

impl TraceRecorder {
    /// Create a recorder that retains at most `max_entries` instructions.
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::with_capacity(max_entries.min(8192)),
            ring_head: 0,
            max_entries,
            enabled: false,
            base_index: 0,
            total_recorded: 0,
        }
    }

    /// Record one instruction. Call *after* the instruction has executed
    /// so that `gpr` and `rflags` reflect the post-execution state.
    pub fn record(
        &mut self,
        rip_before: u64,
        gpr: &[u64; 32],
        rflags: u64,
        mem_accesses: Vec<MemAccess>,
        is_syscall: bool,
    ) {
        if !self.enabled {
            return;
        }

        let entry = TraceEntry {
            rip: rip_before,
            gpr: *gpr,
            rflags,
            mem_accesses,
            is_syscall,
        };

        if self.entries.len() >= self.max_entries {
            self.entries[self.ring_head] = entry;
            self.ring_head = (self.ring_head + 1) % self.max_entries;
            self.base_index += 1;
        } else {
            self.entries.push(entry);
        }
        self.total_recorded += 1;
    }

    /// Number of entries currently stored.
    #[inline]
    pub fn len(&self) -> usize {
        if self.entries.len() < self.max_entries {
            self.entries.len()
        } else {
            self.max_entries
        }
    }

    /// Is the buffer empty?
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn physical_index(&self, local_index: usize) -> usize {
        if self.entries.len() < self.max_entries {
            local_index
        } else {
            (self.ring_head + local_index) % self.max_entries
        }
    }

    /// Get an entry by *local* index (0 = oldest stored entry).
    #[inline]
    pub fn get(&self, local_index: usize) -> Option<&TraceEntry> {
        if local_index >= self.len() {
            return None;
        }
        let p = self.physical_index(local_index);
        self.entries.get(p)
    }

    /// Global instruction index for a given local index.
    #[inline]
    pub fn global_index(&self, local_index: usize) -> u64 {
        self.base_index + local_index as u64
    }

    /// Convert a global instruction index to a local index (if still in buffer).
    pub fn local_index(&self, global: u64) -> Option<usize> {
        if global < self.base_index {
            return None;
        }
        let local = (global - self.base_index) as usize;
        if local < self.len() {
            Some(local)
        } else {
            None
        }
    }

    /// Get an entry by *global* instruction index.
    pub fn get_global(&self, global: u64) -> Option<&TraceEntry> {
        self.local_index(global).and_then(|i| self.get(i))
    }

    /// Iterate over a range of entries (local indices).
    pub fn slice(&self, start: usize, count: usize) -> Cow<'_, [TraceEntry]> {
        let len = self.len();
        let end = (start + count).min(len);
        if start >= len {
            return Cow::Borrowed(&[]);
        }
        if self.entries.len() < self.max_entries {
            Cow::Borrowed(&self.entries[start..end])
        } else {
            let collected: Vec<TraceEntry> = (start..end)
                .map(|i| self.get(i).cloned().unwrap())
                .collect();
            Cow::Owned(collected)
        }
    }

    /// Clear all recorded data.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.ring_head = 0;
        self.base_index = 0;
        self.total_recorded = 0;
    }

    /// Dense Vec of RIP/PC values (one per stored instruction).
    pub fn rip_timeline(&self) -> Vec<u64> {
        (0..self.len())
            .filter_map(|i| self.get(i))
            .map(|e| e.rip)
            .collect()
    }

    /// Find all local indices where `entry.rip == target_rip`.
    pub fn search_by_rip(&self, target_rip: u64, max_results: usize) -> Vec<usize> {
        let mut results = Vec::new();
        for i in 0..self.len() {
            if self.get(i).map(|e| e.rip == target_rip).unwrap_or(false) {
                results.push(i);
                if results.len() >= max_results {
                    break;
                }
            }
        }
        results
    }

    /// Find all local indices where any memory access overlaps `[addr, addr+size)`.
    pub fn search_by_data_addr(&self, addr: u64, size: u64, max_results: usize) -> Vec<usize> {
        let mut results = Vec::new();
        let end = addr.saturating_add(size);
        for i in 0..self.len() {
            if let Some(entry) = self.get(i) {
                for acc in &entry.mem_accesses {
                    let acc_end = acc.addr.saturating_add(acc.size as u64);
                    if acc.addr < end && acc_end > addr {
                        results.push(i);
                        break;
                    }
                }
            }
            if results.len() >= max_results {
                break;
            }
        }
        results
    }

    /// Next local index `>= start` where `entry.rip == target_rip`.
    pub fn next_by_rip(&self, target_rip: u64, start: usize) -> Option<usize> {
        for i in start..self.len() {
            if self.get(i).map(|e| e.rip == target_rip).unwrap_or(false) {
                return Some(i);
            }
        }
        None
    }

    /// Previous local index `<= start` where `entry.rip == target_rip`.
    pub fn prev_by_rip(&self, target_rip: u64, start: usize) -> Option<usize> {
        if start >= self.len() {
            return None;
        }
        for i in (0..=start).rev() {
            if self.get(i).map(|e| e.rip == target_rip).unwrap_or(false) {
                return Some(i);
            }
        }
        None
    }

    /// Next local index `>= start` that accesses `[addr, addr+size)`.
    pub fn next_by_data_addr(&self, addr: u64, size: u64, start: usize) -> Option<usize> {
        let end = addr.saturating_add(size);
        for i in start..self.len() {
            if let Some(entry) = self.get(i) {
                for acc in &entry.mem_accesses {
                    let acc_end = acc.addr.saturating_add(acc.size as u64);
                    if acc.addr < end && acc_end > addr {
                        return Some(i);
                    }
                }
            }
        }
        None
    }

    /// Previous local index `<= start` that accesses `[addr, addr+size)`.
    pub fn prev_by_data_addr(&self, addr: u64, size: u64, start: usize) -> Option<usize> {
        let end = addr.saturating_add(size);
        let clamped = start.min(self.len().saturating_sub(1));
        for i in (0..=clamped).rev() {
            if let Some(entry) = self.get(i) {
                for acc in &entry.mem_accesses {
                    let acc_end = acc.addr.saturating_add(acc.size as u64);
                    if acc.addr < end && acc_end > addr {
                        return Some(i);
                    }
                }
            }
        }
        None
    }

    /// Previous index that wrote `gpr[gpr_index]` to its value at `start`.
    pub fn prev_by_register_write(&self, gpr_index: usize, start: usize) -> Option<usize> {
        if gpr_index >= 32 || start >= self.len() {
            return None;
        }
        let current_value = self.get(start)?.gpr[gpr_index];
        for i in (0..=start).rev() {
            if self.get(i)?.gpr[gpr_index] != current_value {
                continue;
            }
            if i == 0 {
                return Some(0);
            }
            if self.get(i - 1)?.gpr[gpr_index] != current_value {
                return Some(i);
            }
        }
        None
    }

    /// Next index after `start` where `gpr[gpr_index]` changes.
    pub fn next_by_register_write(&self, gpr_index: usize, start: usize) -> Option<usize> {
        if gpr_index >= 32 || self.len() < 2 {
            return None;
        }
        for i in (start + 1)..self.len() {
            if self.get(i)?.gpr[gpr_index] != self.get(i - 1)?.gpr[gpr_index] {
                return Some(i);
            }
        }
        None
    }

    /// Sampled RIP timeline: up to `max_points` evenly spaced `(global_index, rip)`.
    pub fn rip_timeline_sampled(&self, max_points: usize) -> Vec<(u64, u64)> {
        let len = self.len();
        if len == 0 {
            return Vec::new();
        }
        if len <= max_points {
            return (0..len)
                .filter_map(|i| self.get(i).map(|e| (self.base_index + i as u64, e.rip)))
                .collect();
        }
        let step = len as f64 / max_points as f64;
        let mut result = Vec::with_capacity(max_points);
        for i in 0..max_points {
            let idx = (i as f64 * step) as usize;
            if let Some(entry) = self.get(idx) {
                result.push((self.base_index + idx as u64, entry.rip));
            }
        }
        result
    }

    /// Sampled RIP timeline over `[range_start, range_end)` of local indices.
    /// Each sample is `(local_idx, rip, is_syscall)`.
    pub fn rip_timeline_ranged(
        &self,
        range_start: usize,
        range_end: usize,
        max_points: usize,
    ) -> Vec<(usize, u64, bool)> {
        let len = self.len();
        let start = range_start.min(len);
        let end = range_end.min(len);
        if start >= end {
            return Vec::new();
        }
        let span = end - start;
        if span <= max_points {
            return (start..end)
                .filter_map(|i| self.get(i).map(|e| (i, e.rip, e.is_syscall)))
                .collect();
        }
        let step = span as f64 / max_points as f64;
        let mut result = Vec::with_capacity(max_points);
        for i in 0..max_points {
            let idx = start + (i as f64 * step) as usize;
            if let Some(entry) = self.get(idx) {
                result.push((idx, entry.rip, entry.is_syscall));
            }
        }
        result
    }

    /// Sampled daddr accesses in a range: `(local_index, is_write)`.
    pub fn daddr_timeline_ranged(
        &self,
        addr: u64,
        size: u64,
        range_start: usize,
        range_end: usize,
        max_points: usize,
    ) -> Vec<(usize, bool)> {
        let len = self.len();
        let start = range_start.min(len);
        let end = range_end.min(len);
        let addr_end = addr.saturating_add(size);
        let mut hits = Vec::new();
        for i in start..end {
            if let Some(entry) = self.get(i) {
                for acc in &entry.mem_accesses {
                    let acc_end = acc.addr.saturating_add(acc.size as u64);
                    if acc.addr < addr_end && acc_end > addr {
                        hits.push((i, acc.is_write));
                        break;
                    }
                }
            }
            if hits.len() >= max_points {
                break;
            }
        }
        hits
    }

    /// Memory activity samples: activity bitmask `0` none / `1` read / `2` write / `3` both.
    pub fn mem_activity_timeline_ranged(
        &self,
        range_start: usize,
        range_end: usize,
        max_points: usize,
    ) -> Vec<(usize, u8)> {
        let len = self.len();
        let start = range_start.min(len);
        let end = range_end.min(len);
        if start >= end {
            return Vec::new();
        }
        let span = end - start;
        let activity = |e: &TraceEntry| -> u8 {
            let mut act: u8 = 0;
            for acc in &e.mem_accesses {
                if acc.is_write {
                    act |= 2;
                } else {
                    act |= 1;
                }
                if act == 3 {
                    break;
                }
            }
            act
        };
        if span <= max_points {
            return (start..end)
                .filter_map(|i| self.get(i).map(|e| (i, activity(e))))
                .collect();
        }
        let step = span as f64 / max_points as f64;
        let mut result = Vec::with_capacity(max_points);
        for i in 0..max_points {
            let idx = start + (i as f64 * step) as usize;
            if let Some(e) = self.get(idx) {
                result.push((idx, activity(e)));
            }
        }
        result
    }

    /// All accesses to `[addr, addr+size)`: `(local_index, rip, access)`.
    pub fn region_access_history(
        &self,
        addr: u64,
        size: u64,
        max_entries: usize,
    ) -> Vec<(usize, u64, MemAccess)> {
        let end = addr.saturating_add(size);
        let mut result = Vec::new();
        for i in 0..self.len() {
            if result.len() >= max_entries {
                break;
            }
            if let Some(entry) = self.get(i) {
                for acc in &entry.mem_accesses {
                    let acc_end = acc.addr.saturating_add(acc.size as u64);
                    if acc.addr < end && acc_end > addr {
                        result.push((i, entry.rip, *acc));
                    }
                }
            }
        }
        result
    }

    /// Local indices where RIP == `target_rip` within a sub-range.
    pub fn rip_hits_in_range(
        &self,
        target_rip: u64,
        range_start: usize,
        range_end: usize,
        max_results: usize,
    ) -> Vec<usize> {
        let len = self.len();
        let start = range_start.min(len);
        let end = range_end.min(len);
        let mut results = Vec::new();
        for i in start..end {
            if self.get(i).map(|e| e.rip == target_rip).unwrap_or(false) {
                results.push(i);
                if results.len() >= max_results {
                    break;
                }
            }
        }
        results
    }

    /// Paint access marks for a contiguous guest window into `out` (`out.len() == len`).
    ///
    /// Scans entries `0..=through_local` once. Prior stores use
    /// [`AccessMark::PRIOR_WRITE`]; the cursor instruction uses
    /// [`AccessMark::READ`] / [`AccessMark::WRITE`]. Dense `out` avoids a hashmap.
    pub fn paint_access_window(
        &self,
        start: u64,
        len: usize,
        through_local: usize,
        out: &mut [u8],
    ) {
        debug_assert_eq!(out.len(), len);
        out.fill(0);
        if len == 0 || self.is_empty() {
            return;
        }
        let end = start.saturating_add(len as u64);
        if end <= start {
            return;
        }
        let through = through_local.min(self.len().saturating_sub(1));
        for i in 0..=through {
            let Some(entry) = self.get(i) else {
                continue;
            };
            if entry.mem_accesses.is_empty() {
                continue;
            }
            let current = i == through;
            for acc in &entry.mem_accesses {
                let a0 = acc.addr;
                let a1 = acc.addr.saturating_add(acc.size as u64);
                if a1 <= start || a0 >= end {
                    continue;
                }
                let bit = if current {
                    if acc.is_write {
                        AccessMark::WRITE
                    } else {
                        AccessMark::READ
                    }
                } else if acc.is_write {
                    AccessMark::PRIOR_WRITE
                } else {
                    continue;
                };
                let from = a0.max(start);
                let to = a1.min(end);
                let mut addr = from;
                while addr < to {
                    out[(addr - start) as usize] |= bit;
                    addr += 1;
                }
            }
        }
    }

    /// Count reads/writes on the entry at `local_index` (for UI badges).
    pub fn access_counts(&self, local_index: usize) -> (usize, usize) {
        let Some(e) = self.get(local_index) else {
            return (0, 0);
        };
        let mut reads = 0usize;
        let mut writes = 0usize;
        for a in &e.mem_accesses {
            if a.is_write {
                writes += 1;
            } else {
                reads += 1;
            }
        }
        (reads, writes)
    }

    /// Export recorder state as binary (metadata JSON + raw entries).
    pub fn export_bytes(&self) -> Vec<u8> {
        let meta = serde_json::json!({
            "ring_head": self.ring_head,
            "max_entries": self.max_entries,
            "enabled": self.enabled,
            "base_index": self.base_index,
            "total_recorded": self.total_recorded,
            "entry_count": self.entries.len(),
        });
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut buf = Vec::with_capacity(4 + meta_bytes.len() + self.entries.len() * 300);
        buf.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&meta_bytes);
        for e in &self.entries {
            buf.extend_from_slice(&e.rip.to_le_bytes());
            buf.extend_from_slice(&e.rflags.to_le_bytes());
            buf.push(if e.is_syscall { 1 } else { 0 });
            for &g in &e.gpr {
                buf.extend_from_slice(&g.to_le_bytes());
            }
            buf.extend_from_slice(&(e.mem_accesses.len() as u32).to_le_bytes());
            for a in &e.mem_accesses {
                buf.extend_from_slice(&a.addr.to_le_bytes());
                buf.push(a.size);
                buf.push(if a.is_write { 1 } else { 0 });
                buf.extend_from_slice(&a.data.unwrap_or(0).to_le_bytes());
            }
        }
        buf
    }

    /// Import recorder state from bytes previously produced by [`Self::export_bytes`].
    pub fn import_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 4 {
            return Err("trace data too small".into());
        }
        let meta_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        if data.len() < 4 + meta_len {
            return Err("truncated trace metadata".into());
        }
        let meta: serde_json::Value =
            serde_json::from_slice(&data[4..4 + meta_len]).map_err(|e| e.to_string())?;

        let ring_head = meta["ring_head"].as_u64().unwrap_or(0) as usize;
        let max_entries = meta["max_entries"]
            .as_u64()
            .unwrap_or(DEFAULT_MAX_ENTRIES as u64) as usize;
        let enabled = meta["enabled"].as_bool().unwrap_or(false);
        let base_index = meta["base_index"].as_u64().unwrap_or(0);
        let total_recorded = meta["total_recorded"].as_u64().unwrap_or(0);
        let entry_count = meta["entry_count"].as_u64().unwrap_or(0) as usize;

        let mut offset = 4 + meta_len;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            if offset + 273 > data.len() {
                return Err("truncated trace entry".into());
            }
            let rip = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let rflags = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let is_syscall = data[offset] != 0;
            offset += 1;
            let mut gpr = [0u64; 32];
            for g in &mut gpr {
                *g = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
                offset += 8;
            }
            if offset + 4 > data.len() {
                return Err("truncated access count".into());
            }
            let acc_count =
                u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            let mut mem_accesses = Vec::with_capacity(acc_count);
            for _ in 0..acc_count {
                if offset + 18 > data.len() {
                    return Err("truncated mem access".into());
                }
                let addr = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
                offset += 8;
                let size = data[offset];
                offset += 1;
                let is_write = data[offset] != 0;
                offset += 1;
                let dval = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
                offset += 8;
                mem_accesses.push(MemAccess {
                    addr,
                    size,
                    is_write,
                    data: if dval != 0 { Some(dval) } else { None },
                });
            }
            entries.push(TraceEntry {
                rip,
                gpr,
                rflags,
                mem_accesses,
                is_syscall,
            });
        }

        Ok(TraceRecorder {
            entries,
            ring_head,
            max_entries,
            enabled,
            base_index,
            total_recorded,
        })
    }
}

impl Default for TraceRecorder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ENTRIES)
    }
}
