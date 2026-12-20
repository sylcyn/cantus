//! Pure-Rust causal RGA collaborative Text CRDT with stable cursor anchors.
//!
//! Guarantees Strong Eventual Consistency (commutative, associative, idempotent) under arbitrary
//! offline reordering, duplication, and simultaneous multi-user edits at the same cursor position.

use std::collections::BTreeSet;

use cantus_tonic::Hlc;
use cantus_tonic::codec::{WireDecoder, WireEncoder};

use crate::error::CadenceError;

const OP_INSERT: u8 = 0x01;
const OP_DELETE: u8 = 0x02;

/// Globally unique causal identifier for a single character node in a [`TextCrdt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CharId {
    /// Hybrid Logical Clock timestamp of the originating edit.
    pub hlc: Hlc,
    /// Character offset within a multi-character local insert batch.
    pub offset: u32,
}

impl CharId {
    /// Encodes this `CharId` into `enc`.
    pub fn encode(&self, enc: &mut WireEncoder) {
        enc.write_hlc(&self.hlc);
        enc.write_u32(self.offset);
    }

    /// Decodes a `CharId` from `dec`.
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, CadenceError> {
        let hlc = dec.read_hlc()?;
        let offset = dec.read_u32()?;
        Ok(Self { hlc, offset })
    }
}

/// Atomic replicated operation on a [`TextCrdt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextOp {
    /// Insert `ch` with causal ID `id` immediately after `origin_left` (`None` = document start).
    Insert {
        /// Unique causal identifier for this character.
        id: CharId,
        /// Immediate left predecessor at the time of local insertion (`None` = start of text).
        origin_left: Option<CharId>,
        /// Inserted Unicode scalar value.
        ch: char,
    },
    /// Tombstone the character identified by `target`.
    Delete {
        /// Target character identifier to mark deleted.
        target: CharId,
    },
}

impl TextOp {
    /// Encodes this text operation into `enc`.
    pub fn encode(&self, enc: &mut WireEncoder) -> Result<(), CadenceError> {
        match self {
            Self::Insert {
                id,
                origin_left,
                ch,
            } => {
                enc.write_u8(OP_INSERT);
                id.encode(enc);
                match origin_left {
                    Some(left) => {
                        enc.write_bool(true);
                        left.encode(enc);
                    }
                    None => enc.write_bool(false),
                }
                enc.write_u32(*ch as u32);
            }
            Self::Delete { target } => {
                enc.write_u8(OP_DELETE);
                target.encode(enc);
            }
        }
        Ok(())
    }

    /// Decodes a text operation from `dec`.
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, CadenceError> {
        match dec.read_u8()? {
            OP_INSERT => {
                let id = CharId::decode(dec)?;
                let has_left = dec.read_bool()?;
                let origin_left = if has_left {
                    Some(CharId::decode(dec)?)
                } else {
                    None
                };
                let code = dec.read_u32()?;
                let ch = char::from_u32(code).ok_or(CadenceError::InvalidOperation)?;
                Ok(Self::Insert {
                    id,
                    origin_left,
                    ch,
                })
            }
            OP_DELETE => {
                let target = CharId::decode(dec)?;
                Ok(Self::Delete { target })
            }
            _ => Err(CadenceError::UnsupportedOpVersion),
        }
    }
}

/// Stable cursor anchor pointing to a specific character node (`None` = start of document).
///
/// Survives concurrent edits before the cursor without drifting onto the wrong character.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CursorAnchor {
    /// Causal ID of the character immediately to the left of the caret (`None` = index `0`).
    pub after: Option<CharId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RgaNode {
    id: CharId,
    origin_left: Option<CharId>,
    ch: char,
    deleted: bool,
}

/// Collaborative character-level RGA Text CRDT.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TextCrdt {
    nodes: Vec<RgaNode>,
    pending_inserts: Vec<(CharId, Option<CharId>, char)>,
    pending_deletes: BTreeSet<CharId>,
}

impl TextCrdt {
    /// Creates an empty collaborative text field.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `text` locally at visible character position `visible_pos`, returning the
    /// generated replicated [`TextOp`]s.
    pub fn insert_str(&mut self, visible_pos: usize, text: &str, hlc: Hlc) -> Vec<TextOp> {
        self.insert_str_from_offset(visible_pos, text, hlc, 0).0
    }

    fn insert_str_from_offset(
        &mut self,
        visible_pos: usize,
        text: &str,
        hlc: Hlc,
        base_offset: u32,
    ) -> (Vec<TextOp>, u32) {
        let mut left = self.anchor_for_visible_pos(visible_pos).after;
        let mut ops = Vec::with_capacity(text.chars().count());
        let mut next_offset = base_offset;

        for ch in text.chars() {
            let id = CharId {
                hlc,
                offset: next_offset,
            };
            next_offset = next_offset.saturating_add(1);
            let op = TextOp::Insert {
                id,
                origin_left: left,
                ch,
            };
            self.apply_op(&op);
            left = Some(id);
            ops.push(op);
        }
        (ops, next_offset)
    }

    /// Deletes `count` visible characters starting at `visible_pos`, returning the generated
    /// replicated [`TextOp`]s.
    pub fn delete_range(&mut self, visible_pos: usize, count: usize) -> Vec<TextOp> {
        let mut ops = Vec::new();
        let mut seen_visible = 0usize;
        let mut targets = Vec::new();

        for node in &self.nodes {
            if node.deleted {
                continue;
            }
            if seen_visible >= visible_pos && targets.len() < count {
                targets.push(node.id);
            }
            seen_visible += 1;
            if targets.len() >= count {
                break;
            }
        }

        for target in targets {
            let op = TextOp::Delete { target };
            self.apply_op(&op);
            ops.push(op);
        }
        ops
    }

    /// Applies any local or remote [`TextOp`] idempotently and deterministically.
    pub fn apply_op(&mut self, op: &TextOp) {
        match *op {
            TextOp::Insert {
                id,
                origin_left,
                ch,
            } => {
                if self.nodes.iter().any(|n| n.id == id) {
                    return;
                }
                if !self.try_insert_node(id, origin_left, ch) {
                    if !self.pending_inserts.iter().any(|(pid, _, _)| *pid == id) {
                        self.pending_inserts.push((id, origin_left, ch));
                    }
                    return;
                }
                self.flush_pending();
            }
            TextOp::Delete { target } => {
                if let Some(node) = self.nodes.iter_mut().find(|n| n.id == target) {
                    node.deleted = true;
                } else {
                    self.pending_deletes.insert(target);
                }
            }
        }
    }

    /// Applies a slice of operations in sequence.
    pub fn apply_ops(&mut self, ops: &[TextOp]) {
        for op in ops {
            self.apply_op(op);
        }
    }

    /// Materializes the current visible UTF-8 text.
    pub fn render_string(&self) -> String {
        self.nodes
            .iter()
            .filter(|n| !n.deleted)
            .map(|n| n.ch)
            .collect()
    }

    /// Returns the number of visible (non-deleted) Unicode scalar values.
    pub fn visible_len(&self) -> usize {
        self.nodes.iter().filter(|n| !n.deleted).count()
    }

    /// Computes a stable [`CursorAnchor`] for a visible character offset (`0..=visible_len()`).
    pub fn anchor_for_visible_pos(&self, visible_pos: usize) -> CursorAnchor {
        if visible_pos == 0 {
            return CursorAnchor { after: None };
        }
        let mut seen = 0usize;
        let mut last_visible = None;
        for node in &self.nodes {
            if !node.deleted {
                seen += 1;
                last_visible = Some(node.id);
                if seen == visible_pos {
                    return CursorAnchor {
                        after: last_visible,
                    };
                }
            }
        }
        CursorAnchor {
            after: last_visible,
        }
    }

    /// Resolves a remote or local [`CursorAnchor`] to its current visible character index,
    /// adjusting smoothly if concurrent edits inserted or deleted characters before it.
    pub fn resolve_anchor(&self, anchor: CursorAnchor) -> usize {
        let Some(target) = anchor.after else {
            return 0;
        };
        let mut visible_before_or_at = 0usize;
        for node in &self.nodes {
            if !node.deleted {
                visible_before_or_at += 1;
            }
            if node.id == target {
                return visible_before_or_at;
            }
        }
        0
    }

    /// Encodes the full CRDT state (including tombstones and buffered out-of-order pending ops)
    /// into canonical binary bytes so snapshots never drop early arrivals across reloads.
    pub fn encode_state(&self, enc: &mut WireEncoder) -> Result<(), CadenceError> {
        let count = u32::try_from(self.nodes.len()).map_err(|_| CadenceError::InvalidOperation)?;
        enc.write_array_header(count);
        for node in &self.nodes {
            node.id.encode(enc);
            match node.origin_left {
                Some(left) => {
                    enc.write_bool(true);
                    left.encode(enc);
                }
                None => enc.write_bool(false),
            }
            enc.write_u32(node.ch as u32);
            enc.write_bool(node.deleted);
        }

        let pend_ins = u32::try_from(self.pending_inserts.len())
            .map_err(|_| CadenceError::InvalidOperation)?;
        enc.write_array_header(pend_ins);
        for (id, origin_left, ch) in &self.pending_inserts {
            id.encode(enc);
            match origin_left {
                Some(left) => {
                    enc.write_bool(true);
                    left.encode(enc);
                }
                None => enc.write_bool(false),
            }
            enc.write_u32(*ch as u32);
        }

        let pend_del = u32::try_from(self.pending_deletes.len())
            .map_err(|_| CadenceError::InvalidOperation)?;
        enc.write_array_header(pend_del);
        for target in &self.pending_deletes {
            target.encode(enc);
        }
        Ok(())
    }

    /// Decodes a legacy v1 [`TextCrdt`] state snapshot (node array only, empty pending buffers).
    pub fn decode_state_v1(dec: &mut WireDecoder<'_>) -> Result<Self, CadenceError> {
        let count = dec.enter_array()? as usize;
        let mut nodes = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            let id = CharId::decode(dec)?;
            let origin_left = if dec.read_bool()? {
                Some(CharId::decode(dec)?)
            } else {
                None
            };
            let code = dec.read_u32()?;
            let ch = char::from_u32(code).ok_or(CadenceError::InvalidOperation)?;
            let deleted = dec.read_bool()?;
            nodes.push(RgaNode {
                id,
                origin_left,
                ch,
                deleted,
            });
        }
        dec.exit_array();
        Ok(Self {
            nodes,
            pending_inserts: Vec::new(),
            pending_deletes: BTreeSet::new(),
        })
    }

    /// Decodes a v2 [`TextCrdt`] state snapshot (including pending out-of-order ops).
    pub fn decode_state(dec: &mut WireDecoder<'_>) -> Result<Self, CadenceError> {
        let mut base = Self::decode_state_v1(dec)?;

        let pend_ins_count = dec.enter_array()? as usize;
        let mut pending_inserts = Vec::with_capacity(pend_ins_count.min(1_024));
        for _ in 0..pend_ins_count {
            let id = CharId::decode(dec)?;
            let origin_left = if dec.read_bool()? {
                Some(CharId::decode(dec)?)
            } else {
                None
            };
            let code = dec.read_u32()?;
            let ch = char::from_u32(code).ok_or(CadenceError::InvalidOperation)?;
            pending_inserts.push((id, origin_left, ch));
        }
        dec.exit_array();

        let pend_del_count = dec.enter_array()? as usize;
        let mut pending_deletes = BTreeSet::new();
        for _ in 0..pend_del_count {
            pending_deletes.insert(CharId::decode(dec)?);
        }
        dec.exit_array();

        base.pending_inserts = pending_inserts;
        base.pending_deletes = pending_deletes;
        Ok(base)
    }

    /// Deterministically merges another [`TextCrdt`] replica into `self` (commutative, associative,
    /// idempotent) without discarding concurrent edits from either replica.
    pub fn merge(&mut self, other: &Self) {
        for node in &other.nodes {
            self.apply_op(&TextOp::Insert {
                id: node.id,
                origin_left: node.origin_left,
                ch: node.ch,
            });
            if node.deleted {
                self.apply_op(&TextOp::Delete { target: node.id });
            }
        }
        for &(id, origin_left, ch) in &other.pending_inserts {
            self.apply_op(&TextOp::Insert {
                id,
                origin_left,
                ch,
            });
        }
        for &target in &other.pending_deletes {
            self.apply_op(&TextOp::Delete { target });
        }
    }

    /// Computes a small edit script transforming `self`'s current visible text into `target`
    /// using a bounded Myers LCS diff, applies those edits locally, and returns the resulting RGA
    /// [`TextOp`]s.
    ///
    /// Edits beyond the character-level Myers bounds (e.g. a large paste plus a distant tweak) are
    /// diffed hierarchically: line-level first, then word-level, then character-level inside each
    /// changed hunk. Only a hunk that still exceeds every bound is replaced as one span.
    ///
    /// Unchanged regions preserve their original RGA `CharId`s so distant edits inside a single
    /// `save_entity` call merge cleanly with concurrent remote edits in the untouched spans.
    pub fn diff_to_ops(&mut self, target: &str, hlc: Hlc) -> Vec<TextOp> {
        let old_chars: Vec<char> = self.render_string().chars().collect();
        let new_chars: Vec<char> = target.chars().collect();

        let mut prefix = 0usize;
        while prefix < old_chars.len()
            && prefix < new_chars.len()
            && old_chars[prefix] == new_chars[prefix]
        {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix < (old_chars.len() - prefix)
            && suffix < (new_chars.len() - prefix)
            && old_chars[old_chars.len() - 1 - suffix] == new_chars[new_chars.len() - 1 - suffix]
        {
            suffix += 1;
        }

        let old_mid = &old_chars[prefix..old_chars.len() - suffix];
        let new_mid = &new_chars[prefix..new_chars.len() - suffix];
        if old_mid.is_empty() && new_mid.is_empty() {
            return Vec::new();
        }
        if old_mid.is_empty() {
            let inserted: String = new_mid.iter().collect();
            return self.insert_str(prefix, &inserted, hlc);
        }
        if new_mid.is_empty() {
            return self.delete_range(prefix, old_mid.len());
        }

        let mut steps = Vec::with_capacity(old_mid.len().saturating_add(new_mid.len()));
        bounded_edit_script(old_mid, new_mid, Some(DiffGranularity::Line), &mut steps);
        let mut ops = Vec::new();
        let mut cursor = prefix;
        let mut next_offset = 0u32;
        let mut idx = 0usize;
        while idx < steps.len() {
            match steps[idx] {
                DiffStep::Keep => {
                    cursor += 1;
                    idx += 1;
                }
                DiffStep::Delete => {
                    let mut del_count = 0usize;
                    while idx < steps.len() && matches!(steps[idx], DiffStep::Delete) {
                        del_count += 1;
                        idx += 1;
                    }
                    ops.extend(self.delete_range(cursor, del_count));
                }
                DiffStep::Insert(_) => {
                    let mut ins_buf = String::new();
                    let mut ins_chars = 0usize;
                    while idx < steps.len() {
                        if let DiffStep::Insert(ch) = steps[idx] {
                            ins_buf.push(ch);
                            ins_chars += 1;
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    let (ins_ops, updated_offset) =
                        self.insert_str_from_offset(cursor, &ins_buf, hlc, next_offset);
                    next_offset = updated_offset;
                    ops.extend(ins_ops);
                    cursor += ins_chars;
                }
            }
        }
        ops
    }

    fn try_insert_node(&mut self, id: CharId, origin_left: Option<CharId>, ch: char) -> bool {
        let start_idx = match origin_left {
            None => 0,
            Some(left_id) => {
                let Some(pos) = self.nodes.iter().position(|n| n.id == left_id) else {
                    return false;
                };
                pos + 1
            }
        };

        // Standard RGA ordering: skip existing siblings/descendants with strictly larger CharId.
        let mut insert_idx = start_idx;
        while insert_idx < self.nodes.len() && self.nodes[insert_idx].id > id {
            insert_idx += 1;
        }

        let deleted = self.pending_deletes.remove(&id);
        self.nodes.insert(
            insert_idx,
            RgaNode {
                id,
                origin_left,
                ch,
                deleted,
            },
        );
        true
    }

    fn flush_pending(&mut self) {
        loop {
            let mut progressed = false;
            let mut remaining = Vec::new();
            let pending = core::mem::take(&mut self.pending_inserts);
            for (id, origin_left, ch) in pending {
                if self.nodes.iter().any(|n| n.id == id) {
                    continue;
                }
                if self.try_insert_node(id, origin_left, ch) {
                    progressed = true;
                } else {
                    remaining.push((id, origin_left, ch));
                }
            }
            self.pending_inserts = remaining;
            if !progressed {
                break;
            }
        }
    }
}

const MAX_MYERS_CHARS: usize = 16_384;
const MAX_MYERS_D: usize = 256;

#[derive(Debug, Clone, Copy)]
enum DiffStep<T> {
    Keep,
    Delete,
    Insert(T),
}

/// Coarse token granularity used once a span exceeds the character-level Myers bounds.
#[derive(Debug, Clone, Copy)]
enum DiffGranularity {
    /// Tokens end after each `'\n'` (delimiter kept).
    Line,
    /// Tokens end after each Unicode whitespace character (delimiter kept).
    Word,
}

impl DiffGranularity {
    const fn finer(self) -> Option<Self> {
        match self {
            Self::Line => Some(Self::Word),
            Self::Word => None,
        }
    }

    fn ends_token(self, ch: char) -> bool {
        match self {
            Self::Line => ch == '\n',
            Self::Word => ch.is_whitespace(),
        }
    }

    /// Splits `text` into contiguous tokens that concatenate back to exactly `text`.
    fn tokenize(self, text: &[char]) -> Vec<&[char]> {
        text.split_inclusive(|ch| self.ends_token(*ch)).collect()
    }
}

/// Appends a character-level edit script turning `old_s` into `new_s` onto `out`.
///
/// Tries a bounded character-level Myers diff first. When the span exceeds those bounds it diffs
/// at `granularity` (lines, then words) with the same bounded Myers algorithm and recurses into
/// each changed hunk, so unchanged tokens always keep their characters. A span is deleted and
/// re-inserted wholesale only when no bounded diff at any granularity applies. Work stays bounded
/// by `O(MAX_MYERS_D * (old_s.len() + new_s.len()))` per granularity level.
fn bounded_edit_script(
    old_s: &[char],
    new_s: &[char],
    granularity: Option<DiffGranularity>,
    out: &mut Vec<DiffStep<char>>,
) {
    if old_s.is_empty() || new_s.is_empty() {
        out.extend(old_s.iter().map(|_| DiffStep::Delete));
        out.extend(new_s.iter().map(|ch| DiffStep::Insert(*ch)));
        return;
    }
    if old_s.len().saturating_add(new_s.len()) <= MAX_MYERS_CHARS
        && let Some(steps) = myers_edit_script(old_s, new_s, MAX_MYERS_D)
    {
        out.extend(steps);
        return;
    }
    let Some(level) = granularity else {
        // Last resort for a single hunk exceeding every bound: replace it as one span.
        out.extend(old_s.iter().map(|_| DiffStep::Delete));
        out.extend(new_s.iter().map(|ch| DiffStep::Insert(*ch)));
        return;
    };

    let old_tokens = level.tokenize(old_s);
    let new_tokens = level.tokenize(new_s);
    let token_steps = if old_tokens.len() > 1 || new_tokens.len() > 1 {
        myers_edit_script(&old_tokens, &new_tokens, MAX_MYERS_D)
    } else {
        None
    };
    let Some(token_steps) = token_steps else {
        bounded_edit_script(old_s, new_s, level.finer(), out);
        return;
    };

    // Walk the token script, re-diffing each maximal run of changed tokens at finer granularity.
    let mut old_tokens_iter = old_tokens.iter();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut hunk_old_start = 0usize;
    let mut hunk_new_start = 0usize;
    for step in token_steps {
        match step {
            DiffStep::Keep => {
                bounded_edit_script(
                    &old_s[hunk_old_start..old_pos],
                    &new_s[hunk_new_start..new_pos],
                    level.finer(),
                    out,
                );
                let kept = old_tokens_iter.next().map_or(0, |tok| tok.len());
                out.extend((0..kept).map(|_| DiffStep::Keep));
                old_pos += kept;
                new_pos += kept;
                hunk_old_start = old_pos;
                hunk_new_start = new_pos;
            }
            DiffStep::Delete => {
                old_pos += old_tokens_iter.next().map_or(0, |tok| tok.len());
            }
            DiffStep::Insert(tok) => new_pos += tok.len(),
        }
    }
    bounded_edit_script(
        &old_s[hunk_old_start..old_pos],
        &new_s[hunk_new_start..new_pos],
        level.finer(),
        out,
    );
}

fn myers_edit_script<T: Copy + PartialEq>(
    old_s: &[T],
    new_s: &[T],
    max_d: usize,
) -> Option<Vec<DiffStep<T>>> {
    let old_len = old_s.len();
    let new_len = new_s.len();
    let d_limit = max_d.min(old_len.saturating_add(new_len));
    let off = isize::try_from(d_limit).ok()?;
    let v_len = d_limit.checked_mul(2)?.checked_add(1)?;
    let mut frontier = vec![0usize; v_len];
    let mut trace: Vec<Vec<usize>> = Vec::with_capacity(d_limit.min(64) + 1);

    let mut found_d: Option<usize> = None;
    for depth in 0..=d_limit {
        let d_isize = isize::try_from(depth).ok()?;
        let mut diag = -d_isize;
        while diag <= d_isize {
            let mut pos_x = if depth == 0 {
                0
            } else if diag == -d_isize
                || (diag != d_isize
                    && frontier[usize::try_from(diag - 1 + off).ok()?]
                        < frontier[usize::try_from(diag + 1 + off).ok()?])
            {
                frontier[usize::try_from(diag + 1 + off).ok()?]
            } else {
                frontier[usize::try_from(diag - 1 + off).ok()?].saturating_add(1)
            };
            let mut pos_y = usize::try_from(isize::try_from(pos_x).ok()? - diag).ok()?;
            while pos_x < old_len && pos_y < new_len && old_s[pos_x] == new_s[pos_y] {
                pos_x += 1;
                pos_y += 1;
            }
            frontier[usize::try_from(diag + off).ok()?] = pos_x;
            if pos_x >= old_len && pos_y >= new_len {
                trace.push(frontier.clone());
                found_d = Some(depth);
                break;
            }
            diag += 2;
        }
        if found_d.is_some() {
            break;
        }
        trace.push(frontier.clone());
    }

    let final_d = found_d?;
    let mut steps = Vec::with_capacity(old_len.saturating_add(new_len));
    let mut pos_x = old_len;
    let mut pos_y = new_len;

    for depth in (1..=final_d).rev() {
        let prev_v = trace.get(depth - 1)?;
        let d_isize = isize::try_from(depth).ok()?;
        let diag = isize::try_from(pos_x).ok()? - isize::try_from(pos_y).ok()?;
        let prev_k = if diag == -d_isize
            || (diag != d_isize
                && prev_v[usize::try_from(diag - 1 + off).ok()?]
                    < prev_v[usize::try_from(diag + 1 + off).ok()?])
        {
            diag + 1
        } else {
            diag - 1
        };
        let prev_x = prev_v[usize::try_from(prev_k + off).ok()?];
        let prev_y = usize::try_from(isize::try_from(prev_x).ok()? - prev_k).ok()?;

        while pos_x > prev_x && pos_y > prev_y {
            steps.push(DiffStep::Keep);
            pos_x -= 1;
            pos_y -= 1;
        }
        if pos_x == prev_x {
            steps.push(DiffStep::Insert(new_s[prev_y]));
            pos_y -= 1;
        } else {
            steps.push(DiffStep::Delete);
            pos_x -= 1;
        }
    }

    while pos_x > 0 && pos_y > 0 {
        steps.push(DiffStep::Keep);
        pos_x -= 1;
        pos_y -= 1;
    }
    steps.reverse();
    Some(steps)
}

#[cfg(test)]
mod tests {
    use cantus_tonic::DeviceId;

    use super::*;

    #[test]
    fn concurrent_paragraph_edits_converge_under_any_delivery_order() {
        let dev_a = DeviceId::from_bytes([1u8; 16]);
        let dev_b = DeviceId::from_bytes([2u8; 16]);

        let mut base = TextCrdt::new();
        let init_ops = base.insert_str(0, "Hello world", Hlc::new(100, dev_a));

        let mut alice = base.clone();
        let mut bob = base;

        // Alice inserts " brave" after "Hello" (pos 5) and tracks Bob's cursor at "world" (pos 6)
        let bob_cursor = bob.anchor_for_visible_pos(6);
        let alice_ops = alice.insert_str(5, " brave", Hlc::new(200, dev_a));

        // Concurrently offline, Bob inserts "!" at the end (pos 11) and " new" after "Hello" (pos 5)
        let bob_ops_1 = bob.insert_str(11, "!", Hlc::new(210, dev_b));
        let bob_ops_2 = bob.insert_str(5, " new", Hlc::new(220, dev_b));

        // Apply in completely different and reversed out-of-order permutations on 3 replicas
        alice.apply_ops(&bob_ops_2);
        alice.apply_ops(&bob_ops_1);

        bob.apply_ops(&alice_ops);

        let mut carol = TextCrdt::new();
        let mut reversed_bob = bob_ops_2.clone();
        reversed_bob.reverse();
        carol.apply_ops(&reversed_bob);
        carol.apply_ops(&alice_ops);
        carol.apply_ops(&init_ops);
        carol.apply_ops(&bob_ops_1);

        assert_eq!(alice.render_string(), bob.render_string());
        assert_eq!(bob.render_string(), carol.render_string());
        assert_eq!(alice.render_string(), "Hello new brave world!");

        // Bob's cursor anchored right before 'w' in "world" shifted smoothly right across both inserts
        let shifted_pos = alice.resolve_anchor(bob_cursor);
        let expected_w_pos = alice.render_string().find("world");
        assert_eq!(Some(shifted_pos), expected_w_pos);
    }

    #[test]
    fn myers_diff_preserves_untouched_middle_for_concurrent_edits() {
        let dev_a = DeviceId::from_bytes([1u8; 16]);
        let dev_b = DeviceId::from_bytes([2u8; 16]);

        let mut base = TextCrdt::new();
        let _ = base.insert_str(0, "Alpha middle Omega", Hlc::new(100, dev_a));

        let mut alice = base.clone();
        let mut bob = base;

        // Alice makes TWO distant edits in one whole-string save (start AND end), leaving " middle " untouched.
        let alice_ops = alice.diff_to_ops("ALPHA middle OMEGA", Hlc::new(200, dev_a));
        assert_eq!(alice.render_string(), "ALPHA middle OMEGA");

        // Concurrently offline, Bob edits the untouched middle word!
        let bob_ops = bob.diff_to_ops("Alpha CENTER Omega", Hlc::new(210, dev_b));
        assert_eq!(bob.render_string(), "Alpha CENTER Omega");

        alice.apply_ops(&bob_ops);
        bob.apply_ops(&alice_ops);

        assert_eq!(alice.render_string(), "ALPHA CENTER OMEGA");
        assert_eq!(bob.render_string(), "ALPHA CENTER OMEGA");
    }
}
