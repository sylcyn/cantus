//! Device-local inverted full-text & prefix search index (`LocalSearchIndex`).
//!
//! Maintained strictly in client RAM over decrypted `Text` and `CollaborativeText` fields
//! (never written in plaintext to blind relays), automatically synchronized with local writes,
//! batched `UnitOfWork` commits, Trash/Restore/Shred transitions, and remote CRDT merges.

use std::collections::{BTreeMap, BTreeSet};

use cantus_tonic::RecordId;

use crate::domain::record::{FieldValue, RecordState};

/// Multi-term matching semantics for full-text queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SearchMode {
    /// Every query term must match at least one indexed token (exact or prefix).
    #[default]
    MatchAll,
    /// Any query term matching includes the record (ranked by matched terms + frequency).
    MatchAny,
}

/// Ranked full-text search hit pointing to a matching active [`RecordId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchHit {
    /// Matching record identifier.
    pub record_id: RecordId,
    /// Relevance score (exact token hits outweigh prefix hits; higher is more relevant).
    pub score: u32,
    /// Distinct query terms matched by this record.
    pub matched_terms: usize,
}

/// Tokenizes UTF-8 text into lowercased alphanumeric search terms.
pub(crate) fn tokenize_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            terms.push(core::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        terms.push(current);
    }
    terms
}

/// Device-local inverted + prefix full-text index supporting instant search-as-you-type.
#[derive(Debug, Default)]
pub(crate) struct LocalSearchIndex {
    /// `collection` -> `Some(fields)` for explicit fields, or `None` for all text/collab fields.
    registered: BTreeMap<String, Option<BTreeSet<String>>>,
    /// `collection` -> `token` -> (`record_id` -> term frequency).
    inverted: BTreeMap<String, BTreeMap<String, BTreeMap<RecordId, u32>>>,
    /// Reverse index for O(k) updates and removals (`record_id` -> `(collection, tokens)`).
    reverse: BTreeMap<RecordId, (String, Vec<String>)>,
}

impl LocalSearchIndex {
    /// Registers full-text indexing on `collection`. Empty `fields` indexes all text & collab fields.
    pub(crate) fn register(&mut self, collection: &str, fields: &[&str]) {
        let entry = self
            .registered
            .entry(collection.to_owned())
            .or_insert_with(|| Some(BTreeSet::new()));
        if fields.is_empty() {
            *entry = None;
        } else if let Some(set) = entry {
            for f in fields {
                set.insert((*f).to_owned());
            }
        }
        self.inverted.entry(collection.to_owned()).or_default();
    }

    pub(crate) fn remove_record(&mut self, record_id: RecordId) {
        let Some((col, tokens)) = self.reverse.remove(&record_id) else {
            return;
        };
        if let Some(col_map) = self.inverted.get_mut(&col) {
            for tok in tokens {
                let empty = col_map.get_mut(&tok).is_some_and(|postings| {
                    postings.remove(&record_id);
                    postings.is_empty()
                });
                if empty {
                    col_map.remove(&tok);
                }
            }
        }
    }

    pub(crate) fn upsert_record(&mut self, state: &RecordState) {
        self.remove_record(state.record_id);
        if state.is_shredded() || state.is_trashed() {
            return;
        }
        let Some(field_filter) = self.registered.get(&state.collection) else {
            return;
        };

        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        for (name, cell) in &state.fields {
            if let Some(allowed) = field_filter
                && !allowed.contains(name)
            {
                continue;
            }
            match &cell.value {
                FieldValue::Text(s) => {
                    for tok in tokenize_terms(s) {
                        *counts.entry(tok).or_insert(0) += 1;
                    }
                }
                FieldValue::CollaborativeText(crdt) => {
                    for tok in tokenize_terms(&crdt.render_string()) {
                        *counts.entry(tok).or_insert(0) += 1;
                    }
                }
                FieldValue::TextList(items) => {
                    for item in items {
                        for tok in tokenize_terms(item) {
                            *counts.entry(tok).or_insert(0) += 1;
                        }
                    }
                }
                _ => {}
            }
        }

        if counts.is_empty() {
            return;
        }
        let col_map = self.inverted.entry(state.collection.clone()).or_default();
        let mut unique_tokens = Vec::with_capacity(counts.len());
        for (tok, freq) in counts {
            col_map
                .entry(tok.clone())
                .or_default()
                .insert(state.record_id, freq);
            unique_tokens.push(tok);
        }
        self.reverse
            .insert(state.record_id, (state.collection.clone(), unique_tokens));
    }

    /// Searches `collection` using exact + prefix matching over the inverted `BTreeMap` index.
    pub(crate) fn search(
        &self,
        collection: &str,
        query: &str,
        mode: SearchMode,
        limit: usize,
    ) -> Vec<SearchHit> {
        let Some(col_map) = self.inverted.get(collection) else {
            return Vec::new();
        };
        let mut q_terms = tokenize_terms(query);
        q_terms.sort();
        q_terms.dedup();
        if q_terms.is_empty() || limit == 0 {
            return Vec::new();
        }

        // Accumulate `(score, matched_distinct_terms)` per RecordId.
        let mut scores: BTreeMap<RecordId, (u32, usize)> = BTreeMap::new();
        for term in &q_terms {
            let mut per_term_hits: BTreeMap<RecordId, u32> = BTreeMap::new();
            for (indexed_tok, postings) in col_map.range(term.clone()..) {
                if !indexed_tok.starts_with(term.as_str()) {
                    break;
                }
                let weight: u32 = if indexed_tok == term { 3 } else { 1 };
                for (rec_id, freq) in postings {
                    let pts = weight.saturating_mul((*freq).min(10));
                    let entry = per_term_hits.entry(*rec_id).or_insert(0);
                    *entry = (*entry).max(pts);
                }
            }
            for (rec_id, pts) in per_term_hits {
                let entry = scores.entry(rec_id).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(pts);
                entry.1 += 1;
            }
        }

        let required_terms = match mode {
            SearchMode::MatchAll => q_terms.len(),
            SearchMode::MatchAny => 1,
        };

        let mut hits: Vec<SearchHit> = scores
            .into_iter()
            .filter(|(_, (_, matched))| *matched >= required_terms)
            .map(|(record_id, (score, matched_terms))| SearchHit {
                record_id,
                score,
                matched_terms,
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.matched_terms.cmp(&a.matched_terms))
                .then_with(|| a.record_id.as_bytes().cmp(b.record_id.as_bytes()))
        });
        hits.truncate(limit);
        hits
    }
}
