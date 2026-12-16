#![forbid(unsafe_code)]

//! Single-pass streaming XML Canonicalization directly from raw XML source.
//!
//! Avoids allocating a full DOM arena when canonicalizing a whole document (or
//! a document excluding a single enveloped `<ds:Signature>` subtree). Every
//! accepted document produces byte-identical output to `uppsala::parse` +
//! `bergshamra_c14n::canonicalize_doc_to`, while any complex or potentially
//! malformed construct (`<!DOCTYPE`, unknown entity references, mismatched
//! tags, duplicate attributes, C14N 1.1, etc.) returns `Ok(None)` so the caller
//! seamlessly falls back to the full `uppsala` DOM pipeline.

use crate::{escape, C14nMode, C14nSink};
use bergshamra_core::{ns, Error};
use bergshamra_xml::document::IdAttrMatcher;
use memchr::memchr;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::ops::Range;
use uppsala::c14n::{simd_scan_c14n_attr_clean, simd_scan_c14n_text_clean};

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";
const BUF_CAPACITY: usize = 96 * 1024;
const BUF_FLUSH_THRESHOLD: usize = 88 * 1024;

/// Options controlling streaming canonicalization for DSig and C14N.
#[derive(Debug, Clone)]
pub struct StreamOptions<'a> {
    /// C14N algorithm (Inclusive 1.0 or Exclusive 1.0, with/without comments).
    pub mode: C14nMode,
    /// InclusiveNamespaces PrefixList (used only for Exclusive C14N).
    pub inclusive_prefixes: &'a [&'a str],
    /// Whether comments are actually emitted (callers with bare `#id` or empty
    /// URI set this to `false` even when `mode.with_comments()` is `true`,
    /// matching `NodeSet::all_without_comments` / `tree_without_comments`).
    pub emit_comments: bool,
    /// Whether PIs/comments outside the document element are emitted (`true`
    /// for whole-document / `URI=""`, `false` for `#<root_id>`).
    pub include_top_level_misc: bool,
    /// Optional byte range of an enveloped `<ds:Signature>...</ds:Signature>`
    /// element to exclude from canonical output.
    pub skip_range: Option<Range<usize>>,
    /// ID attribute names to check for duplicates (in addition to `xml:id`).
    /// Attributes are matched by local name whatever their prefix, and a
    /// qualified entry such as `wsu:Id` contributes its local part; see
    /// [`IdAttrMatcher`]. Empty slice disables ID tracking.
    pub id_attrs: &'a [&'a str],
    /// Pre-existing ID values (e.g. parsed from an excluded `<ds:Signature>`)
    /// seeded into the duplicate-ID detector before streaming.
    pub initial_ids: &'a [&'a str],
    /// Optional expected root element ID value (for `sign_enveloped`).
    pub expected_root_id: Option<&'a str>,
}

/// Metadata captured during a completed streaming canonicalization.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    /// Byte offset immediately after the root element's start tag `>`.
    pub root_start_tag_end: usize,
    /// Whether the root element was self-closing (`<root/>`).
    pub root_is_self_closing: bool,
    /// Whether the root element carried an ID attribute matching `expected_root_id`.
    pub root_id_matched: bool,
    /// First duplicate ID encountered, if any (mirrors `build_id_map` error).
    pub duplicate_id: Option<String>,
    /// Root element's own namespace declarations `(prefix, uri)`.
    pub root_ns_decls: Vec<(String, String)>,
    /// Root element's own `xml:*` attributes `(local_name, value)`.
    pub root_xml_attrs: Vec<(String, String)>,
    /// Whether the root element carried any `xml:*` attributes.
    pub root_has_xml_attrs: bool,
}

/// Information discovered by quickly inspecting the start of an XML document
/// for a root-level enveloped `<ds:Signature>`.
#[derive(Debug, Clone)]
pub struct EnvelopedSigInfo {
    /// Exact pre-order `uppsala` node index of the document element.
    pub root_node_index: usize,
    /// ID attribute values found on the document element.
    pub root_ids: Vec<String>,
    /// Root element's own namespace declarations `(prefix, uri)`.
    pub root_ns_decls: Vec<(String, String)>,
    /// Whether the root element carried any `xml:*` attributes.
    pub root_has_xml_attrs: bool,
    /// Exact pre-order `uppsala` node index of `<ds:Signature>`.
    pub sig_node_index: usize,
    /// Byte range of `<ds:Signature...>...</ds:Signature>` inside `xml`.
    pub sig_range: Range<usize>,
}

/// Buffered writer that batches small C14N fragments into 64 KiB chunks before
/// invoking `C14nSink::write`.
struct StageBuf<'s, W: C14nSink> {
    sink: &'s mut W,
    buf: Vec<u8>,
}

impl<'s, W: C14nSink> StageBuf<'s, W> {
    fn new(sink: &'s mut W) -> Self {
        Self {
            sink,
            buf: Vec::with_capacity(BUF_CAPACITY),
        }
    }

    #[inline(always)]
    fn maybe_flush(&mut self) {
        if self.buf.len() >= BUF_FLUSH_THRESHOLD {
            self.flush();
        }
    }

    #[inline]
    fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.sink.write(&self.buf);
            self.buf.clear();
        }
    }

    #[inline(always)]
    fn push_byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    #[inline(always)]
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline(always)]
    fn push_bytes_streaming(&mut self, bytes: &[u8]) {
        if bytes.len() >= BUF_FLUSH_THRESHOLD {
            self.flush();
            self.sink.write(bytes);
        } else {
            self.buf.extend_from_slice(bytes);
            if self.buf.len() >= BUF_FLUSH_THRESHOLD {
                self.flush();
            }
        }
    }
}

impl<W: C14nSink> C14nSink for StageBuf<'_, W> {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        self.push_bytes(bytes);
    }

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        self.push_byte(byte);
    }
}

/// Owned-or-borrowed string slice referencing either the input `&'a str` or the
/// reusable `scratch` buffer.
#[derive(Clone, Copy)]
enum ValRef<'a> {
    /// Clean slice straight from `xml` that needs NO attribute escaping.
    CleanBorrowed(&'a str),
    /// Slice from `xml` that may need attribute escaping (e.g. single-quoted with `"`).
    RawBorrowed(&'a str),
    /// Normalized value stored inside `scratch[start..end]`, needs attribute escaping.
    Scratch(usize, usize),
}

impl<'a> ValRef<'a> {
    #[inline(always)]
    fn as_str<'b>(&'b self, scratch: &'b str) -> &'b str
    where
        'a: 'b,
    {
        match *self {
            ValRef::CleanBorrowed(s) | ValRef::RawBorrowed(s) => s,
            ValRef::Scratch(s, e) => &scratch[s..e],
        }
    }
}

const URI_NONE: u32 = u32::MAX;
const URI_EMPTY: u32 = 0;

#[inline(always)]
fn prefix_hash(pb: &[u8]) -> usize {
    let len = pb.len();
    ((pb[0] as usize).wrapping_mul(17) ^ (pb[len - 1] as usize).wrapping_mul(31) ^ len) & 63
}

fn format_ns_decl_bytes(prefix: &str, uri: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + prefix.len() + uri.len());
    out.extend_from_slice(b" xmlns");
    if !prefix.is_empty() {
        out.push(b':');
        out.extend_from_slice(prefix.as_bytes());
    }
    out.extend_from_slice(b"=\"");
    escape::escape_attr_into(&mut out, uri);
    out.push(b'"');
    out
}

const STREAM_MAP_THRESHOLD: usize = 16;

/// Prefixes declared on the element currently being scanned, used to reject
/// a repeated `xmlns`/`xmlns:p` on one start tag.
///
/// A short linear list covers ordinary elements. Past
/// [`ElemNsSeen::LINEAR_LIMIT`] declarations it switches to a hash set so an
/// element carrying tens of thousands of declarations costs linear rather
/// than quadratic time on unauthenticated input (ADR 0015).
struct ElemNsSeen<'a> {
    list: Vec<&'a str>,
    set: FxHashSet<&'a str>,
}

impl<'a> ElemNsSeen<'a> {
    const LINEAR_LIMIT: usize = 16;

    fn new() -> Self {
        Self {
            list: Vec::with_capacity(Self::LINEAR_LIMIT),
            set: FxHashSet::default(),
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.list.clear();
        if !self.set.is_empty() {
            self.set.clear();
        }
    }

    /// Record `prefix`; returns `false` if it was already declared on this
    /// element.
    #[inline]
    fn insert(&mut self, prefix: &'a str) -> bool {
        if self.list.len() < Self::LINEAR_LIMIT {
            if self.list.contains(&prefix) {
                return false;
            }
            self.list.push(prefix);
            return true;
        }
        if self.set.is_empty() {
            self.set.extend(self.list.iter().copied());
        }
        if !self.set.insert(prefix) {
            return false;
        }
        self.list.push(prefix);
        true
    }
}

/// Interned namespace scope/rendered table for streaming C14N.
///
/// Uses integer URI IDs (`0` = empty `""`, `u32::MAX` = none), a 64-byte
/// direct-mapped prefix cache + lazy hash index, sparse pending tracking for
/// slots >= 64, and pre-formatted ` xmlns:pfx="escaped_uri"` byte buffers so
/// Exclusive C14N emits declarations with a single memcpy and zero `Cow`
/// clones or repeated escaping.
struct StreamNs<'a> {
    prefixes: Vec<&'a str>,
    prefix_map: Option<FxHashMap<&'a str, usize>>,
    /// Interned URIs (`uris[0] == ""`).
    uris: Vec<Cow<'a, str>>,
    uri_map: Option<FxHashMap<Cow<'a, str>, u32>>,
    /// Per-prefix current in-scope URI id (`URI_NONE` if unbound).
    inscope: Vec<u32>,
    /// Per-prefix pre-formatted ` xmlns:pfx="escaped_uri"` for current `inscope`.
    inscope_decl: Vec<Option<Vec<u8>>>,
    /// Per-prefix currently rendered URI id (`URI_NONE` if never rendered).
    rendered: Vec<u32>,
    no_decl_mask: u64,
    /// Active slots >= 64 that currently require an `xmlns` declaration.
    pending_high: Vec<usize>,
    /// For `slot >= 64`, `pending_high_pos[slot - 64]` is its index in
    /// `pending_high`, or `u32::MAX` if not pending.
    pending_high_pos: Vec<u32>,
    /// Generation-tagged deduplication markers for `ns_decl_slots` per element.
    decl_seen_epoch: Vec<u32>,
    decl_epoch: u32,
    lookup_cache: [u8; 64],
    inscope_undo: Vec<(usize, u32, Option<Vec<u8>>)>,
    rendered_undo: Vec<(usize, u32)>,
}

impl<'a> StreamNs<'a> {
    fn new() -> Self {
        let mut prefixes = Vec::with_capacity(32);
        prefixes.push("");
        let mut uris = Vec::with_capacity(32);
        uris.push(Cow::Borrowed("")); // URI_EMPTY = 0
        let mut inscope = Vec::with_capacity(32);
        inscope.push(URI_NONE);
        let mut inscope_decl = Vec::with_capacity(32);
        inscope_decl.push(None);
        let mut rendered = Vec::with_capacity(32);
        rendered.push(URI_NONE);
        let mut decl_seen_epoch = Vec::with_capacity(32);
        decl_seen_epoch.push(0);
        Self {
            prefixes,
            prefix_map: None,
            uris,
            uri_map: None,
            inscope,
            inscope_decl,
            rendered,
            no_decl_mask: u64::MAX,
            pending_high: Vec::new(),
            pending_high_pos: Vec::new(),
            decl_seen_epoch,
            decl_epoch: 0,
            lookup_cache: [0xFF; 64],
            inscope_undo: Vec::with_capacity(64),
            rendered_undo: Vec::with_capacity(64),
        }
    }

    #[inline(always)]
    fn begin_element_decls(&mut self) {
        self.decl_epoch = self.decl_epoch.wrapping_add(1);
        if self.decl_epoch == 0 {
            self.decl_seen_epoch.fill(0);
            self.decl_epoch = 1;
        }
    }

    #[inline(always)]
    fn mark_decl_seen(&mut self, slot: usize) -> bool {
        if self.decl_seen_epoch[slot] == self.decl_epoch {
            return false;
        }
        self.decl_seen_epoch[slot] = self.decl_epoch;
        true
    }

    #[inline(always)]
    fn lookup(&self, prefix: &str) -> Option<usize> {
        if prefix.is_empty() {
            return Some(0);
        }
        let pb = prefix.as_bytes();
        let h = prefix_hash(pb);
        let cached = self.lookup_cache[h] as usize;
        if cached < self.prefixes.len() && self.prefixes[cached].as_bytes() == pb {
            return Some(cached);
        }
        if let Some(ref map) = self.prefix_map {
            return map.get(prefix).copied();
        }
        let plen = pb.len();
        let p0 = pb[0];
        for (i, &p) in self.prefixes.iter().enumerate().skip(1) {
            let b = p.as_bytes();
            if b.len() == plen && b[0] == p0 && b == pb {
                return Some(i);
            }
        }
        None
    }

    #[inline]
    fn intern(&mut self, prefix: &'a str) -> usize {
        if let Some(slot) = self.lookup(prefix) {
            return slot;
        }
        let slot = self.prefixes.len();
        self.prefixes.push(prefix);
        self.inscope.push(URI_NONE);
        self.inscope_decl.push(None);
        self.rendered.push(URI_NONE);
        self.decl_seen_epoch.push(0);
        if slot >= 64 {
            self.pending_high_pos.push(u32::MAX);
        }
        if slot < 255 && !prefix.is_empty() {
            let h = prefix_hash(prefix.as_bytes());
            if self.lookup_cache[h] == 0xFF {
                self.lookup_cache[h] = slot as u8;
            }
        }
        if let Some(ref mut map) = self.prefix_map {
            map.insert(prefix, slot);
        } else if self.prefixes.len() > STREAM_MAP_THRESHOLD {
            let mut map =
                FxHashMap::with_capacity_and_hasher(self.prefixes.len() * 2, Default::default());
            for (i, &p) in self.prefixes.iter().enumerate().skip(1) {
                map.insert(p, i);
            }
            self.prefix_map = Some(map);
        }
        self.update_mask_bit(slot);
        slot
    }

    #[inline]
    fn intern_uri(&mut self, uri: Cow<'a, str>) -> u32 {
        if uri.is_empty() {
            return URI_EMPTY;
        }
        if let Some(ref map) = self.uri_map {
            if let Some(&id) = map.get(uri.as_ref()) {
                return id;
            }
        } else {
            let ub = uri.as_bytes();
            for (i, existing) in self.uris.iter().enumerate().skip(1) {
                if existing.as_bytes() == ub {
                    return i as u32;
                }
            }
        }
        let id = self.uris.len() as u32;
        if let Some(ref mut map) = self.uri_map {
            map.insert(uri.clone(), id);
            self.uris.push(uri);
        } else {
            self.uris.push(uri);
            if self.uris.len() > STREAM_MAP_THRESHOLD {
                let mut map =
                    FxHashMap::with_capacity_and_hasher(self.uris.len() * 2, Default::default());
                for (i, existing) in self.uris.iter().enumerate().skip(1) {
                    map.insert(existing.clone(), i as u32);
                }
                self.uri_map = Some(map);
            }
        }
        id
    }

    #[inline(always)]
    fn update_mask_bit(&mut self, slot: usize) {
        let no_decl = if self.prefixes[slot] == "xml" {
            true
        } else {
            let ins = self.inscope[slot];
            let ren = self.rendered[slot];
            if ins != URI_NONE {
                ren == ins
            } else if slot == 0 {
                ren == URI_NONE || ren == URI_EMPTY
            } else {
                true
            }
        };
        if slot < 64 {
            if no_decl {
                self.no_decl_mask |= 1u64 << slot;
            } else {
                self.no_decl_mask &= !(1u64 << slot);
            }
        } else {
            let hi = slot - 64;
            let pos = self.pending_high_pos[hi];
            if !no_decl {
                if pos == u32::MAX {
                    self.pending_high_pos[hi] = self.pending_high.len() as u32;
                    self.pending_high.push(slot);
                }
            } else if pos != u32::MAX {
                let idx = pos as usize;
                self.pending_high.swap_remove(idx);
                if idx < self.pending_high.len() {
                    let moved_slot = self.pending_high[idx];
                    self.pending_high_pos[moved_slot - 64] = idx as u32;
                }
                self.pending_high_pos[hi] = u32::MAX;
            }
        }
    }

    #[inline]
    fn push_inscope(&mut self, prefix: &'a str, uri: Cow<'a, str>) {
        if prefix == "xml" {
            return;
        }
        let slot = self.intern(prefix);
        let (new_id, new_decl) = if uri.is_empty() {
            (URI_NONE, None)
        } else {
            let decl = format_ns_decl_bytes(prefix, uri.as_ref());
            let uid = self.intern_uri(uri);
            (uid, Some(decl))
        };
        let prev = std::mem::replace(&mut self.inscope[slot], new_id);
        let prev_decl = std::mem::replace(&mut self.inscope_decl[slot], new_decl);
        self.inscope_undo.push((slot, prev, prev_decl));
        self.update_mask_bit(slot);
    }

    #[inline]
    fn pop_inscope(&mut self, mark: usize) {
        while self.inscope_undo.len() > mark {
            if let Some((slot, prev, prev_decl)) = self.inscope_undo.pop() {
                self.inscope[slot] = prev;
                self.inscope_decl[slot] = prev_decl;
                self.update_mask_bit(slot);
            }
        }
    }

    #[inline(always)]
    fn push_rendered(&mut self, slot: usize, uri_id: u32) {
        let prev = std::mem::replace(&mut self.rendered[slot], uri_id);
        self.rendered_undo.push((slot, prev));
        self.update_mask_bit(slot);
    }

    #[inline(always)]
    fn pop_rendered(&mut self, mark: usize) {
        while self.rendered_undo.len() > mark {
            if let Some((slot, prev)) = self.rendered_undo.pop() {
                self.rendered[slot] = prev;
                self.update_mask_bit(slot);
            }
        }
    }

    #[inline(always)]
    fn needed_decl_slot(&self, slot: usize) -> Option<bool> {
        if slot < 64 && (self.no_decl_mask & (1u64 << slot)) != 0 {
            return None;
        }
        if self.prefixes[slot] == "xml" {
            return None;
        }
        let ins = self.inscope[slot];
        let ren = self.rendered[slot];
        if ins != URI_NONE {
            (ren != ins).then_some(true)
        } else if slot == 0 {
            (ren != URI_NONE && ren != URI_EMPTY).then_some(false)
        } else {
            None
        }
    }

    #[inline(always)]
    fn inscope_uri_str(&self, slot: usize) -> &str {
        let id = self.inscope[slot];
        if id == URI_NONE {
            ""
        } else {
            self.uris[id as usize].as_ref()
        }
    }

    fn clone_snapshot(&self) -> Self {
        Self {
            prefixes: self.prefixes.clone(),
            prefix_map: self.prefix_map.clone(),
            uris: self.uris.clone(),
            uri_map: self.uri_map.clone(),
            inscope: self.inscope.clone(),
            inscope_decl: self.inscope_decl.clone(),
            rendered: self.rendered.clone(),
            no_decl_mask: self.no_decl_mask,
            pending_high: self.pending_high.clone(),
            pending_high_pos: self.pending_high_pos.clone(),
            decl_seen_epoch: vec![0; self.prefixes.len()],
            decl_epoch: 0,
            lookup_cache: self.lookup_cache,
            inscope_undo: Vec::with_capacity(16),
            rendered_undo: Vec::with_capacity(16),
        }
    }
}

#[derive(Clone, Copy)]
struct ParsedAttr<'a> {
    ns_slot: Option<usize>, // None = unqualified, Some(usize::MAX) = XML_NS, else slot in StreamNs
    prefix: Option<&'a str>,
    local: &'a str,
    val: ValRef<'a>,
}

/// Fast ASCII XML whitespace check (` `, `\t`, `\r`, `\n`).
#[inline(always)]
fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Fast check for ASCII XML NCNameStartChar (falls back on non-ASCII).
#[inline(always)]
fn is_ascii_ncname_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Check if an attribute value needs normalization or escaping.
static ATTR_RAW_SPECIAL_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    t[b'&' as usize] = 1;
    t[b'<' as usize] = 1;
    t[b'\r' as usize] = 1;
    t[b'\n' as usize] = 1;
    t[b'\t' as usize] = 1;
    t
};

/// Skip XML whitespace bytes starting at `pos`.
#[inline(always)]
fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_xml_ws(bytes[pos]) {
        pos += 1;
    }
    pos
}

/// 0 = stop, 1 = normal ASCII NameChar, 2 = ':', 3 = non-ASCII (>= 0x80)
static QNAME_CONT_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = b'a' as usize;
    while i <= b'z' as usize {
        t[i] = 1;
        i += 1;
    }
    let mut i = b'A' as usize;
    while i <= b'Z' as usize {
        t[i] = 1;
        i += 1;
    }
    let mut i = b'0' as usize;
    while i <= b'9' as usize {
        t[i] = 1;
        i += 1;
    }
    t[b'_' as usize] = 1;
    t[b'-' as usize] = 1;
    t[b'.' as usize] = 1;
    t[b':' as usize] = 2;
    let mut i = 0x80usize;
    while i < 256 {
        t[i] = 3;
        i += 1;
    }
    t
};

static TEXT_STOP_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    t[b'<' as usize] = 1;
    t[b'>' as usize] = 1;
    t[b'&' as usize] = 1;
    t[b'\r' as usize] = 1;
    t
};

/// Parse an ASCII QName at `pos` using a single L1-resident LUT (avoids
/// out-of-line AVX2 call / `vzeroupper` overhead on short tag & attr names).
/// Returns `None` if invalid or non-ASCII (caller falls back to `uppsala::parse`).
#[inline(always)]
fn parse_ascii_qname<'a>(
    xml: &'a str,
    bytes: &[u8],
    pos: usize,
) -> Option<(&'a str, Option<usize>, usize)> {
    if pos >= bytes.len() {
        return None;
    }
    let first = bytes[pos];
    if !is_ascii_ncname_start(first) {
        return None;
    }
    let mut i = pos + 1;
    let mut colon: Option<usize> = None;
    while i < bytes.len() {
        match QNAME_CONT_LUT[bytes[i] as usize] {
            1 => i += 1,
            0 => break,
            2 => {
                if colon.is_some() {
                    return None;
                }
                colon = Some(i - pos);
                i += 1;
            }
            _ => return None, // non-ASCII -> DOM fallback
        }
    }
    if let Some(c) = colon {
        let local_start = pos + c + 1;
        if local_start >= i || !is_ascii_ncname_start(bytes[local_start]) {
            return None;
        }
    }
    Some((&xml[pos..i], colon, i))
}

/// Validate the body of an XML declaration between `<?xml` and `?>` per
/// XML 1.0 §2.8 (`VersionInfo EncodingDecl? SDDecl? S?`).
/// Returns `false` on any malformed or unexpected construct so the caller
/// falls back to `uppsala::parse`.
fn validate_xml_decl(body: &[u8]) -> bool {
    fn parse_quoted(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
        let quote = *bytes.get(pos)?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        let rest = &bytes[pos + 1..];
        let rel_end = memchr(quote, rest)?;
        Some((&rest[..rel_end], pos + 1 + rel_end + 1))
    }

    fn parse_eq(bytes: &[u8], pos: usize) -> Option<usize> {
        let p = skip_ws(bytes, pos);
        if bytes.get(p) != Some(&b'=') {
            return None;
        }
        Some(skip_ws(bytes, p + 1))
    }

    if body.is_empty() || !is_xml_ws(body[0]) {
        return false;
    }
    let mut p = skip_ws(body, 0);

    // Required: version = "1.0" | "1.1"
    if !body[p..].starts_with(b"version") {
        return false;
    }
    let Some(vp) = parse_eq(body, p + 7) else {
        return false;
    };
    let Some((ver, next_p)) = parse_quoted(body, vp) else {
        return false;
    };
    if ver != b"1.0" && ver != b"1.1" {
        return false;
    }
    p = next_p;

    let has_ws_after_ver = p < body.len() && is_xml_ws(body[p]);
    p = skip_ws(body, p);

    // Optional: encoding = EncName
    if body[p..].starts_with(b"encoding") {
        if !has_ws_after_ver {
            return false;
        }
        let Some(ep) = parse_eq(body, p + 8) else {
            return false;
        };
        let Some((enc, next_p)) = parse_quoted(body, ep) else {
            return false;
        };
        if enc.is_empty()
            || !enc[0].is_ascii_alphabetic()
            || !enc[1..]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
        p = next_p;

        let has_ws_after_enc = p < body.len() && is_xml_ws(body[p]);
        p = skip_ws(body, p);
        if body[p..].starts_with(b"standalone") {
            if !has_ws_after_enc {
                return false;
            }
            let Some(sp) = parse_eq(body, p + 10) else {
                return false;
            };
            let Some((sa, next_p)) = parse_quoted(body, sp) else {
                return false;
            };
            if sa != b"yes" && sa != b"no" {
                return false;
            }
            p = next_p;
        }
    } else if body[p..].starts_with(b"standalone") {
        if !has_ws_after_ver {
            return false;
        }
        let Some(sp) = parse_eq(body, p + 10) else {
            return false;
        };
        let Some((sa, next_p)) = parse_quoted(body, sp) else {
            return false;
        };
        if sa != b"yes" && sa != b"no" {
            return false;
        }
        p = next_p;
    }

    p = skip_ws(body, p);
    p == body.len()
}

/// Decode a single XML entity / numeric character reference `&...;` starting at
/// `bytes[pos] == b'&'`. Returns `(decoded_char, next_pos_after_semi)` or `None`
/// on unknown entity / malformed reference (triggers DOM fallback).
fn decode_entity(bytes: &[u8], pos: usize) -> Option<(char, usize)> {
    let rest = bytes.get(pos + 1..)?;
    let semi = memchr(b';', rest)?;
    if semi == 0 || semi > 16 {
        return None;
    }
    let body = &rest[..semi];
    let next = pos + 1 + semi + 1;
    if body[0] == b'#' {
        let code: u32 = if body.len() > 1 && body[1] == b'x' {
            if body.len() == 2 {
                return None;
            }
            let mut v = 0u32;
            for &d in &body[2..] {
                let digit = match d {
                    b'0'..=b'9' => (d - b'0') as u32,
                    b'a'..=b'f' => (d - b'a' + 10) as u32,
                    b'A'..=b'F' => (d - b'A' + 10) as u32,
                    _ => return None,
                };
                v = v.checked_mul(16)?.checked_add(digit)?;
                if v > 0x10_FFFF {
                    return None;
                }
            }
            v
        } else {
            if body.len() == 1 {
                return None;
            }
            let mut v = 0u32;
            for &d in &body[1..] {
                if !d.is_ascii_digit() {
                    return None;
                }
                v = v.checked_mul(10)?.checked_add((d - b'0') as u32)?;
                if v > 0x10_FFFF {
                    return None;
                }
            }
            v
        };
        if !is_xml_char(code) {
            return None;
        }
        let ch = char::from_u32(code)?;
        return Some((ch, next));
    }
    let ch = match body {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        _ => return None,
    };
    Some((ch, next))
}

/// Normalize a raw XML attribute value into `scratch` per XML 1.0 §3.3.3.
/// Returns `None` on `<` or malformed/unknown entity (triggers DOM fallback).
fn normalize_attr_value(raw: &str, scratch: &mut String) -> Option<(usize, usize)> {
    let start = scratch.len();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => return None,
            b'\r' => {
                scratch.push(' ');
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' | b'\t' => {
                scratch.push(' ');
                i += 1;
            }
            b'&' => {
                let (ch, next) = decode_entity(bytes, i)?;
                scratch.push(ch);
                i = next;
            }
            _ => {
                let run_start = i;
                i += 1;
                while i < bytes.len() && ATTR_RAW_SPECIAL_LUT[bytes[i] as usize] == 0 {
                    i += 1;
                }
                scratch.push_str(&raw[run_start..i]);
            }
        }
    }
    Some((start, scratch.len()))
}

/// Parse an attribute value starting at quote (`"` or `'`). Uses an inline
/// 16-byte fast scan for short attributes (`xml:lang="en"`, `use="signing"`,
/// etc.) before falling into single-pass AVX2/SSE2 scanning for longer URIs.
/// Returns `(ValRef, next_pos_after_quote)`.
#[inline(always)]
fn parse_attr_value<'a>(
    xml: &'a str,
    bytes: &[u8],
    pos: usize,
    scratch: &mut String,
) -> Option<(ValRef<'a>, usize)> {
    let quote = *bytes.get(pos)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let val_start = pos + 1;
    let rest = &bytes[val_start..];

    // Fast inline scan for short attributes (<= 16 bytes) without AVX2 call overhead.
    let inline_limit = rest.len().min(16);
    let mut hit = 0usize;
    while hit < inline_limit {
        let b = rest[hit];
        if b == quote || ATTR_RAW_SPECIAL_LUT[b as usize] != 0 {
            break;
        }
        hit += 1;
    }
    if hit == inline_limit && hit < rest.len() {
        hit += simd_scan_c14n_attr_clean(&rest[hit..], quote);
    }

    if hit >= rest.len() {
        return None;
    }
    if rest[hit] == quote {
        // Fast path: reached closing quote with zero &, <, \r, \n, \t!
        let val_end = val_start + hit;
        let val_str = &xml[val_start..val_end];
        let next = val_end + 1;
        if quote == b'"' {
            return Some((ValRef::CleanBorrowed(val_str), next));
        }
        if memchr(b'"', &bytes[val_start..val_end]).is_none() {
            return Some((ValRef::CleanBorrowed(val_str), next));
        }
        return Some((ValRef::RawBorrowed(val_str), next));
    }
    // Slow path: hit &, <, \r, \n, or \t before closing quote.
    let rel_end = memchr(quote, &rest[hit..])?;
    let val_end = val_start + hit + rel_end;
    let val_str = &xml[val_start..val_end];
    let (s, e) = normalize_attr_value(val_str, scratch)?;
    Some((ValRef::Scratch(s, e), val_end + 1))
}

/// Write a text slice with XML 1.0 CRLF normalization and C14N text escaping.
#[inline]
fn write_normalized_text_escaped<W: C14nSink>(out: &mut StageBuf<'_, W>, s: &str) {
    let bytes = s.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let run = simd_scan_c14n_text_clean(&bytes[pos..]);
        if run > 0 {
            out.push_bytes_streaming(&bytes[pos..pos + run]);
            pos += run;
            if pos >= bytes.len() {
                break;
            }
        }
        match bytes[pos] {
            b'&' => {
                out.push_bytes(b"&amp;");
                pos += 1;
            }
            b'<' => {
                out.push_bytes(b"&lt;");
                pos += 1;
            }
            b'>' => {
                out.push_bytes(b"&gt;");
                pos += 1;
            }
            b'\r' => {
                out.push_byte(b'\n');
                if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            _ => unreachable!(),
        }
    }
}

#[inline]
fn write_crlf_normalized<W: C14nSink>(out: &mut StageBuf<'_, W>, bytes: &[u8]) {
    if memchr(b'\r', bytes).is_none() {
        out.push_bytes(bytes);
        return;
    }
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i > last {
                out.push_bytes(&bytes[last..i]);
            }
            out.push_byte(b'\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            last = i;
        } else {
            i += 1;
        }
    }
    if last < bytes.len() {
        out.push_bytes(&bytes[last..]);
    }
}

/// Emit text content between `<` tags starting at `pos` inside an element.
/// Uses an inline 16-byte scan for short whitespace/text nodes before calling
/// single-pass AVX2/SSE2 scanning for `{ '<', '>', '&', '\r' }`.
/// Returns `Some(next_pos)` where `bytes[next_pos] == b'<'`, or `None` on
/// malformed XML (triggers DOM fallback).
#[inline(always)]
fn stream_element_text<W: C14nSink>(
    bytes: &[u8],
    mut pos: usize,
    out: &mut StageBuf<'_, W>,
) -> Option<usize> {
    if bytes.get(pos) == Some(&b'<') {
        return Some(pos);
    }
    let text_start = pos;
    loop {
        let rest = &bytes[pos..];
        let inline_limit = rest.len().min(16);
        let mut rel = 0usize;
        while rel < inline_limit {
            if TEXT_STOP_LUT[rest[rel] as usize] != 0 {
                break;
            }
            rel += 1;
        }
        if rel == inline_limit && rel < rest.len() {
            rel += simd_scan_c14n_text_clean(&rest[rel..]);
        }
        if rel >= rest.len() {
            return None;
        }
        let hit = pos + rel;
        let ch = bytes[hit];
        if hit > pos {
            out.push_bytes_streaming(&bytes[pos..hit]);
        }
        match ch {
            b'<' => return Some(hit),
            b'>' => {
                // Reject forbidden `]]>` in element text (XML 1.0 §2.4)
                if hit >= text_start + 2 && bytes[hit - 1] == b']' && bytes[hit - 2] == b']' {
                    return None;
                }
                out.push_bytes(b"&gt;");
                pos = hit + 1;
            }
            b'\r' => {
                // XML 1.0 §2.11: literal CR or CRLF becomes LF
                out.push_byte(b'\n');
                if hit + 1 < bytes.len() && bytes[hit + 1] == b'\n' {
                    pos = hit + 2;
                } else {
                    pos = hit + 1;
                }
            }
            b'&' => {
                let (decoded, next) = decode_entity(bytes, hit)?;
                match decoded {
                    '&' => out.push_bytes(b"&amp;"),
                    '<' => out.push_bytes(b"&lt;"),
                    '>' => out.push_bytes(b"&gt;"),
                    '\r' => out.push_bytes(b"&#xD;"),
                    c => {
                        let mut tmp = [0u8; 4];
                        out.push_bytes(c.encode_utf8(&mut tmp).as_bytes());
                    }
                }
                pos = next;
            }
            _ => unreachable!(),
        }
    }
}

/// XML 1.0 section 2.2 permits these scalar values in literals and character references.
fn is_xml_char(code: u32) -> bool {
    matches!(code, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

/// Fast byte-level XML 1.0 §2.2 `Char` validator for valid UTF-8 strings.
///
/// Because `xml: &str` is already valid UTF-8 (so surrogates U+D800..=U+DFFF
/// cannot appear), the only forbidden characters are:
/// - ASCII control bytes `< 0x20` other than `\t` (0x09), `\n` (0x0A), `\r` (0x0D)
/// - `U+FFFE` (`[0xEF, 0xBF, 0xBE]`) and `U+FFFF` (`[0xEF, 0xBF, 0xBF]`)
///
/// `0xEF` can only appear as a 3-byte UTF-8 lead byte (never a continuation byte),
/// so scanning 64-byte chunks with a branchless reduction lets LLVM auto-vectorize
/// without per-character UTF-8 decoding.
fn all_xml_chars(xml: &str) -> bool {
    let bytes = xml.as_bytes();
    let mut offset = 0;

    let (chunks, remainder) = bytes.as_chunks::<64>();

    for chunk in chunks {
        let mut suspect = 0u8;
        for &b in chunk {
            let ctrl = u8::from(b < 0x20)
                & u8::from(b != b'\t')
                & u8::from(b != b'\n')
                & u8::from(b != b'\r');
            suspect |= ctrl | u8::from(b == 0xEF);
        }
        if suspect != 0 {
            for (i, &b) in chunk.iter().enumerate() {
                if b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r' {
                    return false;
                }
                if b == 0xEF {
                    let pos = offset + i;
                    if bytes.get(pos + 1) == Some(&0xBF)
                        && matches!(bytes.get(pos + 2), Some(&0xBE | &0xBF))
                    {
                        return false;
                    }
                }
            }
        }
        offset += 64;
    }

    for (i, &b) in remainder.iter().enumerate() {
        if b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r' {
            return false;
        }
        if b == 0xEF {
            let pos = offset + i;
            if bytes.get(pos + 1) == Some(&0xBF)
                && matches!(bytes.get(pos + 2), Some(&0xBE | &0xBF))
            {
                return false;
            }
        }
    }

    true
}

/// Find `-->` starting at `pos` (after `<!--`). Rejects `--` inside comment
/// and `--->` per XML 1.0 §2.5.
fn find_comment_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    while let Some(rel) = memchr(b'-', &bytes[i..]) {
        let p = i + rel;
        if p + 1 < bytes.len() && bytes[p + 1] == b'-' {
            if p + 2 < bytes.len() && bytes[p + 2] == b'>' {
                return Some(p);
            }
            // `--` inside comment without `>` is ill-formed
            return None;
        }
        i = p + 1;
    }
    None
}

/// Find `?>` starting at `pos` (after `<?`).
fn find_pi_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    while let Some(rel) = memchr(b'?', &bytes[i..]) {
        let p = i + rel;
        if p + 1 < bytes.len() && bytes[p + 1] == b'>' {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

/// Find `]]>` starting at `pos` (after `<![CDATA[`).
fn find_cdata_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    while let Some(rel) = memchr(b']', &bytes[i..]) {
        let p = i + rel;
        if p + 2 < bytes.len() && bytes[p + 1] == b']' && bytes[p + 2] == b'>' {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

/// Quickly inspect the start of `xml` to locate a direct-child `<ds:Signature>`
/// of the document element without parsing the whole document.
///
/// Returns `None` if `<!DOCTYPE` is present, if the root element is
/// self-closing or itself a DSig Signature, or if no direct-child `<ds:Signature>` is found before the
/// first non-Signature child element (so the caller falls back to full DOM
/// parsing).
pub fn inspect_enveloped_signature(xml: &str, id_attrs: &[&str]) -> Option<EnvelopedSigInfo> {
    let bytes = xml.as_bytes();
    let start_pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut pos = start_pos;

    // Track exact uppsala pre-order NodeId index: Document = 0, first child = 1, ...
    let mut next_node_index: usize = 1;

    // 1. Prolog before document element
    loop {
        pos = skip_ws(bytes, pos);
        if pos >= bytes.len() || bytes[pos] != b'<' {
            return None;
        }
        if bytes[pos..].starts_with(b"<?") {
            let end = find_pi_end(bytes, pos + 2)?;
            let target_start = pos + 2;
            let (target, target_colon, after_target) = parse_ascii_qname(xml, bytes, target_start)?;
            if target.eq_ignore_ascii_case("xml") {
                if pos != start_pos
                    || target != "xml"
                    || !validate_xml_decl(&bytes[after_target..end])
                {
                    return None;
                }
                // XML declaration is not a DOM node in uppsala
            } else {
                if target_colon.is_some() || (after_target < end && !is_xml_ws(bytes[after_target]))
                {
                    return None;
                }
                next_node_index += 1;
            }
            pos = end + 2;
        } else if bytes[pos..].starts_with(b"<!--") {
            let end = find_comment_end(bytes, pos + 4)?;
            next_node_index += 1;
            pos = end + 3;
        } else if bytes[pos..].starts_with(b"<!") {
            // DOCTYPE or other declaration -> fall back to full DOM
            return None;
        } else {
            break;
        }
    }

    // 2. Document element start tag
    let root_node_index = next_node_index;
    next_node_index += 1;
    let (root_qname, _, mut p) = parse_ascii_qname(xml, bytes, pos + 1)?;
    let mut root_ns_decls: Vec<(String, String)> = Vec::new();
    let mut root_ids: Vec<String> = Vec::new();
    let id_matcher = IdAttrMatcher::new(id_attrs.iter().copied());
    let mut root_has_xml_attrs = false;
    let mut scratch = String::new();

    loop {
        p = skip_ws(bytes, p);
        if p >= bytes.len() {
            return None;
        }
        if bytes[p] == b'>' {
            p += 1;
            break;
        }
        if bytes[p] == b'/' {
            // Self-closing root cannot contain an enveloped Signature
            return None;
        }
        let (attr_name, attr_colon, after_name) = parse_ascii_qname(xml, bytes, p)?;
        let eq_pos = skip_ws(bytes, after_name);
        if bytes.get(eq_pos) != Some(&b'=') {
            return None;
        }
        let val_pos = skip_ws(bytes, eq_pos + 1);
        scratch.clear();
        let (val_ref, next_p) = parse_attr_value(xml, bytes, val_pos, &mut scratch)?;
        let val_str = val_ref.as_str(&scratch);

        if attr_name == "xmlns" {
            root_ns_decls.push((String::new(), val_str.to_owned()));
        } else if let Some(c) = attr_colon {
            let pfx = &attr_name[..c];
            let local = &attr_name[c + 1..];
            if pfx == "xmlns" {
                root_ns_decls.push((local.to_owned(), val_str.to_owned()));
            } else if pfx == "xml" {
                root_has_xml_attrs = true;
                if local == "id" || id_matcher.matches_local(local) {
                    root_ids.push(val_str.to_owned());
                }
            } else if id_matcher.matches_local(local) {
                root_ids.push(val_str.to_owned());
            }
        } else if id_matcher.matches_local(attr_name) {
            root_ids.push(val_str.to_owned());
        }
        p = next_p;
    }

    // A Signature at the root is already the first signature in document order.
    let (prefix, local) = root_qname.split_once(':').unwrap_or(("", root_qname));
    if local == ns::node::SIGNATURE
        && root_ns_decls
            .iter()
            .any(|(p, uri)| p == prefix && uri == ns::DSIG)
    {
        return None;
    }

    // 3. Scan direct children of root for `<ds:Signature>` (allowing leading
    //    whitespace text, comments, or PIs before the Signature element).
    //    Only scan up to 256 KiB; SAML enveloped signatures are the first
    //    element child of the root element.
    let scan_limit = (p + 256 * 1024).min(bytes.len());
    let mut cur = p;
    while cur < scan_limit {
        let ws_start = cur;
        cur = skip_ws(bytes, cur);
        if cur > ws_start {
            // Whitespace text node inside root element increments uppsala NodeId
            next_node_index += 1;
        }
        if cur >= scan_limit || bytes[cur] != b'<' {
            return None;
        }
        if bytes[cur..].starts_with(b"<!--") {
            let end = find_comment_end(bytes, cur + 4)?;
            next_node_index += 1;
            cur = end + 3;
            continue;
        }
        if bytes[cur..].starts_with(b"<?") {
            let end = find_pi_end(bytes, cur + 2)?;
            let (target, target_colon, after_target) = parse_ascii_qname(xml, bytes, cur + 2)?;
            if target.eq_ignore_ascii_case("xml")
                || target_colon.is_some()
                || (after_target < end && !is_xml_ws(bytes[after_target]))
            {
                return None;
            }
            next_node_index += 1;
            cur = end + 2;
            continue;
        }
        if bytes[cur..].starts_with(b"</") || bytes[cur..].starts_with(b"<!") {
            return None;
        }

        // Element child of root: check if it is `<ds:Signature>`
        let sig_start = cur;
        let sig_node_index = next_node_index;
        let (child_qname, child_colon, mut cp) = parse_ascii_qname(xml, bytes, cur + 1)?;
        let (child_pfx, child_local) = match child_colon {
            Some(c) => (&child_qname[..c], &child_qname[c + 1..]),
            None => ("", child_qname),
        };
        if child_local != ns::node::SIGNATURE {
            // First element child is not Signature -> fall back to full DOM
            return None;
        }

        // Check its namespace (either from own xmlns decl or inherited from root)
        let mut child_ns_uri: Option<String> = None;
        let mut self_closing = false;
        loop {
            cp = skip_ws(bytes, cp);
            if cp >= bytes.len() {
                return None;
            }
            if bytes[cp] == b'>' {
                cp += 1;
                break;
            }
            if bytes[cp] == b'/' && bytes.get(cp + 1) == Some(&b'>') {
                self_closing = true;
                cp += 2;
                break;
            }
            let (aname, acolon, after) = parse_ascii_qname(xml, bytes, cp)?;
            let eq = skip_ws(bytes, after);
            if bytes.get(eq) != Some(&b'=') {
                return None;
            }
            let vp = skip_ws(bytes, eq + 1);
            scratch.clear();
            let (vref, next_cp) = parse_attr_value(xml, bytes, vp, &mut scratch)?;
            let vstr = vref.as_str(&scratch);
            if child_pfx.is_empty() && aname == "xmlns" {
                child_ns_uri = Some(vstr.to_owned());
            } else if let Some(ac) = acolon {
                if &aname[..ac] == "xmlns" && &aname[ac + 1..] == child_pfx {
                    child_ns_uri = Some(vstr.to_owned());
                }
            }
            cp = next_cp;
        }

        let resolved_uri = child_ns_uri.or_else(|| {
            root_ns_decls
                .iter()
                .rev()
                .find(|(pfx, _)| pfx == child_pfx)
                .map(|(_, uri)| uri.clone())
        });
        if resolved_uri.as_deref() != Some(ns::DSIG) {
            return None;
        }

        if self_closing {
            return Some(EnvelopedSigInfo {
                root_node_index,
                root_ids,
                root_ns_decls,
                root_has_xml_attrs,
                sig_node_index,
                sig_range: sig_start..cp,
            });
        }

        // Scan forward to matching `</child_qname>` (tracking nested depth for safety)
        let sig_end = find_matching_element_end(xml, bytes, cp, child_qname)?;
        return Some(EnvelopedSigInfo {
            root_node_index,
            root_ids,
            root_ns_decls,
            root_has_xml_attrs,
            sig_node_index,
            sig_range: sig_start..sig_end,
        });
    }

    None
}

/// Maximum element nesting depth, matching `uppsala::parse` (`DEFAULT_MAX_DEPTH`).
///
/// Both [`inspect_enveloped_signature`] and [`try_stream_canonicalize`] enforce
/// this cap so streaming scanning never accepts deeper XML than the DOM parser
/// or allows the element stack to grow without bound on untrusted input.
const MAX_ELEMENT_DEPTH: usize = uppsala::parser::DEFAULT_MAX_DEPTH as usize;

/// Find the byte offset immediately after the matching closing tag for an
/// element whose opening tag ended at `start_after_open` with QName `target_qname`.
///
/// Assumes the target element is a direct child of the document root (depth 2)
/// and returns `None` if nesting exceeds [`MAX_ELEMENT_DEPTH`].
fn find_matching_element_end(
    xml: &str,
    bytes: &[u8],
    start_after_open: usize,
    target_qname: &str,
) -> Option<usize> {
    let mut depth: usize = 1;
    let mut pos = start_after_open;
    let limit = (start_after_open + 1024 * 1024).min(bytes.len());
    while pos < limit {
        let rel = memchr(b'<', &bytes[pos..limit])?;
        pos += rel;
        if bytes[pos..].starts_with(b"<!--") {
            pos = find_comment_end(bytes, pos + 4)? + 3;
        } else if bytes[pos..].starts_with(b"<![CDATA[") {
            pos = find_cdata_end(bytes, pos + 9)? + 3;
        } else if bytes[pos..].starts_with(b"<?") {
            pos = find_pi_end(bytes, pos + 2)? + 2;
        } else if bytes[pos..].starts_with(b"</") {
            let (qname, _, after) = parse_ascii_qname(xml, bytes, pos + 2)?;
            let close = skip_ws(bytes, after);
            if bytes.get(close) != Some(&b'>') {
                return None;
            }
            pos = close + 1;
            depth -= 1;
            if depth == 0 {
                return (qname == target_qname).then_some(pos);
            }
        } else if bytes[pos..].starts_with(b"<!") {
            return None;
        } else {
            // Root (1) plus open elements from `<Signature>` (`depth`) is the
            // ancestor count for this nested start tag; reject at `>= MAX_ELEMENT_DEPTH`
            // to match `uppsala::parse` (including self-closing elements).
            if 1 + depth >= MAX_ELEMENT_DEPTH {
                return None;
            }
            // Skip nested start tag (respecting attribute quotes)
            let (_, _, mut p) = parse_ascii_qname(xml, bytes, pos + 1)?;
            let mut self_closing = false;
            while p < limit {
                match bytes[p] {
                    b'"' | b'\'' => {
                        let q = bytes[p];
                        let r = memchr(q, &bytes[p + 1..limit])?;
                        p = p + 1 + r + 1;
                    }
                    b'/' if p + 1 < limit && bytes[p + 1] == b'>' => {
                        self_closing = true;
                        p += 2;
                        break;
                    }
                    b'>' => {
                        p += 1;
                        break;
                    }
                    _ => p += 1,
                }
            }
            if !self_closing {
                depth += 1;
            }
            pos = p;
        }
    }
    None
}

const PARALLEL_MIN_BYTES: usize = 2 * 1024 * 1024;

/// ID values already seen on the element being scanned.
///
/// The same value repeated on one element names one element and is not a
/// duplicate, so each start tag needs its own dedup set. Almost every element
/// carries at most one ID, so values are kept in a small vector; an element
/// with many ID attributes (for example `p1:Id`, `p2:Id`, ... on attacker
/// supplied input) spills into a hash set so the scan stays linear.
#[derive(Default)]
struct ElemIdSet<'a> {
    small: Vec<Cow<'a, str>>,
    large: FxHashSet<Cow<'a, str>>,
}

impl<'a> ElemIdSet<'a> {
    const INLINE_LIMIT: usize = 8;

    #[inline]
    fn clear(&mut self) {
        self.small.clear();
        if !self.large.is_empty() {
            self.large.clear();
        }
    }

    /// Record `key`, returning `true` when this element had not carried it yet.
    #[inline]
    fn insert(&mut self, key: Cow<'a, str>) -> bool {
        if !self.large.is_empty() {
            return self.large.insert(key);
        }
        if self.small.contains(&key) {
            return false;
        }
        if self.small.len() < Self::INLINE_LIMIT {
            self.small.push(key);
        } else {
            self.large.extend(self.small.drain(..));
            self.large.insert(key);
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentExit {
    DoneRoot(usize),
    ReachedSplit,
    DepthExceeded,
    Fallback,
}

/// Chunked slab sink keeping every allocation strictly below glibc's 128 KiB
/// `M_MMAP_THRESHOLD` so parallel workers avoid `mmap`/`munmap` + TLB shootdowns.
struct SlabSink {
    chunks: Vec<Vec<u8>>,
}

impl SlabSink {
    fn new() -> Self {
        Self {
            chunks: Vec::with_capacity(256),
        }
    }
}

impl C14nSink for SlabSink {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.chunks.push(bytes.to_vec());
        }
    }

    #[inline]
    fn write_byte(&mut self, byte: u8) {
        self.chunks.push(vec![byte]);
    }
}

/// Find the byte offset of `needle` inside `bytes[from..limit]`, returning
/// the index immediately AFTER `needle`.
fn find_close_tag_after(bytes: &[u8], from: usize, limit: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= limit || limit > bytes.len() {
        return None;
    }
    let first = needle[0];
    let nlen = needle.len();
    let mut pos = from;
    while pos + nlen <= limit {
        let rel = memchr(first, &bytes[pos..limit - nlen + 1])?;
        let hit = pos + rel;
        if &bytes[hit..hit + nlen] == needle {
            return Some(hit + nlen);
        }
        pos = hit + 1;
    }
    None
}

/// Peek the QName of the first non-skipped element child after `start_pos`
/// inside the root element (scans at most 64 KiB + any skipped signature).
fn peek_first_child_qname<'a>(
    xml: &'a str,
    bytes: &[u8],
    start_pos: usize,
    skip_start: usize,
    skip_end: usize,
) -> Option<&'a str> {
    let mut pos = start_pos;
    let limit = (start_pos.max(skip_end) + 64 * 1024).min(bytes.len());
    while pos < limit {
        pos = skip_ws(bytes, pos);
        if pos == skip_start {
            pos = skip_end;
            continue;
        }
        if pos >= limit || bytes[pos] != b'<' {
            return None;
        }
        if bytes[pos..].starts_with(b"<!--") {
            pos = find_comment_end(bytes, pos + 4)? + 3;
        } else if bytes[pos..].starts_with(b"<?") {
            pos = find_pi_end(bytes, pos + 2)? + 2;
        } else if bytes[pos..].starts_with(b"</") || bytes[pos..].starts_with(b"<!") {
            return None;
        } else {
            let (qname, _, _) = parse_ascii_qname(xml, bytes, pos + 1)?;
            return Some(qname);
        }
    }
    None
}

/// Shared read-only configuration for [`run_stream_segment`].
struct SegmentCfg<'a> {
    xml: &'a str,
    bytes: &'a [u8],
    is_exclusive: bool,
    emit_comments: bool,
    incl: &'a [&'a str],
    skip_start: usize,
    skip_end: usize,
    track_ids: bool,
    id_matcher: &'a IdAttrMatcher<'a>,
}

/// Run the streaming XML -> C14N loop starting inside the root element (at
/// `pos`, with `tag_stack` containing `[(root_qname, ...)]`) until either the
/// root closes (`SegmentExit::DoneRoot(epilog_pos)`), an exact depth-1 split
/// boundary `stop_at` is reached (`SegmentExit::ReachedSplit`), or a fallback
/// construct is encountered (`SegmentExit::Fallback`).
#[allow(clippy::too_many_arguments)]
fn run_stream_segment<'a, W: C14nSink>(
    cfg: &SegmentCfg<'a>,
    start_pos: usize,
    stop_at: usize,
    root_qname: &'a str,
    root_inscope_mark: usize,
    root_rendered_mark: usize,
    ns: &mut StreamNs<'a>,
    stage: &mut StageBuf<'_, W>,
    seen_ids: &mut FxHashSet<Cow<'a, str>>,
    duplicate_id: &mut Option<String>,
) -> SegmentExit {
    let xml = cfg.xml;
    let bytes = cfg.bytes;
    let is_exclusive = cfg.is_exclusive;
    let emit_comments = cfg.emit_comments;
    let incl = cfg.incl;
    let skip_start = cfg.skip_start;
    let skip_end = cfg.skip_end;
    let track_ids = cfg.track_ids;
    let id_matcher = cfg.id_matcher;
    let mut elem_ids: ElemIdSet<'a> = ElemIdSet::default();

    let mut scratch = String::with_capacity(256);
    let mut raw_attrs: Vec<(&'a str, Option<usize>, ValRef<'a>)> = Vec::with_capacity(16);
    let mut attrs: Vec<ParsedAttr<'a>> = Vec::with_capacity(16);
    let mut ns_decl_slots: Vec<(usize, bool)> = Vec::with_capacity(16);
    let mut elem_ns_seen: ElemNsSeen<'a> = ElemNsSeen::new();
    let mut tag_stack: Vec<(&'a str, usize, usize)> = Vec::with_capacity(32);
    tag_stack.push((root_qname, root_inscope_mark, root_rendered_mark));

    let Some(mut pos) = stream_element_text(bytes, start_pos, stage) else {
        return SegmentExit::Fallback;
    };

    loop {
        if pos > stop_at {
            return SegmentExit::Fallback;
        }
        if pos == skip_start {
            pos = skip_end;
            if pos == stop_at && tag_stack.len() == 1 {
                return SegmentExit::ReachedSplit;
            }
            let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                return SegmentExit::Fallback;
            };
            pos = next_lt;
            continue;
        }

        if pos >= bytes.len() || bytes[pos] != b'<' {
            return SegmentExit::Fallback;
        }

        let b1 = match bytes.get(pos + 1) {
            Some(&b) => b,
            None => return SegmentExit::Fallback,
        };

        if b1 == b'/' {
            // Fast closing tag path: match expected QName directly (`</qname>`),
            // avoiding QName re-parsing on 99.999% of closing tags.
            if let Some(&(expected_qname, inscope_mark, rendered_mark)) = tag_stack.last() {
                let qb = expected_qname.as_bytes();
                let after_q = pos + 2 + qb.len();
                if bytes.get(pos + 2..after_q) == Some(qb) && bytes.get(after_q) == Some(&b'>') {
                    tag_stack.pop();
                    ns.pop_rendered(rendered_mark);
                    ns.pop_inscope(inscope_mark);
                    stage.push_bytes(b"</");
                    stage.push_bytes(qb);
                    stage.push_byte(b'>');
                    stage.maybe_flush();
                    pos = after_q + 1;
                    if tag_stack.is_empty() {
                        return SegmentExit::DoneRoot(pos);
                    }
                    if pos == stop_at && tag_stack.len() == 1 {
                        return SegmentExit::ReachedSplit;
                    }
                    let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                        return SegmentExit::Fallback;
                    };
                    pos = next_lt;
                    continue;
                }
            }

            // General closing tag (e.g. trailing whitespace `</qname >`)
            let Some((qname, _, after)) = parse_ascii_qname(xml, bytes, pos + 2) else {
                return SegmentExit::Fallback;
            };
            let close = skip_ws(bytes, after);
            if bytes.get(close) != Some(&b'>') {
                return SegmentExit::Fallback;
            }
            let Some((expected_qname, inscope_mark, rendered_mark)) = tag_stack.pop() else {
                return SegmentExit::Fallback;
            };
            if qname != expected_qname {
                return SegmentExit::Fallback;
            }
            ns.pop_rendered(rendered_mark);
            ns.pop_inscope(inscope_mark);
            stage.push_bytes(b"</");
            stage.push_bytes(qname.as_bytes());
            stage.push_byte(b'>');
            stage.maybe_flush();
            pos = close + 1;
            if tag_stack.is_empty() {
                return SegmentExit::DoneRoot(pos);
            }
            if pos == stop_at && tag_stack.len() == 1 {
                return SegmentExit::ReachedSplit;
            }
            let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                return SegmentExit::Fallback;
            };
            pos = next_lt;
            continue;
        }

        if b1 == b'!' {
            if bytes[pos..].starts_with(b"<!--") {
                let Some(end) = find_comment_end(bytes, pos + 4) else {
                    return SegmentExit::Fallback;
                };
                if emit_comments {
                    stage.push_bytes(b"<!--");
                    write_crlf_normalized(stage, &bytes[pos + 4..end]);
                    stage.push_bytes(b"-->");
                }
                pos = end + 3;
            } else if bytes[pos..].starts_with(b"<![CDATA[") {
                let Some(end) = find_cdata_end(bytes, pos + 9) else {
                    return SegmentExit::Fallback;
                };
                write_normalized_text_escaped(stage, &xml[pos + 9..end]);
                pos = end + 3;
            } else {
                return SegmentExit::Fallback;
            }
            let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                return SegmentExit::Fallback;
            };
            pos = next_lt;
            continue;
        }

        if b1 == b'?' {
            let Some(end) = find_pi_end(bytes, pos + 2) else {
                return SegmentExit::Fallback;
            };
            let Some((target, target_colon, after_target)) = parse_ascii_qname(xml, bytes, pos + 2)
            else {
                return SegmentExit::Fallback;
            };
            if target.eq_ignore_ascii_case("xml")
                || target_colon.is_some()
                || (after_target < end && !is_xml_ws(bytes[after_target]))
            {
                return SegmentExit::Fallback;
            }
            let data_start = skip_ws(bytes, after_target);
            stage.push_bytes(b"<?");
            stage.push_bytes(target.as_bytes());
            if data_start < end {
                stage.push_byte(b' ');
                write_crlf_normalized(stage, &bytes[data_start..end]);
            }
            stage.push_bytes(b"?>");
            pos = end + 2;
            let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                return SegmentExit::Fallback;
            };
            pos = next_lt;
            continue;
        }

        // Start tag `<qname ...>` or `<qname .../>`
        // Enforce the same nesting cap as `uppsala::parse` before pushing or
        // scanning the tag so `tag_stack` stays bounded on untrusted input
        // (and self-closing elements at depth `MAX_ELEMENT_DEPTH + 1` are also
        // rejected, matching `uppsala::PullParser`).
        if tag_stack.len() >= MAX_ELEMENT_DEPTH {
            return SegmentExit::DepthExceeded;
        }
        let Some((elem_qname, elem_colon, mut p)) = parse_ascii_qname(xml, bytes, pos + 1) else {
            return SegmentExit::Fallback;
        };
        let elem_prefix = elem_colon.map(|c| &elem_qname[..c]);

        // Ultra-fast path for bare tags with no attributes (`<ds:X509Certificate>` or `<foo/>`)!
        let next_b = match bytes.get(p) {
            Some(&b) => b,
            None => return SegmentExit::Fallback,
        };
        let has_attrs_or_ws = next_b != b'>' && next_b != b'/';

        let inscope_mark = ns.inscope_undo.len();
        let rendered_mark = ns.rendered_undo.len();

        if !has_attrs_or_ws {
            let self_closing = if next_b == b'>' {
                p += 1;
                false
            } else if bytes.get(p + 1) == Some(&b'>') {
                p += 2;
                true
            } else {
                return SegmentExit::Fallback;
            };

            let elem_slot = match elem_prefix {
                None => 0,
                Some("xml") => usize::MAX,
                Some(pfx) => match ns.lookup(pfx) {
                    Some(slot) if ns.inscope[slot] != URI_NONE => slot,
                    _ => return SegmentExit::Fallback,
                },
            };

            let fast_no_decl = if is_exclusive {
                incl.is_empty()
                    && (elem_slot == usize::MAX
                        || (elem_slot < 64 && (ns.no_decl_mask & (1u64 << elem_slot)) != 0))
            } else {
                ns.no_decl_mask == u64::MAX && ns.pending_high.is_empty()
            };

            if fast_no_decl {
                stage.push_byte(b'<');
                stage.push_bytes(elem_qname.as_bytes());
                if self_closing {
                    stage.push_bytes(b"></");
                    stage.push_bytes(elem_qname.as_bytes());
                    stage.push_byte(b'>');
                } else {
                    stage.push_byte(b'>');
                    tag_stack.push((elem_qname, inscope_mark, rendered_mark));
                }
                stage.maybe_flush();
                pos = p;
                if self_closing && pos == stop_at && tag_stack.len() == 1 {
                    return SegmentExit::ReachedSplit;
                }
                let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                    return SegmentExit::Fallback;
                };
                pos = next_lt;
                continue;
            }
            scratch.clear();
            raw_attrs.clear();
            attrs.clear();
            ns_decl_slots.clear();
            emit_start_tag_decls(
                is_exclusive,
                elem_qname,
                elem_slot,
                incl,
                ns,
                &attrs,
                &scratch,
                &mut ns_decl_slots,
                stage,
            );
            if self_closing {
                ns.pop_rendered(rendered_mark);
                ns.pop_inscope(inscope_mark);
                stage.push_bytes(b"</");
                stage.push_bytes(elem_qname.as_bytes());
                stage.push_byte(b'>');
            } else {
                tag_stack.push((elem_qname, inscope_mark, rendered_mark));
            }
            stage.maybe_flush();
            pos = p;
            if self_closing && pos == stop_at && tag_stack.len() == 1 {
                return SegmentExit::ReachedSplit;
            }
            let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
                return SegmentExit::Fallback;
            };
            pos = next_lt;
            continue;
        }

        // General start tag (has attributes or whitespace)
        scratch.clear();
        raw_attrs.clear();
        attrs.clear();
        ns_decl_slots.clear();
        elem_ns_seen.clear();
        elem_ids.clear();
        let mut self_closing = false;

        loop {
            let ws_before = p;
            p = skip_ws(bytes, p);
            if p >= bytes.len() {
                return SegmentExit::Fallback;
            }
            match bytes[p] {
                b'>' => {
                    p += 1;
                    break;
                }
                b'/' => {
                    if bytes.get(p + 1) != Some(&b'>') {
                        return SegmentExit::Fallback;
                    }
                    self_closing = true;
                    p += 2;
                    break;
                }
                _ => {
                    if p == ws_before {
                        return SegmentExit::Fallback;
                    }
                }
            }
            let Some((aname, acolon, after_name)) = parse_ascii_qname(xml, bytes, p) else {
                return SegmentExit::Fallback;
            };
            let eq = skip_ws(bytes, after_name);
            if bytes.get(eq) != Some(&b'=') {
                return SegmentExit::Fallback;
            }
            let val_pos = skip_ws(bytes, eq + 1);
            let Some((vref, next_p)) = parse_attr_value(xml, bytes, val_pos, &mut scratch) else {
                return SegmentExit::Fallback;
            };
            p = next_p;

            if aname == "xmlns" {
                if !elem_ns_seen.insert("") {
                    return SegmentExit::Fallback;
                }
                let uri_cow = val_to_cow(vref, &scratch);
                if uri_cow.as_ref() == XML_NS || uri_cow.as_ref() == XMLNS_NS {
                    return SegmentExit::Fallback;
                }
                ns.push_inscope("", uri_cow);
            } else if let Some(ac) = acolon {
                let apfx = &aname[..ac];
                if apfx == "xmlns" {
                    let decl_pfx = &aname[ac + 1..];
                    if decl_pfx == "xmlns" || !elem_ns_seen.insert(decl_pfx) {
                        return SegmentExit::Fallback;
                    }
                    let uri_cow = val_to_cow(vref, &scratch);
                    if decl_pfx == "xml" {
                        if uri_cow.as_ref() != XML_NS {
                            return SegmentExit::Fallback;
                        }
                    } else {
                        if uri_cow.is_empty()
                            || uri_cow.as_ref() == XML_NS
                            || uri_cow.as_ref() == XMLNS_NS
                        {
                            return SegmentExit::Fallback;
                        }
                        ns.push_inscope(decl_pfx, uri_cow);
                    }
                } else {
                    raw_attrs.push((aname, acolon, vref));
                }
            } else {
                raw_attrs.push((aname, None, vref));
            }
        }

        let elem_slot = match elem_prefix {
            None => 0,
            Some("xml") => usize::MAX,
            Some(pfx) => match ns.lookup(pfx) {
                Some(slot) if ns.inscope[slot] != URI_NONE => slot,
                _ => return SegmentExit::Fallback,
            },
        };

        for &(aname, acolon, vref) in &raw_attrs {
            let (ns_slot, prefix, local) = match acolon {
                None => (None, None, aname),
                Some(c) => {
                    let apfx = &aname[..c];
                    let local = &aname[c + 1..];
                    if apfx == "xml" {
                        (Some(usize::MAX), Some("xml"), local)
                    } else {
                        let Some(slot) = ns.lookup(apfx) else {
                            return SegmentExit::Fallback;
                        };
                        if ns.inscope[slot] == URI_NONE {
                            return SegmentExit::Fallback;
                        }
                        (Some(slot), Some(apfx), local)
                    }
                }
            };

            if track_ids {
                let is_id =
                    id_matcher.matches_local(local) || (prefix == Some("xml") && local == "id");
                if is_id {
                    let val_str = vref.as_str(&scratch);
                    let key: Cow<'_, str> = match vref {
                        ValRef::CleanBorrowed(s) | ValRef::RawBorrowed(s) => Cow::Borrowed(s),
                        ValRef::Scratch(s, e) => Cow::Owned(scratch[s..e].to_owned()),
                    };
                    // The same value repeated on one element names one
                    // element and is not a duplicate.
                    if elem_ids.insert(key.clone())
                        && !seen_ids.insert(key)
                        && duplicate_id.is_none()
                    {
                        *duplicate_id = Some(val_str.to_owned());
                    }
                }
            }

            attrs.push(ParsedAttr {
                ns_slot,
                prefix,
                local,
                val: vref,
            });
        }

        if attrs.len() > 1 {
            sort_parsed_attrs(&mut attrs, ns);
            for i in 1..attrs.len() {
                if attrs[i - 1].local == attrs[i].local
                    && attr_ns_uri(&attrs[i - 1], ns) == attr_ns_uri(&attrs[i], ns)
                {
                    return SegmentExit::Fallback;
                }
            }
        }

        emit_start_tag_decls(
            is_exclusive,
            elem_qname,
            elem_slot,
            incl,
            ns,
            &attrs,
            &scratch,
            &mut ns_decl_slots,
            stage,
        );

        if self_closing {
            ns.pop_rendered(rendered_mark);
            ns.pop_inscope(inscope_mark);
            stage.push_bytes(b"</");
            stage.push_bytes(elem_qname.as_bytes());
            stage.push_byte(b'>');
        } else {
            tag_stack.push((elem_qname, inscope_mark, rendered_mark));
        }
        stage.maybe_flush();
        pos = p;

        if self_closing && pos == stop_at && tag_stack.len() == 1 {
            return SegmentExit::ReachedSplit;
        }
        let Some(next_lt) = stream_element_text(bytes, pos, stage) else {
            return SegmentExit::Fallback;
        };
        pos = next_lt;
    }
}

/// Check literal XML characters, then stream canonical bytes directly into
/// `output` without allocating a DOM. For large documents (`>= 2 MiB`), uses speculative
/// parallel chunk canonicalization with exact depth-1 boundary proofs across
/// up to 4 CPU cores.
///
/// Literal characters outside the XML 1.0 Char production or element nesting
/// exceeding `uppsala::parser::DEFAULT_MAX_DEPTH` (128) cause a parse error.
///
/// Returns:
/// - `Ok(Some(StreamInfo))` if the entire document was validated and streamed.
/// - `Ok(None)` if the document uses a construct not handled by the streaming
///   fast path (caller should fall back to `uppsala::parse` + DOM C14N).
pub fn try_stream_canonicalize<W: C14nSink>(
    xml: &str,
    opts: &StreamOptions<'_>,
    output: &mut W,
) -> Result<Option<StreamInfo>, Error> {
    // Use 4-core speculative parallel C14N for pure canonicalization (`id_attrs`
    // empty, no sequential SHA-256 bottleneck). When hashing into a pipelined
    // SHA-NI digest sink (`id_attrs` non-empty), single-threaded streaming
    // overlaps 100% with SHA-NI without buffering 70% of the document.
    let allow_parallel = opts.id_attrs.is_empty();
    try_stream_canonicalize_with_threshold(xml, opts, output, PARALLEL_MIN_BYTES, allow_parallel)
}

fn try_stream_canonicalize_with_threshold<W: C14nSink>(
    xml: &str,
    opts: &StreamOptions<'_>,
    output: &mut W,
    parallel_min_bytes: usize,
    allow_parallel: bool,
) -> Result<Option<StreamInfo>, Error> {
    // XML 1.0 Char applies even to discarded comments and skipped byte ranges.
    // Check literal characters before the sequential or parallel scanner emits bytes.
    if !all_xml_chars(xml) {
        return Err(Error::XmlParse("forbidden XML character".into()));
    }
    let is_exclusive = match opts.mode {
        C14nMode::Exclusive | C14nMode::ExclusiveWithComments => true,
        C14nMode::Inclusive | C14nMode::InclusiveWithComments => false,
        C14nMode::Inclusive11 | C14nMode::Inclusive11WithComments => return Ok(None),
    };

    let bytes = xml.as_bytes();
    let start_pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut pos = start_pos;

    let mut stage = StageBuf::new(output);
    let mut ns = StreamNs::new();
    let mut incl: Vec<&str> = Vec::with_capacity(opts.inclusive_prefixes.len());
    if is_exclusive {
        for &p in opts.inclusive_prefixes {
            if p == "#default" {
                incl.push("");
            } else if p != "xml" {
                incl.push(p);
            }
        }
    }

    let track_ids = !opts.id_attrs.is_empty()
        || opts.expected_root_id.is_some()
        || !opts.initial_ids.is_empty();
    let id_matcher = IdAttrMatcher::new(opts.id_attrs.iter().copied());
    let mut root_elem_ids: ElemIdSet<'_> = ElemIdSet::default();
    let mut seen_ids: FxHashSet<Cow<'_, str>> = FxHashSet::default();
    let mut duplicate_id: Option<String> = None;
    for &id_val in opts.initial_ids {
        if !seen_ids.insert(Cow::Owned(id_val.to_owned())) && duplicate_id.is_none() {
            duplicate_id = Some(id_val.to_owned());
        }
    }

    // 1. Prolog before root element
    loop {
        pos = skip_ws(bytes, pos);
        if pos >= bytes.len() || bytes[pos] != b'<' {
            return Ok(None);
        }
        if bytes[pos..].starts_with(b"<?") {
            let Some(end) = find_pi_end(bytes, pos + 2) else {
                return Ok(None);
            };
            let Some((target, target_colon, after_target)) = parse_ascii_qname(xml, bytes, pos + 2)
            else {
                return Ok(None);
            };
            if target.eq_ignore_ascii_case("xml") {
                if pos != start_pos
                    || target != "xml"
                    || !validate_xml_decl(&bytes[after_target..end])
                {
                    return Ok(None);
                }
                pos = end + 2;
                continue;
            }
            if target_colon.is_some() || (after_target < end && !is_xml_ws(bytes[after_target])) {
                return Ok(None);
            }
            if opts.include_top_level_misc {
                let data_start = skip_ws(bytes, after_target);
                stage.push_bytes(b"<?");
                stage.push_bytes(target.as_bytes());
                if data_start < end {
                    stage.push_byte(b' ');
                    write_crlf_normalized(&mut stage, &bytes[data_start..end]);
                }
                stage.push_bytes(b"?>\n");
            }
            pos = end + 2;
        } else if bytes[pos..].starts_with(b"<!--") {
            let Some(end) = find_comment_end(bytes, pos + 4) else {
                return Ok(None);
            };
            if opts.include_top_level_misc && opts.emit_comments {
                stage.push_bytes(b"<!--");
                write_crlf_normalized(&mut stage, &bytes[pos + 4..end]);
                stage.push_bytes(b"-->\n");
            }
            pos = end + 3;
        } else if bytes[pos..].starts_with(b"<!") {
            return Ok(None);
        } else {
            break;
        }
    }

    let skip_start = opts.skip_range.as_ref().map_or(usize::MAX, |r| r.start);
    let skip_end = opts.skip_range.as_ref().map_or(0, |r| r.end);

    // If the entire root element is skipped, bail to DOM fallback.
    if pos == skip_start {
        return Ok(None);
    }

    // 2a. Parse root element start tag
    if pos + 1 >= bytes.len() || bytes[pos] != b'<' || bytes[pos + 1] == b'/' {
        return Ok(None);
    }
    let Some((root_qname, root_colon, mut p)) = parse_ascii_qname(xml, bytes, pos + 1) else {
        return Ok(None);
    };
    let root_prefix = root_colon.map(|c| &root_qname[..c]);

    let root_inscope_mark = ns.inscope_undo.len();
    let root_rendered_mark = ns.rendered_undo.len();
    let mut root_id_matched = false;
    let mut root_ns_decls: Vec<(String, String)> = Vec::new();
    let mut root_xml_attrs: Vec<(String, String)> = Vec::new();
    let mut root_has_xml_attrs = false;
    let mut root_is_self_closing = false;

    let mut scratch = String::with_capacity(256);
    let mut raw_attrs: Vec<(&str, Option<usize>, ValRef<'_>)> = Vec::with_capacity(16);
    let mut attrs: Vec<ParsedAttr<'_>> = Vec::with_capacity(16);
    let mut ns_decl_slots: Vec<(usize, bool)> = Vec::with_capacity(16);
    let mut elem_ns_seen = ElemNsSeen::new();

    loop {
        let ws_before = p;
        p = skip_ws(bytes, p);
        if p >= bytes.len() {
            return Ok(None);
        }
        match bytes[p] {
            b'>' => {
                p += 1;
                break;
            }
            b'/' => {
                if bytes.get(p + 1) != Some(&b'>') {
                    return Ok(None);
                }
                root_is_self_closing = true;
                p += 2;
                break;
            }
            _ => {
                if p == ws_before {
                    return Ok(None);
                }
            }
        }
        let Some((aname, acolon, after_name)) = parse_ascii_qname(xml, bytes, p) else {
            return Ok(None);
        };
        let eq = skip_ws(bytes, after_name);
        if bytes.get(eq) != Some(&b'=') {
            return Ok(None);
        }
        let val_pos = skip_ws(bytes, eq + 1);
        let Some((vref, next_p)) = parse_attr_value(xml, bytes, val_pos, &mut scratch) else {
            return Ok(None);
        };
        p = next_p;

        if aname == "xmlns" {
            if !elem_ns_seen.insert("") {
                return Ok(None);
            }
            let uri_cow = val_to_cow(vref, &scratch);
            if uri_cow.as_ref() == XML_NS || uri_cow.as_ref() == XMLNS_NS {
                return Ok(None);
            }
            root_ns_decls.push((String::new(), uri_cow.to_string()));
            ns.push_inscope("", uri_cow);
        } else if let Some(ac) = acolon {
            let apfx = &aname[..ac];
            if apfx == "xmlns" {
                let decl_pfx = &aname[ac + 1..];
                if decl_pfx == "xmlns" || !elem_ns_seen.insert(decl_pfx) {
                    return Ok(None);
                }
                let uri_cow = val_to_cow(vref, &scratch);
                if decl_pfx == "xml" {
                    if uri_cow.as_ref() != XML_NS {
                        return Ok(None);
                    }
                } else {
                    if uri_cow.is_empty()
                        || uri_cow.as_ref() == XML_NS
                        || uri_cow.as_ref() == XMLNS_NS
                    {
                        return Ok(None);
                    }
                    root_ns_decls.push((decl_pfx.to_owned(), uri_cow.to_string()));
                    ns.push_inscope(decl_pfx, uri_cow);
                }
            } else {
                raw_attrs.push((aname, acolon, vref));
            }
        } else {
            raw_attrs.push((aname, None, vref));
        }
    }

    let root_start_tag_end = p;
    let root_elem_slot = match root_prefix {
        None => 0,
        Some("xml") => usize::MAX,
        Some(pfx) => match ns.lookup(pfx) {
            Some(slot) if ns.inscope[slot] != URI_NONE => slot,
            _ => return Ok(None),
        },
    };

    for &(aname, acolon, vref) in &raw_attrs {
        let (ns_slot, prefix, local) = match acolon {
            None => (None, None, aname),
            Some(c) => {
                let apfx = &aname[..c];
                let local = &aname[c + 1..];
                if apfx == "xml" {
                    root_has_xml_attrs = true;
                    root_xml_attrs.push((local.to_owned(), vref.as_str(&scratch).to_owned()));
                    (Some(usize::MAX), Some("xml"), local)
                } else {
                    let Some(slot) = ns.lookup(apfx) else {
                        return Ok(None);
                    };
                    if ns.inscope[slot] == URI_NONE {
                        return Ok(None);
                    }
                    (Some(slot), Some(apfx), local)
                }
            }
        };

        if track_ids {
            let is_id = id_matcher.matches_local(local) || (prefix == Some("xml") && local == "id");
            if is_id {
                let val_str = vref.as_str(&scratch);
                if opts.expected_root_id == Some(val_str) {
                    root_id_matched = true;
                }
                let key: Cow<'_, str> = match vref {
                    ValRef::CleanBorrowed(s) | ValRef::RawBorrowed(s) => Cow::Borrowed(s),
                    ValRef::Scratch(s, e) => Cow::Owned(scratch[s..e].to_owned()),
                };
                if root_elem_ids.insert(key.clone())
                    && !seen_ids.insert(key)
                    && duplicate_id.is_none()
                {
                    duplicate_id = Some(val_str.to_owned());
                }
            }
        }

        attrs.push(ParsedAttr {
            ns_slot,
            prefix,
            local,
            val: vref,
        });
    }

    if attrs.len() > 1 {
        sort_parsed_attrs(&mut attrs, &ns);
        for i in 1..attrs.len() {
            if attrs[i - 1].local == attrs[i].local
                && attr_ns_uri(&attrs[i - 1], &ns) == attr_ns_uri(&attrs[i], &ns)
            {
                return Ok(None);
            }
        }
    }

    emit_start_tag_decls(
        is_exclusive,
        root_qname,
        root_elem_slot,
        &incl,
        &mut ns,
        &attrs,
        &scratch,
        &mut ns_decl_slots,
        &mut stage,
    );

    // 2b. Stream root body (speculative parallel for large docs, sequential otherwise)
    if root_is_self_closing {
        ns.pop_rendered(root_rendered_mark);
        ns.pop_inscope(root_inscope_mark);
        stage.push_bytes(b"</");
        stage.push_bytes(root_qname.as_bytes());
        stage.push_byte(b'>');
        stage.maybe_flush();
        pos = root_start_tag_end;
    } else {
        let seg_cfg = SegmentCfg {
            xml,
            bytes,
            is_exclusive,
            emit_comments: opts.emit_comments,
            incl: &incl,
            skip_start,
            skip_end,
            track_ids,
            id_matcher: &id_matcher,
        };

        let mut parallel_epilog_pos: Option<usize> = None;
        let mut parallel_attempted = false;

        if allow_parallel && bytes.len() >= parallel_min_bytes {
            let avail = std::thread::available_parallelism().map_or(1, |n| n.get());
            let num_workers = avail.clamp(1, 4);
            if num_workers >= 2 {
                if let Some(child_qname) =
                    peek_first_child_qname(xml, bytes, root_start_tag_end, skip_start, skip_end)
                {
                    let needle = format!("</{child_qname}>");
                    let needle_bytes = needle.as_bytes();
                    let body_start = root_start_tag_end.max(skip_end);
                    let remaining = bytes.len().saturating_sub(body_start);
                    let mut splits: Vec<usize> = Vec::with_capacity(num_workers - 1);
                    let mut prev_split = body_start;
                    for w in 1..num_workers {
                        let target = if track_ids && num_workers == 3 {
                            let pct = if w == 1 { 28 } else { 57 };
                            (body_start + (remaining * pct) / 100).max(prev_split)
                        } else {
                            (body_start + (remaining * w) / num_workers).max(prev_split)
                        };
                        let limit = body_start + (remaining * (w + 1)) / num_workers;
                        if let Some(sp) = find_close_tag_after(bytes, target, limit, needle_bytes) {
                            if sp > prev_split && sp < bytes.len() {
                                splits.push(sp);
                                prev_split = sp;
                            }
                        }
                    }

                    if !splits.is_empty() {
                        parallel_attempted = true;
                        let n_extra = splits.len();
                        let base_ns = ns.clone_snapshot();
                        let cfg_ref = &seg_cfg;

                        type ParallelWorkerResult<'w> = (
                            SegmentExit,
                            Vec<Vec<u8>>,
                            FxHashSet<Cow<'w, str>>,
                            Option<String>,
                        );
                        let mut w0_exit = SegmentExit::Fallback;
                        let mut worker_results: Vec<ParallelWorkerResult<'_>> =
                            Vec::with_capacity(n_extra);

                        std::thread::scope(|scope| {
                            let mut handles = Vec::with_capacity(n_extra);
                            for idx in 0..n_extra {
                                let w_start = splits[idx];
                                let w_stop = if idx + 1 < n_extra {
                                    splits[idx + 1]
                                } else {
                                    usize::MAX
                                };
                                let mut w_ns = base_ns.clone_snapshot();
                                handles.push(scope.spawn(move || {
                                    let mut slabs = SlabSink::new();
                                    let mut w_stage = StageBuf::new(&mut slabs);
                                    let mut w_ids: FxHashSet<Cow<'_, str>> = FxHashSet::default();
                                    let mut w_dup: Option<String> = None;
                                    let exit = run_stream_segment(
                                        cfg_ref,
                                        w_start,
                                        w_stop,
                                        root_qname,
                                        0,
                                        0,
                                        &mut w_ns,
                                        &mut w_stage,
                                        &mut w_ids,
                                        &mut w_dup,
                                    );
                                    w_stage.flush();
                                    drop(w_stage);
                                    (exit, slabs.chunks, w_ids, w_dup)
                                }));
                            }

                            // Worker 0 streams directly into `stage` on the calling thread.
                            w0_exit = run_stream_segment(
                                cfg_ref,
                                root_start_tag_end,
                                splits[0],
                                root_qname,
                                root_inscope_mark,
                                root_rendered_mark,
                                &mut ns,
                                &mut stage,
                                &mut seen_ids,
                                &mut duplicate_id,
                            );

                            for h in handles {
                                if let Ok(r) = h.join() {
                                    worker_results.push(r);
                                }
                            }
                        });

                        // Verify exact depth-1 boundary proof across all workers.
                        let all_proven = w0_exit == SegmentExit::ReachedSplit
                            && worker_results.len() == n_extra
                            && worker_results[..n_extra - 1]
                                .iter()
                                .all(|(ex, _, _, _)| *ex == SegmentExit::ReachedSplit)
                            && matches!(worker_results[n_extra - 1].0, SegmentExit::DoneRoot(_));

                        if all_proven {
                            stage.flush();
                            let SegmentExit::DoneRoot(ep_pos) = worker_results[n_extra - 1].0
                            else {
                                unreachable!();
                            };
                            for (_ex, w_chunks, w_ids, w_dup) in worker_results {
                                for chunk in w_chunks {
                                    stage.sink.write(&chunk);
                                }
                                if duplicate_id.is_none() {
                                    if let Some(d) = w_dup {
                                        duplicate_id = Some(d);
                                    }
                                }
                                for id_val in w_ids {
                                    if !seen_ids.insert(id_val.clone()) && duplicate_id.is_none() {
                                        duplicate_id = Some(id_val.into_owned());
                                    }
                                }
                            }
                            parallel_epilog_pos = Some(ep_pos);
                        } else {
                            // If a worker whose start boundary is proven to be
                            // at true depth 1 hit the nesting cap, return the
                            // parse error directly without falling back to DOM.
                            let mut proven_depth_exceeded = w0_exit == SegmentExit::DepthExceeded;
                            if !proven_depth_exceeded && w0_exit == SegmentExit::ReachedSplit {
                                for (ex, _, _, _) in &worker_results {
                                    match *ex {
                                        SegmentExit::DepthExceeded => {
                                            proven_depth_exceeded = true;
                                            break;
                                        }
                                        SegmentExit::ReachedSplit => continue,
                                        SegmentExit::DoneRoot(_) | SegmentExit::Fallback => break,
                                    }
                                }
                            }
                            if proven_depth_exceeded {
                                return Err(Error::XmlParse(format!(
                                    "Element nesting exceeds maximum depth of {MAX_ELEMENT_DEPTH}"
                                )));
                            }
                            // Speculation did not prove exact depth-1 boundaries -> DOM fallback.
                            return Ok(None);
                        }
                    }
                }
            }
        }

        if let Some(ep_pos) = parallel_epilog_pos {
            pos = ep_pos;
        } else if !parallel_attempted {
            match run_stream_segment(
                &seg_cfg,
                root_start_tag_end,
                usize::MAX,
                root_qname,
                root_inscope_mark,
                root_rendered_mark,
                &mut ns,
                &mut stage,
                &mut seen_ids,
                &mut duplicate_id,
            ) {
                SegmentExit::DoneRoot(ep_pos) => pos = ep_pos,
                SegmentExit::DepthExceeded => {
                    return Err(Error::XmlParse(format!(
                        "Element nesting exceeds maximum depth of {MAX_ELEMENT_DEPTH}"
                    )));
                }
                SegmentExit::ReachedSplit | SegmentExit::Fallback => return Ok(None),
            }
        }
    }

    // 3. Epilog after root element (only whitespace, comments, PIs allowed)
    loop {
        pos = skip_ws(bytes, pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] != b'<' {
            return Ok(None);
        }
        if bytes[pos..].starts_with(b"<!--") {
            let Some(end) = find_comment_end(bytes, pos + 4) else {
                return Ok(None);
            };
            if opts.include_top_level_misc && opts.emit_comments {
                stage.push_bytes(b"\n<!--");
                write_crlf_normalized(&mut stage, &bytes[pos + 4..end]);
                stage.push_bytes(b"-->");
            }
            pos = end + 3;
        } else if bytes[pos..].starts_with(b"<?") {
            let Some(end) = find_pi_end(bytes, pos + 2) else {
                return Ok(None);
            };
            let Some((target, target_colon, after_target)) = parse_ascii_qname(xml, bytes, pos + 2)
            else {
                return Ok(None);
            };
            if target.eq_ignore_ascii_case("xml")
                || target_colon.is_some()
                || (after_target < end && !is_xml_ws(bytes[after_target]))
            {
                return Ok(None);
            }
            if opts.include_top_level_misc {
                let data_start = skip_ws(bytes, after_target);
                stage.push_bytes(b"\n<?");
                stage.push_bytes(target.as_bytes());
                if data_start < end {
                    stage.push_byte(b' ');
                    write_crlf_normalized(&mut stage, &bytes[data_start..end]);
                }
                stage.push_bytes(b"?>");
            }
            pos = end + 2;
        } else {
            // Trailing element or garbage -> fall back to DOM to report parse error
            return Ok(None);
        }
    }

    stage.flush();
    Ok(Some(StreamInfo {
        root_start_tag_end,
        root_is_self_closing,
        root_id_matched,
        duplicate_id,
        root_ns_decls,
        root_xml_attrs,
        root_has_xml_attrs,
    }))
}

#[inline]
fn val_to_cow<'a>(vref: ValRef<'a>, scratch: &str) -> Cow<'a, str> {
    match vref {
        ValRef::CleanBorrowed(s) | ValRef::RawBorrowed(s) => Cow::Borrowed(s),
        ValRef::Scratch(s, e) => Cow::Owned(scratch[s..e].to_owned()),
    }
}

#[inline(always)]
fn attr_ns_uri<'a>(attr: &ParsedAttr<'a>, ns: &'a StreamNs<'a>) -> &'a str {
    match attr.ns_slot {
        None => "",
        Some(usize::MAX) => XML_NS,
        Some(slot) => ns.inscope_uri_str(slot),
    }
}

#[inline]
fn sort_parsed_attrs<'a>(attrs: &mut [ParsedAttr<'a>], ns: &StreamNs<'a>) {
    let cmp = |a: &ParsedAttr<'a>, b: &ParsedAttr<'a>| {
        let ua = attr_ns_uri(a, ns);
        let ub = attr_ns_uri(b, ns);
        match (ua.is_empty(), ub.is_empty()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => a.local.cmp(b.local),
            (false, false) => ua.cmp(ub).then_with(|| a.local.cmp(b.local)),
        }
    };
    let len = attrs.len();
    if len <= 8 {
        for i in 1..len {
            let mut j = i;
            while j > 0 && cmp(&attrs[j], &attrs[j - 1]) == std::cmp::Ordering::Less {
                attrs.swap(j, j - 1);
                j -= 1;
            }
        }
    } else {
        attrs.sort_unstable_by(cmp);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn emit_start_tag_decls<'a, W: C14nSink>(
    is_exclusive: bool,
    elem_qname: &str,
    elem_slot: usize,
    incl: &[&str],
    ns: &mut StreamNs<'a>,
    attrs: &[ParsedAttr<'a>],
    scratch: &str,
    ns_decl_slots: &mut Vec<(usize, bool)>,
    stage: &mut StageBuf<'_, W>,
) {
    ns_decl_slots.clear();

    if is_exclusive {
        ns.begin_element_decls();
        if elem_slot != usize::MAX {
            if let Some(is_non_empty) = ns.needed_decl_slot(elem_slot) {
                if ns.mark_decl_seen(elem_slot) {
                    ns_decl_slots.push((elem_slot, is_non_empty));
                }
            }
        }
        for a in attrs {
            if let Some(slot) = a.ns_slot {
                if slot != usize::MAX {
                    if let Some(is_non_empty) = ns.needed_decl_slot(slot) {
                        if ns.mark_decl_seen(slot) {
                            ns_decl_slots.push((slot, is_non_empty));
                        }
                    }
                }
            }
        }
        for &p in incl {
            if let Some(slot) = ns.lookup(p) {
                if let Some(is_non_empty) = ns.needed_decl_slot(slot) {
                    if ns.mark_decl_seen(slot) {
                        ns_decl_slots.push((slot, is_non_empty));
                    }
                }
            }
        }
    } else if ns.no_decl_mask != u64::MAX || !ns.pending_high.is_empty() {
        let count = ns.prefixes.len();
        let mut pending = !ns.no_decl_mask;
        while pending != 0 {
            let slot = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            if slot < count {
                if let Some(is_non_empty) = ns.needed_decl_slot(slot) {
                    ns_decl_slots.push((slot, is_non_empty));
                }
            }
        }
        for &slot in &ns.pending_high {
            if let Some(is_non_empty) = ns.needed_decl_slot(slot) {
                ns_decl_slots.push((slot, is_non_empty));
            }
        }
    }

    if ns_decl_slots.len() > 1 {
        ns_decl_slots.sort_unstable_by(|a, b| ns.prefixes[a.0].cmp(ns.prefixes[b.0]));
    }

    // Emit `<qname`
    stage.push_byte(b'<');
    stage.push_bytes(elem_qname.as_bytes());

    // Emit namespace declarations & update rendered table (single memcpy per decl!)
    for &(slot, is_non_empty) in ns_decl_slots.iter() {
        if is_non_empty {
            let uri_id = ns.inscope[slot];
            let decl = ns.inscope_decl[slot]
                .as_deref()
                .expect("pre-formatted decl present for non-empty inscope URI");
            stage.push_bytes(decl);
            ns.push_rendered(slot, uri_id);
        } else {
            stage.push_bytes(b" xmlns=\"\"");
            ns.push_rendered(slot, URI_EMPTY);
        }
    }

    // Emit sorted attributes
    for a in attrs {
        stage.push_byte(b' ');
        if let Some(p) = a.prefix {
            stage.push_bytes(p.as_bytes());
            stage.push_byte(b':');
        }
        stage.push_bytes(a.local.as_bytes());
        stage.push_bytes(b"=\"");
        match a.val {
            ValRef::CleanBorrowed(s) => stage.push_bytes(s.as_bytes()),
            ValRef::RawBorrowed(s) => escape::escape_attr_into(stage, s),
            ValRef::Scratch(s, e) => escape::escape_attr_into(stage, &scratch[s..e]),
        }
        stage.push_byte(b'"');
    }

    stage.push_byte(b'>');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonicalize_doc;

    fn assert_stream_matches_dom(xml: &str, mode: C14nMode, incl: &[&str]) {
        let doc = uppsala::parse(xml).expect("parse");
        let expected = canonicalize_doc(&doc, mode, None, incl).expect("dom c14n");
        let mut got = Vec::new();
        let opts = StreamOptions {
            mode,
            inclusive_prefixes: incl,
            emit_comments: mode.with_comments(),
            include_top_level_misc: true,
            skip_range: None,
            id_attrs: &["Id", "ID", "id", "AssertionID"],
            initial_ids: &[],
            expected_root_id: None,
        };
        let info = try_stream_canonicalize(xml, &opts, &mut got)
            .expect("stream error")
            .expect("expected streaming fast path to succeed");
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&expected),
            "mode={mode:?}, incl={incl:?}"
        );
        assert!(info.duplicate_id.is_none());
    }

    #[test]
    fn stream_matches_dom_across_modes() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <!-- before -->\n\
            <?pi-before   val  ?>\n\
            <md:EntitiesDescriptor xmlns:md=\"urn:md\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" xmlns:unused=\"urn:u\" ID=\"eduGAIN\" b=\"2\" a=\"1\" xml:lang=\"en\">\n\
              <md:EntityDescriptor entityID='https://example.org/sp' z=\"a&amp;b&lt;c&gt;&quot;&#xD;&#xA;&#x9;\">\n\
                <ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIBIjANBgkqhkiG9w0B</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\n\
                <md:Text>hello &amp; world > 0 &lt; 10 &#xD; <![CDATA[a<b>c&d]]></md:Text>\n\
                <!-- inner comment -->\n\
                <md:Empty attr='single\"quote'/>\n\
              </md:EntityDescriptor>\n\
            </md:EntitiesDescriptor>\n\
            <!-- after -->";
        for mode in [
            C14nMode::Exclusive,
            C14nMode::ExclusiveWithComments,
            C14nMode::Inclusive,
            C14nMode::InclusiveWithComments,
        ] {
            assert_stream_matches_dom(xml, mode, &[]);
        }
        assert_stream_matches_dom(xml, C14nMode::Exclusive, &["unused"]);
    }

    #[test]
    fn stream_many_id_attributes_on_one_element_dedup_per_element() {
        // More ID attributes than `ElemIdSet::INLINE_LIMIT`, so the per-element
        // dedup spills into its hash set, on both the root and a child.
        const N: usize = 4 * ElemIdSet::INLINE_LIMIT + 3;
        let build = |root_extra: &str, child_extra: &str, tail: &str| {
            let mut xml = String::from("<root");
            for i in 0..N {
                xml.push_str(&format!(r#" xmlns:p{i}="urn:p{i}""#));
            }
            for i in 0..N {
                xml.push_str(&format!(r#" p{i}:Id="r{i}""#));
            }
            xml.push_str(root_extra);
            xml.push_str("><child");
            for i in 0..N {
                xml.push_str(&format!(r#" p{i}:Id="c{i}""#));
            }
            xml.push_str(child_extra);
            xml.push_str("/>");
            xml.push_str(tail);
            xml.push_str("</root>");
            xml
        };
        let run = |xml: &str| {
            let mut out = Vec::new();
            let opts = StreamOptions {
                mode: C14nMode::Exclusive,
                inclusive_prefixes: &[],
                emit_comments: false,
                include_top_level_misc: false,
                skip_range: None,
                id_attrs: &["Id", "ID", "id", "AssertionID"],
                initial_ids: &[],
                expected_root_id: None,
            };
            try_stream_canonicalize(xml, &opts, &mut out)
                .unwrap()
                .expect("streaming path")
                .duplicate_id
        };

        // All values distinct: no duplicate.
        assert_eq!(run(&build("", "", "")), None);
        // A value repeated on the same element (first and last attribute,
        // i.e. before and after the spill) still names one element.
        let last = N - 1;
        assert_eq!(
            run(&build(
                &format!(r#" Id="r0" ID="r{last}""#),
                &format!(r#" Id="c0" ID="c{last}""#),
                ""
            )),
            None
        );
        // The same values on a different element are duplicates.
        assert_eq!(
            run(&build("", "", r#"<other Id="r0"/>"#)).as_deref(),
            Some("r0")
        );
        assert_eq!(
            run(&build("", "", &format!(r#"<other Id="c{last}"/>"#))),
            Some(format!("c{last}"))
        );
        assert_eq!(
            run(&build("", &format!(r#" ID="r{last}""#), "")),
            Some(format!("r{last}"))
        );
    }

    #[test]
    fn stream_detects_duplicate_id() {
        let xml = r#"<root ID="dup"><child Id="dup"/></root>"#;
        let mut out = Vec::new();
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: false,
            skip_range: None,
            id_attrs: &["Id", "ID", "id", "AssertionID"],
            initial_ids: &[],
            expected_root_id: Some("dup"),
        };
        let info = try_stream_canonicalize(xml, &opts, &mut out)
            .unwrap()
            .unwrap();
        assert_eq!(info.duplicate_id.as_deref(), Some("dup"));
    }

    #[test]
    fn inspect_enveloped_signature_finds_sig_range() {
        let xml = "<?xml version='1.0'?>\n\
            <md:EntitiesDescriptor xmlns:md=\"urn:md\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" ID=\"eduGAIN\">\
            <ds:Signature><ds:SignedInfo/><ds:SignatureValue/></ds:Signature>\
            <md:EntityDescriptor/></md:EntitiesDescriptor>";
        let info = inspect_enveloped_signature(xml, &["Id", "ID", "id", "AssertionID"]).unwrap();
        assert_eq!(info.root_ids, vec!["eduGAIN"]);
        assert_eq!(
            &xml[info.sig_range.clone()],
            "<ds:Signature><ds:SignedInfo/><ds:SignatureValue/></ds:Signature>"
        );
        // Verify skip_range matches DOM minus Signature
        let doc = uppsala::parse(xml).unwrap();
        let root = doc.document_element().unwrap();
        let sig = doc.first_child(root).unwrap();
        let mut ns_set = bergshamra_xml::NodeSet::tree_without_comments(root, &doc);
        for id in doc.descendants(sig) {
            ns_set.remove_id(id);
        }
        ns_set.remove_id(sig);
        let expected =
            canonicalize_doc(&doc, C14nMode::Exclusive, Some(&ns_set), &[] as &[&str]).unwrap();
        let mut got = Vec::new();
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: false,
            skip_range: Some(info.sig_range),
            id_attrs: &["Id", "ID", "id", "AssertionID"],
            initial_ids: &[],
            expected_root_id: Some("eduGAIN"),
        };
        let sinfo = try_stream_canonicalize(xml, &opts, &mut got)
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&expected)
        );
        assert!(sinfo.root_id_matched);
    }

    #[test]
    fn parallel_stream_matches_dom_and_detects_cross_chunk_dup_id() {
        let mut xml = String::from(
            "<md:EntitiesDescriptor xmlns:md=\"urn:md\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" ID=\"root\">\n",
        );
        for i in 0..40 {
            xml.push_str(&format!(
                "  <md:EntityDescriptor ID=\"e{i}\"><ds:KeyInfo><ds:X509Certificate>MII{i}</ds:X509Certificate></ds:KeyInfo></md:EntityDescriptor>\n"
            ));
        }
        xml.push_str("</md:EntitiesDescriptor>");

        let doc = uppsala::parse(&xml).unwrap();
        for mode in [C14nMode::Exclusive, C14nMode::Inclusive] {
            let expected = canonicalize_doc(&doc, mode, None, &[] as &[&str]).unwrap();
            let mut got = Vec::new();
            let opts = StreamOptions {
                mode,
                inclusive_prefixes: &[],
                emit_comments: mode.with_comments(),
                include_top_level_misc: true,
                skip_range: None,
                id_attrs: &["Id", "ID", "id", "AssertionID"],
                initial_ids: &[],
                expected_root_id: Some("root"),
            };
            let sinfo = try_stream_canonicalize_with_threshold(&xml, &opts, &mut got, 128, true)
                .unwrap()
                .expect("parallel stream should succeed");
            assert_eq!(got, expected);
            assert!(sinfo.duplicate_id.is_none());
            assert!(sinfo.root_id_matched);
        }

        // Cross-chunk duplicate ID (first item and last item share ID="dup-cross")
        let dup_xml = xml
            .replace("ID=\"e0\"", "ID=\"dup-cross\"")
            .replace("ID=\"e39\"", "ID=\"dup-cross\"");
        let mut got = Vec::new();
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: true,
            skip_range: None,
            id_attrs: &["Id", "ID", "id", "AssertionID"],
            initial_ids: &[],
            expected_root_id: None,
        };
        let sinfo = try_stream_canonicalize_with_threshold(&dup_xml, &opts, &mut got, 128, true)
            .unwrap()
            .unwrap();
        assert_eq!(sinfo.duplicate_id.as_deref(), Some("dup-cross"));
    }

    #[test]
    fn parallel_stream_rejects_adversarial_split_in_comment() {
        // Put a fake `</md:Item>` inside a huge comment right in the middle
        // so the speculative split lands inside a comment -> must return Ok(None)
        // cleanly (triggering DOM fallback) rather than producing wrong bytes.
        let mut xml = String::from("<md:Root xmlns:md=\"urn:md\">");
        xml.push_str("<md:Item>first</md:Item>");
        xml.push_str("<!-- ");
        for _ in 0..30 {
            xml.push_str("padding padding padding </md:Item> ");
        }
        xml.push_str("-->");
        xml.push_str("<md:Item>last</md:Item>");
        xml.push_str("</md:Root>");

        let mut got = Vec::new();
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: true,
            skip_range: None,
            id_attrs: &[],
            initial_ids: &[],
            expected_root_id: None,
        };
        // Either succeeds byte-identically OR returns Ok(None) to fall back to DOM.
        let res = try_stream_canonicalize_with_threshold(&xml, &opts, &mut got, 64, true).unwrap();
        if res.is_some() {
            let doc = uppsala::parse(&xml).unwrap();
            let expected =
                canonicalize_doc(&doc, C14nMode::Exclusive, None, &[] as &[&str]).unwrap();
            assert_eq!(got, expected);
        }
        // And top-level `canonicalize` MUST always produce the exact DOM output!
        let doc = uppsala::parse(&xml).unwrap();
        let expected = canonicalize_doc(&doc, C14nMode::Exclusive, None, &[] as &[&str]).unwrap();
        let via_api = crate::canonicalize(&xml, C14nMode::Exclusive, None, &[] as &[&str]).unwrap();
        assert_eq!(via_api, expected);
    }

    #[test]
    fn stream_rejects_malformed_qname_local_starts() {
        let fallback_cases = [
            r#"<r xmlns:p="urn:p"><p:1bad/></r>"#,
            r#"<r xmlns:p="urn:p"><p:-bad/></r>"#,
            r#"<r xmlns:p="urn:p"><p:.bad/></r>"#,
            r#"<r xmlns:p="urn:p"><a p:1bad="v"/></r>"#,
            r#"<r xmlns:1bad="urn:p"/>"#,
            r#"<r xmlns:-bad="urn:p"/>"#,
        ];
        for xml in fallback_cases {
            let mut out = Vec::new();
            let opts = StreamOptions {
                mode: C14nMode::Exclusive,
                inclusive_prefixes: &[],
                emit_comments: false,
                include_top_level_misc: true,
                skip_range: None,
                id_attrs: &[],
                initial_ids: &[],
                expected_root_id: None,
            };
            assert!(
                try_stream_canonicalize(xml, &opts, &mut out)
                    .unwrap()
                    .is_none(),
                "streaming scanner must fall back to DOM on malformed QName: {xml}"
            );
            for mode in [
                C14nMode::Inclusive,
                C14nMode::Inclusive11,
                C14nMode::Exclusive,
            ] {
                assert!(
                    matches!(
                        crate::canonicalize(xml, mode, None, &[] as &[&str]),
                        Err(Error::XmlParse(_))
                    ),
                    "public canonicalization must reject invalid QName in {xml}"
                );
            }
        }
        let unicode = r#"<r xmlns:π="urn:p"><π:名 π:é="ok"/></r>"#;
        assert!(crate::canonicalize(unicode, C14nMode::Exclusive, None, &[] as &[&str]).is_ok());
    }

    #[test]
    fn stream_rejects_malformed_xml_declarations_and_accepts_valid_ones() {
        let malformed = [
            "<?xml garbage?><r/>",
            "<?xml?><r/>",
            "<?xml version=\"2.0\"?><r/>",
            "<?xml version=\"1.0\"encoding=\"UTF-8\"?><r/>",
            "<?xml version=\"1.0\" standalone=\"maybe\"?><r/>",
            "<?xml version=\"1.0\" encoding=\"1bad\"?><r/>",
            "<?xml version=\"1.0\" extra=\"x\"?><r/>",
            " <?xml version=\"1.0\"?><r/>",
            "<?XML version=\"1.0\"?><r/>",
            "<?pi!nodelim?><r/>",
            "<?a:b data?><r/>",
        ];
        let signed_root = r#"<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignedInfo/></ds:Signature></r>"#;
        let valid = format!("<?xml version='1.0'?>{signed_root}");
        assert!(inspect_enveloped_signature(&valid, &["Id"]).is_some());
        for xml in malformed {
            let mut out = Vec::new();
            let opts = StreamOptions {
                mode: C14nMode::Exclusive,
                inclusive_prefixes: &[],
                emit_comments: false,
                include_top_level_misc: true,
                skip_range: None,
                id_attrs: &[],
                initial_ids: &[],
                expected_root_id: None,
            };
            assert!(
                try_stream_canonicalize(xml, &opts, &mut out)
                    .unwrap()
                    .is_none(),
                "streaming scanner must reject malformed prolog: {xml}"
            );
            assert!(
                inspect_enveloped_signature(&xml.replace("<r/>", signed_root), &["Id"]).is_none(),
                "inspect_enveloped_signature must reject malformed prolog: {xml}"
            );
            if !xml.starts_with("<?a:b") {
                assert!(
                    crate::canonicalize(xml, C14nMode::Exclusive, None, &[] as &[&str]).is_err(),
                    "canonicalize must fail on malformed XML: {xml}"
                );
            }
        }

        let valid = [
            "<?xml version=\"1.0\"?><r/>",
            "<?xml version='1.0' encoding='UTF-8' standalone='no'?><r/>",
            "<?xml version=\"1.1\" standalone=\"yes\" ?><r/>",
        ];
        for xml in valid {
            assert_stream_matches_dom(xml, C14nMode::Exclusive, &[]);
            assert_stream_matches_dom(xml, C14nMode::Inclusive, &[]);
        }
    }

    #[test]
    fn stream_recognizes_registered_qualified_id_attrs() {
        let xml = r#"<soap:Body xmlns:soap="urn:soap" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" wsu:Id="body-1"><ds:Signature><ds:SignedInfo/><ds:SignatureValue/></ds:Signature><item wsu:Id="item-1"/></soap:Body>"#;
        let id_attrs = &["Id", "ID", "id", "AssertionID", "wsu:Id"];

        let sig_info = inspect_enveloped_signature(xml, id_attrs).expect("should inspect sig");
        assert_eq!(sig_info.root_ids, vec!["body-1"]);

        let mut out = Vec::new();
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: false,
            skip_range: Some(sig_info.sig_range),
            id_attrs,
            initial_ids: &[],
            expected_root_id: Some("body-1"),
        };
        let info = try_stream_canonicalize(xml, &opts, &mut out)
            .unwrap()
            .unwrap();
        assert!(info.root_id_matched);
        assert!(info.duplicate_id.is_none());

        // Duplicate wsu:Id across root and child must be detected.
        let dup_xml = xml.replace(r#"wsu:Id="item-1""#, r#"wsu:Id="body-1""#);
        let mut out2 = Vec::new();
        let opts2 = StreamOptions {
            skip_range: None,
            ..opts
        };
        let dup_info = try_stream_canonicalize(&dup_xml, &opts2, &mut out2)
            .unwrap()
            .unwrap();
        assert_eq!(dup_info.duplicate_id.as_deref(), Some("body-1"));

        // Cross-attribute duplicate between wsu:Id and unqualified Id must be detected.
        let cross_dup_xml = xml.replace(r#"wsu:Id="item-1""#, r#"Id="body-1""#);
        let mut out3 = Vec::new();
        let cross_info = try_stream_canonicalize(&cross_dup_xml, &opts2, &mut out3)
            .unwrap()
            .unwrap();
        assert_eq!(cross_info.duplicate_id.as_deref(), Some("body-1"));
    }

    #[test]
    fn stream_many_distinct_sibling_prefixes_beyond_64_slots() {
        let n = 1500;
        let mut xml = String::with_capacity(n * 36 + 16);
        xml.push_str("<r>");
        for i in 0..n {
            use std::fmt::Write;
            let _ = write!(xml, r#"<p{i}:e xmlns:p{i}="urn:ns:{i}"/>"#);
        }
        xml.push_str("</r>");

        assert_stream_matches_dom(&xml, C14nMode::Inclusive, &[]);
        assert_stream_matches_dom(&xml, C14nMode::Exclusive, &[]);
    }

    /// Regression (differential review 2026-12-09, finding 1): ID attributes
    /// are matched by local name whatever their prefix, with nothing
    /// registered beyond the defaults.
    #[test]
    fn stream_treats_prefixed_default_id_names_as_ids() {
        let defaults = &["Id", "ID", "id", "AssertionID"];
        let run = |xml: &str, id_attrs: &[&str]| {
            let mut out = Vec::new();
            let opts = StreamOptions {
                mode: C14nMode::Exclusive,
                inclusive_prefixes: &[],
                emit_comments: false,
                include_top_level_misc: false,
                skip_range: None,
                id_attrs,
                initial_ids: &[],
                expected_root_id: None,
            };
            try_stream_canonicalize(xml, &opts, &mut out)
                .unwrap()
                .expect("stream-eligible")
                .duplicate_id
        };

        // Unprefixed Id on the root, wsu:Id with the same value on a child.
        let xml = r#"<r xmlns:wsu="urn:wsu" Id="a"><x wsu:Id="a"/></r>"#;
        assert_eq!(run(xml, defaults).as_deref(), Some("a"));
        // Same collision between two non-root elements.
        let xml = r#"<r xmlns:wsu="urn:wsu"><x Id="a"/><y wsu:Id="a"/></r>"#;
        assert_eq!(run(xml, defaults).as_deref(), Some("a"));
        // A qualified registration is independent of the document's prefix.
        let xml = r#"<r xmlns:u="urn:wsu"><x u:Ref="a"/><y Ref="a"/></r>"#;
        assert_eq!(run(xml, &["wsu:Ref"]).as_deref(), Some("a"));
        // One value repeated on a single element is not a duplicate...
        let xml = r#"<r xmlns:wsu="urn:wsu" Id="a" wsu:Id="a"><x ID="b" wsu:Id="b"/></r>"#;
        assert_eq!(run(xml, defaults), None);
        // ...but it still collides with another element.
        let xml = r#"<r xmlns:wsu="urn:wsu"><x ID="b" wsu:Id="b"/><y id="b"/></r>"#;
        assert_eq!(run(xml, defaults).as_deref(), Some("b"));

        // The inspector reports a prefixed root ID without registration.
        let xml = r#"<r xmlns:wsu="urn:wsu" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" wsu:Id="b"><ds:Signature><ds:SignedInfo/></ds:Signature></r>"#;
        let info = inspect_enveloped_signature(xml, defaults).expect("inspect");
        assert_eq!(info.root_ids, vec!["b"]);
    }

    /// Regression (differential review 2026-12-09, finding 2): the repeated
    /// declaration check must not scan a list per declaration once an element
    /// carries many of them.
    #[test]
    fn elem_ns_seen_switches_to_hash_set_past_linear_limit() {
        let names: Vec<String> = (0..ElemNsSeen::LINEAR_LIMIT * 4)
            .map(|i| format!("p{i}"))
            .collect();
        let mut seen = ElemNsSeen::new();
        for (i, name) in names.iter().enumerate() {
            assert!(seen.insert(name), "first insert of {name}");
            assert_eq!(
                seen.set.is_empty(),
                i < ElemNsSeen::LINEAR_LIMIT,
                "hash set must take over after {} entries",
                ElemNsSeen::LINEAR_LIMIT
            );
        }
        for name in &names {
            assert!(!seen.insert(name), "repeat of {name} must be reported");
        }
        seen.clear();
        assert!(seen.list.is_empty() && seen.set.is_empty());
        assert!(seen.insert("p0"));
        assert!(!seen.insert("p0"));
    }

    /// Elements with far more namespace declarations than the linear limit
    /// canonicalize identically to the DOM path, on the root and on a child,
    /// and a repeated prefix beyond the limit is still refused.
    #[test]
    fn stream_handles_many_namespace_declarations_on_one_element() {
        let decls: String = (0..2000)
            .map(|i| format!(r#" xmlns:n{i}="urn:n{i}""#))
            .collect();
        let root_xml = format!("<r{decls}><n7:a/><n1999:b n3:c=\"d\"/></r>");
        let child_xml = format!("<r><item{decls}><n7:a/><n1999:b n3:c=\"d\"/></item></r>");
        for xml in [&root_xml, &child_xml] {
            assert_stream_matches_dom(xml, C14nMode::Inclusive, &[]);
            assert_stream_matches_dom(xml, C14nMode::Exclusive, &[]);
        }

        for xml in [
            format!(r#"<r{decls} xmlns:n1500="urn:again"/>"#),
            format!(r#"<r><item{decls} xmlns:n1500="urn:again"/></r>"#),
        ] {
            let mut out = Vec::new();
            let opts = StreamOptions {
                mode: C14nMode::Inclusive,
                inclusive_prefixes: &[],
                emit_comments: false,
                include_top_level_misc: true,
                skip_range: None,
                id_attrs: &[],
                initial_ids: &[],
                expected_root_id: None,
            };
            let res = try_stream_canonicalize(&xml, &opts, &mut out);
            assert!(
                !matches!(res, Ok(Some(_))),
                "repeated namespace declaration must not be accepted"
            );
        }
    }

    #[test]
    fn all_xml_chars_matches_scalar_for_every_unicode_scalar_value() {
        let mut buf = [0u8; 4];
        for cp in 0u32..=0x10FFFF {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let s = ch.encode_utf8(&mut buf);
            assert_eq!(all_xml_chars(s), is_xml_char(cp), "mismatch at U+{cp:04X}");
        }
    }

    #[test]
    fn all_xml_chars_handles_chunk_boundaries_and_bom() {
        // UTF-8 BOM (U+FEFF = EF BB BF) is a valid XML Char at any offset.
        for pad in [0, 61, 62, 63, 64, 65, 127] {
            let mut s = "a".repeat(pad);
            s.push('\u{FEFF}');
            s.push_str("<r>\t\n\r\u{FFFD}\u{10000}\u{10FFFF}</r>");
            assert!(all_xml_chars(&s), "valid string failed at pad={pad}");

            for bad in [
                '\u{0000}', '\u{0008}', '\u{000B}', '\u{000C}', '\u{001F}', '\u{FFFE}', '\u{FFFF}',
            ] {
                let mut invalid = "a".repeat(pad);
                invalid.push(bad);
                invalid.push_str("tail");
                assert!(
                    !all_xml_chars(&invalid),
                    "forbidden U+{:04X} accepted at pad={pad}",
                    bad as u32
                );
            }
        }
    }

    fn build_nested_xml(depth: usize, self_closing_leaf: bool) -> String {
        assert!(depth >= 1);
        let mut s = String::with_capacity(depth * 7 + 8);
        let open_count = if self_closing_leaf { depth - 1 } else { depth };
        for _ in 0..open_count {
            s.push_str("<a>");
        }
        if self_closing_leaf {
            s.push_str("<a/>");
        } else {
            s.push_str("ok");
        }
        for _ in 0..open_count {
            s.push_str("</a>");
        }
        s
    }

    /// Regression (gamlastan PR #101 review comment #1): streaming C14N must
    /// enforce `uppsala::parser::DEFAULT_MAX_DEPTH` (128) so deeply nested
    /// input cannot reach an uncapped `tag_stack` or bypass DOM depth limits.
    #[test]
    fn stream_enforces_uppsala_max_element_depth() {
        let opts = StreamOptions {
            mode: C14nMode::Exclusive,
            inclusive_prefixes: &[],
            emit_comments: false,
            include_top_level_misc: true,
            skip_range: None,
            id_attrs: &[],
            initial_ids: &[],
            expected_root_id: None,
        };

        // Exact cap (128 elements total) must succeed and match DOM C14N for
        // both non-self-closing and self-closing leaves.
        for self_closing in [false, true] {
            let at_cap = build_nested_xml(MAX_ELEMENT_DEPTH, self_closing);
            assert!(
                uppsala::parse(&at_cap).is_ok(),
                "uppsala::parse must accept depth == {MAX_ELEMENT_DEPTH} (self_closing={self_closing})"
            );
            assert_stream_matches_dom(&at_cap, C14nMode::Exclusive, &[]);
            assert_stream_matches_dom(&at_cap, C14nMode::Inclusive, &[]);
        }

        // Exceeding the cap (129 elements, or 5_000 elements) must fail with a
        // parse error directly in streaming C14N and in `canonicalize`.
        for (depth, self_closing) in [
            (MAX_ELEMENT_DEPTH + 1, false),
            (MAX_ELEMENT_DEPTH + 1, true),
            (5_000, false),
        ] {
            let over_cap = build_nested_xml(depth, self_closing);
            assert!(uppsala::parse(&over_cap).is_err());

            let mut out = Vec::new();
            let err = try_stream_canonicalize(&over_cap, &opts, &mut out)
                .expect_err("depth > DEFAULT_MAX_DEPTH must fail in try_stream_canonicalize");
            assert!(
                matches!(err, Error::XmlParse(ref m) if m.contains("maximum depth")),
                "expected maximum-depth XmlParse error for depth={depth}, self_closing={self_closing}, got: {err:?}"
            );

            let c14n_err =
                crate::canonicalize(&over_cap, C14nMode::Exclusive, None, &[] as &[&str])
                    .expect_err("canonicalize must reject depth > DEFAULT_MAX_DEPTH");
            assert!(
                matches!(c14n_err, Error::XmlParse(ref m) if m.contains("maximum depth")),
                "unexpected canonicalize error: {c14n_err:?}"
            );
        }

        // Speculative parallel path: accept depth == 128 across chunks and
        // reject depth == 129 in both the first chunk and a later chunk.
        let deep_ok_child = build_nested_xml(MAX_ELEMENT_DEPTH - 1, false);
        let deep_bad_child = build_nested_xml(MAX_ELEMENT_DEPTH, false);
        let padding_child = "<item>payload-chunk-padding</item>";

        let mut par_ok = String::from("<root>");
        for _ in 0..8 {
            par_ok.push_str(padding_child);
        }
        par_ok.push_str(&deep_ok_child);
        for _ in 0..8 {
            par_ok.push_str(padding_child);
        }
        par_ok.push_str("</root>");
        let mut got = Vec::new();
        let info = try_stream_canonicalize_with_threshold(&par_ok, &opts, &mut got, 64, true)
            .expect("parallel streaming at exact cap must succeed");
        assert!(info.is_some());

        // Over-cap in a later chunk (after valid depth-1 splits).
        let mut par_bad_late = String::from("<root>");
        for _ in 0..16 {
            par_bad_late.push_str(padding_child);
        }
        par_bad_late.push_str(&deep_bad_child);
        par_bad_late.push_str("</root>");
        let mut got = Vec::new();
        let err = try_stream_canonicalize_with_threshold(&par_bad_late, &opts, &mut got, 64, true)
            .expect_err("parallel streaming must reject depth > DEFAULT_MAX_DEPTH in later chunk");
        assert!(
            matches!(err, Error::XmlParse(ref m) if m.contains("maximum depth")),
            "unexpected parallel late-chunk error: {err:?}"
        );

        // Over-cap in worker 0.
        let mut par_bad_first = String::from("<root>");
        par_bad_first.push_str(&deep_bad_child);
        for _ in 0..16 {
            par_bad_first.push_str(padding_child);
        }
        par_bad_first.push_str("</root>");
        let mut got = Vec::new();
        let err = try_stream_canonicalize_with_threshold(&par_bad_first, &opts, &mut got, 64, true)
            .expect_err("parallel streaming must reject depth > DEFAULT_MAX_DEPTH in first chunk");
        assert!(
            matches!(err, Error::XmlParse(ref m) if m.contains("maximum depth")),
            "unexpected parallel first-chunk error: {err:?}"
        );
    }

    /// Regression (gamlastan PR #101 review comment #1):
    /// `inspect_enveloped_signature` must stop and return `None` if nesting
    /// inside `<ds:Signature>` exceeds `DEFAULT_MAX_DEPTH`.
    #[test]
    fn inspect_enveloped_signature_enforces_max_element_depth() {
        let build_sig_doc = |inner_depth: usize, self_closing_leaf: bool| {
            let inner = build_nested_xml(inner_depth, self_closing_leaf);
            format!(
                r#"<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature>{inner}</ds:Signature></r>"#
            )
        };

        // Total depth = root (1) + Signature (1) + inner_depth.
        let max_inner = MAX_ELEMENT_DEPTH - 2;
        for self_closing in [false, true] {
            let at_cap = build_sig_doc(max_inner, self_closing);
            assert!(uppsala::parse(&at_cap).is_ok());
            assert!(
                inspect_enveloped_signature(&at_cap, &["Id"]).is_some(),
                "total depth == {MAX_ELEMENT_DEPTH} (self_closing={self_closing}) must be accepted"
            );

            let over_cap = build_sig_doc(max_inner + 1, self_closing);
            assert!(uppsala::parse(&over_cap).is_err());
            assert!(
                inspect_enveloped_signature(&over_cap, &["Id"]).is_none(),
                "total depth > {MAX_ELEMENT_DEPTH} (self_closing={self_closing}) must return None"
            );
        }
    }
}
