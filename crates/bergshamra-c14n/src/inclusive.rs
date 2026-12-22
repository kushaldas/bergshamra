#![forbid(unsafe_code)]

//! Inclusive Canonical XML 1.0 (C14N 1.0).
//!
//! Algorithm URI: `http://www.w3.org/TR/2001/REC-xml-c14n-20010315`
//! With comments: `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments`
//!
//! Per the spec, the canonical form:
//! - Outputs namespace declarations sorted by prefix (default first)
//! - Outputs attributes sorted by (namespace-URI, local-name)
//! - Escapes text and attribute values per C14N rules
//! - Optionally preserves or strips comments
//! - Supports document-subset canonicalization via NodeSet

use crate::render::{Attr, NsDecl};
use crate::{escape, C14nSink};
use bergshamra_core::Error;
use bergshamra_xml::nodeset::NodeSet;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use uppsala::{Document, NodeId, NodeKind};

/// Canonicalize a document using Inclusive C14N 1.0.
///
/// Pass `with_comments = true` for
/// `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments`.
/// `node_set` controls document-subset canonicalization; `None` makes every
/// node visible.
///
/// # Errors
///
/// Returns an error if document-subset C14N needs unsupported state.
pub fn canonicalize(
    doc: &Document<'_>,
    with_comments: bool,
    node_set: Option<&NodeSet>,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    canonicalize_to(doc, with_comments, node_set, &mut output)?;
    Ok(output)
}

/// Canonicalize a document into a byte sink using Inclusive C14N 1.0.
///
/// This writes the same byte stream as [`canonicalize`] without first
/// allocating the full output buffer. The caller owns the sink and can append
/// to an existing buffer or feed the bytes into a digest.
///
/// # Errors
///
/// Returns the same errors as [`canonicalize`].
pub fn canonicalize_to<W: C14nSink>(
    doc: &Document<'_>,
    with_comments: bool,
    node_set: Option<&NodeSet>,
    output: &mut W,
) -> Result<(), Error> {
    canonicalize_with_options_to(doc, with_comments, node_set, false, output)
}

/// Canonicalize with optional C14N 1.1 `xml:base` handling.
///
/// `c14n11_mode` enables the C14N 1.1 rule that can inherit or absolutize
/// `xml:base` for visible elements whose parent is outside the node set.
///
/// # Errors
///
/// Returns an error if canonicalization cannot be completed.
pub fn canonicalize_with_options(
    doc: &Document<'_>,
    with_comments: bool,
    node_set: Option<&NodeSet>,
    c14n11_mode: bool,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    canonicalize_with_options_to(doc, with_comments, node_set, c14n11_mode, &mut output)?;
    Ok(output)
}

/// Canonicalize with optional C14N 1.1 `xml:base` handling into a byte sink.
///
/// This is the streaming form of [`canonicalize_with_options`].
///
/// # Errors
///
/// Returns the same errors as [`canonicalize_with_options`].
pub fn canonicalize_with_options_to<W: C14nSink>(
    doc: &Document<'_>,
    with_comments: bool,
    node_set: Option<&NodeSet>,
    c14n11_mode: bool,
    output: &mut W,
) -> Result<(), Error> {
    bergshamra_xml::document::validate_document_qnames(doc)?;
    if !c14n11_mode && !node_set.is_some_and(|ns| ns.has_ns_visible()) {
        return fast_inclusive_canonicalize_to(doc, with_comments, node_set, output);
    }
    let mut ctx = C14nContext {
        doc,
        with_comments,
        node_set,
        c14n11_mode,
    };
    let mut inscope_ns = BTreeMap::new();
    ctx.process_node(doc.root(), output, &mut inscope_ns, &BTreeMap::new())
}

#[derive(Clone, Copy)]
struct IncAttr<'a> {
    ns_uri: &'a str,
    prefix: Option<&'a str>,
    local_name: &'a str,
    value: &'a str,
}

impl IncAttr<'_> {
    #[inline(always)]
    fn cmp_key(&self, other: &Self) -> std::cmp::Ordering {
        match (self.ns_uri.is_empty(), other.ns_uri.is_empty()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => self.local_name.cmp(other.local_name),
            (false, false) => self
                .ns_uri
                .cmp(other.ns_uri)
                .then_with(|| self.local_name.cmp(other.local_name)),
        }
    }

    #[inline]
    fn write_to<W: C14nSink>(&self, output: &mut W) {
        output.write_byte(b' ');
        if let Some(p) = self.prefix {
            output.write(p.as_bytes());
            output.write_byte(b':');
        }
        output.write(self.local_name.as_bytes());
        output.write(b"=\"");
        escape::escape_attr_into(output, self.value);
        output.write_byte(b'"');
    }
}

#[inline]
fn sort_inc_attrs(attrs: &mut [IncAttr<'_>]) {
    let len = attrs.len();
    if len <= 1 {
        return;
    }
    if len <= 8 {
        for i in 1..len {
            let mut j = i;
            while j > 0 && attrs[j].cmp_key(&attrs[j - 1]) == std::cmp::Ordering::Less {
                attrs.swap(j, j - 1);
                j -= 1;
            }
        }
    } else {
        attrs.sort_unstable_by(|a, b| a.cmp_key(b));
    }
}

const PREFIX_MAP_THRESHOLD: usize = 16;

struct IncPrefixTable<'a> {
    prefixes: Vec<&'a str>,
    prefix_map: Option<FxHashMap<&'a str, usize>>,
    inscope: Vec<Option<&'a str>>,
    rendered: Vec<Option<&'a str>>,
    no_decl_mask: u64,
    /// Active slots >= 64 that currently require an `xmlns` declaration.
    pending_high: Vec<usize>,
    /// For `slot >= 64`, `pending_high_pos[slot - 64]` is its index in
    /// `pending_high`, or `u32::MAX` if not pending.
    pending_high_pos: Vec<u32>,
    inscope_undo: Vec<(usize, Option<&'a str>)>,
    rendered_undo: Vec<(usize, Option<&'a str>)>,
}

impl<'a> IncPrefixTable<'a> {
    fn new() -> Self {
        let mut prefixes = Vec::with_capacity(32);
        prefixes.push("");
        let mut inscope = Vec::with_capacity(32);
        inscope.push(None);
        let mut rendered = Vec::with_capacity(32);
        rendered.push(None);
        Self {
            prefixes,
            prefix_map: None,
            inscope,
            rendered,
            no_decl_mask: u64::MAX,
            pending_high: Vec::new(),
            pending_high_pos: Vec::new(),
            inscope_undo: Vec::with_capacity(64),
            rendered_undo: Vec::with_capacity(64),
        }
    }

    #[inline]
    fn intern(&mut self, prefix: &'a str) -> usize {
        if prefix.is_empty() {
            return 0;
        }
        if let Some(ref map) = self.prefix_map {
            if let Some(&idx) = map.get(prefix) {
                return idx;
            }
        } else {
            let p_bytes = prefix.as_bytes();
            let p_len = p_bytes.len();
            let p_first = p_bytes[0];
            for (idx, &p) in self.prefixes.iter().enumerate().skip(1) {
                let b = p.as_bytes();
                if b.len() == p_len && b[0] == p_first && b == p_bytes {
                    return idx;
                }
            }
        }
        let slot = self.prefixes.len();
        self.prefixes.push(prefix);
        self.inscope.push(None);
        self.rendered.push(None);
        if slot >= 64 {
            self.pending_high_pos.push(u32::MAX);
        }
        if let Some(ref mut map) = self.prefix_map {
            map.insert(prefix, slot);
        } else if self.prefixes.len() > PREFIX_MAP_THRESHOLD {
            let mut map =
                FxHashMap::with_capacity_and_hasher(self.prefixes.len() * 2, Default::default());
            for (idx, &p) in self.prefixes.iter().enumerate().skip(1) {
                map.insert(p, idx);
            }
            self.prefix_map = Some(map);
        }
        self.update_mask_bit(slot);
        slot
    }

    #[inline(always)]
    fn update_mask_bit(&mut self, slot: usize) {
        let no_decl = if self.prefixes[slot] == "xml" {
            true
        } else {
            match self.inscope[slot] {
                Some(uri) => self.rendered[slot] == Some(uri),
                None => {
                    if slot == 0 {
                        !self.rendered[0].is_some_and(|u| !u.is_empty())
                    } else {
                        true
                    }
                }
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
    fn push_inscope(&mut self, prefix: &'a str, uri: &'a str) {
        if prefix == "xml" {
            return;
        }
        let slot = self.intern(prefix);
        let new_val = if uri.is_empty() { None } else { Some(uri) };
        let prev = self.inscope[slot];
        self.inscope_undo.push((slot, prev));
        self.inscope[slot] = new_val;
        self.update_mask_bit(slot);
    }

    #[inline]
    fn pop_inscope(&mut self, mark: usize) {
        while self.inscope_undo.len() > mark {
            if let Some((slot, prev)) = self.inscope_undo.pop() {
                self.inscope[slot] = prev;
                self.update_mask_bit(slot);
            }
        }
    }

    #[inline]
    fn push_rendered(&mut self, slot: usize, uri: &'a str) {
        let prev = self.rendered[slot];
        self.rendered_undo.push((slot, prev));
        self.rendered[slot] = Some(uri);
        self.update_mask_bit(slot);
    }

    #[inline]
    fn pop_rendered(&mut self, mark: usize) {
        while self.rendered_undo.len() > mark {
            if let Some((slot, prev)) = self.rendered_undo.pop() {
                self.rendered[slot] = prev;
                self.update_mask_bit(slot);
            }
        }
    }

    #[inline]
    fn collect_needed_decls(&self, out: &mut Vec<(usize, &'a str, &'a str)>) {
        if self.no_decl_mask == u64::MAX && self.pending_high.is_empty() {
            return;
        }
        let count = self.prefixes.len();
        let mut pending = !self.no_decl_mask;
        while pending != 0 {
            let slot = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            if slot < count {
                if let Some(decl) = self.needed_decl_slow(slot) {
                    out.push((slot, decl.0, decl.1));
                }
            }
        }
        for &slot in &self.pending_high {
            if let Some(decl) = self.needed_decl_slow(slot) {
                out.push((slot, decl.0, decl.1));
            }
        }
    }

    #[inline]
    fn needed_decl_slow(&self, slot: usize) -> Option<(&'a str, &'a str)> {
        if self.prefixes[slot] == "xml" {
            return None;
        }
        match self.inscope[slot] {
            Some(uri) => {
                if self.rendered[slot] != Some(uri) {
                    Some((self.prefixes[slot], uri))
                } else {
                    None
                }
            }
            None if slot == 0 => {
                if self.rendered[0].is_some_and(|u| !u.is_empty()) {
                    Some(("", ""))
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

struct FastIncC14n<'a, 'doc> {
    doc: &'a Document<'doc>,
    with_comments: bool,
    node_set: Option<&'a NodeSet>,
    attrs_excluded: bool,
    ns: IncPrefixTable<'a>,
    ns_decls_buf: Vec<(usize, &'a str, &'a str)>,
    attrs_buf: Vec<IncAttr<'a>>,
}

fn fast_inclusive_canonicalize_to<W: C14nSink>(
    doc: &Document<'_>,
    with_comments: bool,
    node_set: Option<&NodeSet>,
    output: &mut W,
) -> Result<(), Error> {
    let attrs_excluded = node_set.is_some_and(|ns| ns.excludes_attrs());
    let mut ctx = FastIncC14n {
        doc,
        with_comments,
        node_set,
        attrs_excluded,
        ns: IncPrefixTable::new(),
        ns_decls_buf: Vec::with_capacity(16),
        attrs_buf: Vec::with_capacity(16),
    };
    ctx.process_node(doc.root(), false, output)
}

impl<'a, 'doc> FastIncC14n<'a, 'doc> {
    #[inline(always)]
    fn is_visible(&self, id: NodeId) -> bool {
        match self.node_set {
            None => true,
            Some(ns) => ns.contains_id(id),
        }
    }

    fn process_node<W: C14nSink>(
        &mut self,
        id: NodeId,
        parent_elem_visible: bool,
        output: &mut W,
    ) -> Result<(), Error> {
        use uppsala::NodeKindTag;
        match self.doc.node_kind_tag_of(id) {
            Some(NodeKindTag::Document) => {
                for child in self.doc.children_iter(id) {
                    self.process_node(child, false, output)?;
                }
            }
            Some(NodeKindTag::Element) => {
                let inscope_mark = self.ns.inscope_undo.len();
                if self.doc.has_own_ns_decls(id) {
                    self.doc.for_each_ns_decl(id, |prefix, uri| {
                        self.ns.push_inscope(prefix, uri);
                    });
                }
                let res = self.process_element(id, parent_elem_visible, output);
                self.ns.pop_inscope(inscope_mark);
                res?;
            }
            Some(NodeKindTag::Text) | Some(NodeKindTag::CData) => {
                if self.is_visible(id) {
                    if let Some(text) = self.doc.text_content(id) {
                        escape::escape_text_into(output, text);
                    }
                }
            }
            Some(NodeKindTag::Comment) => {
                if self.with_comments && self.is_visible(id) {
                    if let Some(text) = self.doc.comment_text(id) {
                        let parent_is_root = self.doc.parent(id).is_some_and(|p| {
                            self.doc.node_kind_tag_of(p) == Some(NodeKindTag::Document)
                        });
                        if parent_is_root && has_preceding_element_fast(self.doc, id) {
                            output.write_byte(b'\n');
                        }
                        output.write(b"<!--");
                        output.write(text.as_bytes());
                        output.write(b"-->");
                        if parent_is_root && has_following_element_fast(self.doc, id) {
                            output.write_byte(b'\n');
                        }
                    }
                }
            }
            Some(NodeKindTag::ProcessingInstruction) if self.is_visible(id) => {
                if let Some((target, data)) = self.doc.pi_parts(id) {
                    let parent_is_root = self.doc.parent(id).is_some_and(|p| {
                        self.doc.node_kind_tag_of(p) == Some(NodeKindTag::Document)
                    });
                    if parent_is_root && has_preceding_element_fast(self.doc, id) {
                        output.write_byte(b'\n');
                    }
                    output.write(b"<?");
                    output.write(target.as_bytes());
                    if let Some(value) = data {
                        if !value.is_empty() {
                            output.write_byte(b' ');
                            escape::escape_pi_into(output, value);
                        }
                    }
                    output.write(b"?>");
                    if parent_is_root && has_following_element_fast(self.doc, id) {
                        output.write_byte(b'\n');
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn process_element<W: C14nSink>(
        &mut self,
        id: NodeId,
        parent_elem_visible: bool,
        output: &mut W,
    ) -> Result<(), Error> {
        if !self.is_visible(id) {
            for child in self.doc.children_iter(id) {
                self.process_node(child, false, output)?;
            }
            return Ok(());
        }

        let (_, elem_prefix, local_name) = self
            .doc
            .element_qname_parts(id)
            .ok_or_else(|| Error::Canonicalization(format!("node {id:?} is not an element")))?;

        self.ns_decls_buf.clear();
        self.ns.collect_needed_decls(&mut self.ns_decls_buf);
        if self.ns_decls_buf.len() > 1 {
            self.ns_decls_buf.sort_unstable_by(|a, b| a.1.cmp(b.1));
        }

        self.attrs_buf.clear();
        if !self.attrs_excluded {
            const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
            if self.doc.has_attributes(id) {
                self.doc
                    .for_each_attribute_full(id, |ns_uri, prefix, attr_local, value| {
                        let effective_prefix = if let Some(uri) = ns_uri {
                            if uri == XML_NS {
                                Some("xml")
                            } else {
                                prefix.filter(|p| !p.is_empty())
                            }
                        } else {
                            None
                        };
                        self.attrs_buf.push(IncAttr {
                            ns_uri: ns_uri.unwrap_or(""),
                            prefix: effective_prefix,
                            local_name: attr_local,
                            value,
                        });
                    });
            }

            // C14N 1.0 xml:* attribute inheritance when parent element is not visible
            if self.node_set.is_some() && !parent_elem_visible {
                self.collect_inherited_xml_attrs_fast(id);
            }
            sort_inc_attrs(&mut self.attrs_buf);
        }

        // Emit start tag
        output.write_byte(b'<');
        if let Some(p) = elem_prefix {
            output.write(p.as_bytes());
            output.write_byte(b':');
        }
        output.write(local_name.as_bytes());

        let rendered_mark = self.ns.rendered_undo.len();
        if !self.ns_decls_buf.is_empty() {
            for i in 0..self.ns_decls_buf.len() {
                let (slot, pfx, uri) = self.ns_decls_buf[i];
                output.write(b" xmlns");
                if !pfx.is_empty() {
                    output.write_byte(b':');
                    output.write(pfx.as_bytes());
                }
                output.write(b"=\"");
                escape::escape_attr_into(output, uri);
                output.write_byte(b'"');
                self.ns.push_rendered(slot, uri);
            }
        }

        for attr in &self.attrs_buf {
            attr.write_to(output);
        }
        output.write_byte(b'>');

        let mut child_res = Ok(());
        for child in self.doc.children_iter(id) {
            if let Err(e) = self.process_node(child, true, output) {
                child_res = Err(e);
                break;
            }
        }
        self.ns.pop_rendered(rendered_mark);
        child_res?;

        output.write(b"</");
        if let Some(p) = elem_prefix {
            output.write(p.as_bytes());
            output.write_byte(b':');
        }
        output.write(local_name.as_bytes());
        output.write_byte(b'>');
        Ok(())
    }

    /// Collect each inherited XML attribute once, giving the nearest binding precedence.
    fn collect_inherited_xml_attrs_fast(&mut self, id: NodeId) {
        const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
        // Seed with local overrides before walking ancestors from nearest to farthest.
        let mut seen: BTreeSet<_> = self
            .attrs_buf
            .iter()
            .filter(|attr| attr.ns_uri == XML_NS)
            .map(|attr| attr.local_name)
            .collect();
        let mut current = self.doc.parent(id);
        while let Some(anc) = current {
            if self.doc.node_kind_tag_of(anc) == Some(uppsala::NodeKindTag::Element)
                && self.doc.has_attributes(anc)
            {
                self.doc
                    .for_each_attribute_full(anc, |ns_uri, _prefix, local_name, value| {
                        if ns_uri == Some(XML_NS) && seen.insert(local_name) {
                            self.attrs_buf.push(IncAttr {
                                ns_uri: XML_NS,
                                prefix: Some("xml"),
                                local_name,
                                value,
                            });
                        }
                    });
            }
            current = self.doc.parent(anc);
        }
    }
}

fn has_preceding_element_fast(doc: &Document<'_>, id: NodeId) -> bool {
    let mut sib = doc.previous_sibling(id);
    while let Some(s) = sib {
        if doc.node_kind_tag_of(s) == Some(uppsala::NodeKindTag::Element) {
            return true;
        }
        sib = doc.previous_sibling(s);
    }
    false
}

fn has_following_element_fast(doc: &Document<'_>, id: NodeId) -> bool {
    let mut sib = doc.next_sibling(id);
    while let Some(s) = sib {
        if doc.node_kind_tag_of(s) == Some(uppsala::NodeKindTag::Element) {
            return true;
        }
        sib = doc.next_sibling(s);
    }
    false
}

struct C14nContext<'a, 'doc> {
    doc: &'a Document<'doc>,
    with_comments: bool,
    node_set: Option<&'a NodeSet>,
    c14n11_mode: bool,
}

impl<'a, 'doc> C14nContext<'a, 'doc> {
    /// Return whether `id` is visible according to the optional document
    /// subset. Visibility controls whether the node itself is serialized; even
    /// invisible elements may still have visible descendants that must be
    /// processed.
    fn is_visible(&self, id: NodeId) -> bool {
        match self.node_set {
            None => true,
            Some(ns) => ns.contains_id(id),
        }
    }

    /// Process a node in document order, passing along the namespace
    /// declarations inherited from the nearest visible ancestor.
    ///
    /// The inherited map represents namespaces that have already been rendered
    /// on visible ancestor elements, which lets `process_element` emit only the
    /// declarations that C14N requires at the current position.
    fn process_node<W: C14nSink>(
        &mut self,
        id: NodeId,
        output: &mut W,
        inscope_ns: &mut BTreeMap<String, String>,
        inherited_ns: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        match self.doc.node_kind(id) {
            Some(NodeKind::Document) => {
                for child in self.doc.children_iter(id) {
                    self.process_node(child, output, inscope_ns, inherited_ns)?;
                }
            }
            Some(NodeKind::Element(_)) => {
                // Namespace scope is maintained incrementally: apply this
                // element's declarations, process the subtree, then restore.
                // This replaces the previous per-element O(depth) ancestor walk
                // that allocated a fresh map (plus owned strings) per level.
                let changes = apply_inscope_namespaces(self.doc, id, inscope_ns);
                let result = self.process_element(id, output, inscope_ns, inherited_ns);
                restore_namespaces(inscope_ns, changes);
                result?;
            }
            Some(NodeKind::Text(text)) | Some(NodeKind::CData(text)) if self.is_visible(id) => {
                escape::escape_text_into(output, text);
            }
            Some(NodeKind::Comment(text)) if self.with_comments && self.is_visible(id) => {
                // Borrow the comment text straight from the document arena; no
                // per-node String allocation (uv 01: allocation hygiene).
                // Top-level comments are separated from the document element by
                // newlines. Comments inside elements are emitted without those
                // synthetic separators.
                let parent_is_root = self
                    .doc
                    .parent(id)
                    .is_some_and(|p| matches!(self.doc.node_kind(p), Some(NodeKind::Document)));

                if parent_is_root {
                    // Before document element: comment\n
                    // After document element: \ncomment
                    let has_preceding_element = has_preceding_element(self.doc, id);
                    if has_preceding_element {
                        output.write_byte(b'\n');
                    }
                }

                output.write(b"<!--");
                output.write(text.as_bytes());
                output.write(b"-->");

                if parent_is_root {
                    let has_following_element = has_following_element(self.doc, id);
                    if has_following_element {
                        output.write_byte(b'\n');
                    }
                }
            }
            Some(NodeKind::ProcessingInstruction(pi)) if self.is_visible(id) => {
                // Borrow target/data from the arena instead of cloning.
                let parent_is_root = self
                    .doc
                    .parent(id)
                    .is_some_and(|p| matches!(self.doc.node_kind(p), Some(NodeKind::Document)));

                if parent_is_root {
                    let has_preceding_element = has_preceding_element(self.doc, id);
                    if has_preceding_element {
                        output.write_byte(b'\n');
                    }
                }

                output.write(b"<?");
                output.write(pi.target.as_bytes());
                if let Some(value) = &pi.data {
                    if !value.is_empty() {
                        output.write_byte(b' ');
                        escape::escape_pi_into(output, value);
                    }
                }
                output.write(b"?>");

                if parent_is_root {
                    let has_following_element = has_following_element(self.doc, id);
                    if has_following_element {
                        output.write_byte(b'\n');
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Process an element and its descendants.
    ///
    /// Visible elements emit a start tag, namespace declarations, attributes,
    /// child content, and an end tag. Invisible elements do not emit their own
    /// tag, but their children must still be visited because a document subset
    /// may select descendants without selecting the ancestor.
    fn process_element<W: C14nSink>(
        &mut self,
        id: NodeId,
        output: &mut W,
        inscope_ns: &mut BTreeMap<String, String>,
        inherited_ns: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let visible = self.is_visible(id);

        if visible {
            // In-scope namespaces are already applied to `inscope_ns` by the
            // caller (including this element's own declarations), matching the
            // previous `collect_inscope_namespaces` walk-up semantics.

            // If the node set has namespace node visibility filtering,
            // restrict in-scope namespaces to only those whose namespace
            // node is in the node-set (per C14N spec section 2.3).
            let has_ns_filter = self.node_set.is_some_and(|ns| ns.has_ns_visible());
            let visible_ns: BTreeMap<String, String> =
                if let Some(ns) = self.node_set.filter(|ns| ns.has_ns_visible()) {
                    let eid = id.index();
                    inscope_ns
                        .iter()
                        .filter(|(prefix, _)| ns.is_ns_visible(eid, prefix))
                        .map(|(p, u)| (p.clone(), u.clone()))
                        .collect()
                } else {
                    BTreeMap::new()
                };

            // Determine which namespace declarations to output:
            // Output a namespace declaration if:
            // 1. It's not the xml namespace (never output xmlns:xml=...)
            // 2. It's new or different from what was inherited
            let mut ns_decls: Vec<NsDecl> = Vec::new();
            // Entries considered: the ns-filtered visible set when namespace
            // node filtering is active, otherwise the full in-scope map.
            let ns_source: &BTreeMap<String, String> = if has_ns_filter {
                &visible_ns
            } else {
                inscope_ns
            };
            for (prefix, uri) in ns_source {
                // Skip xml namespace
                if prefix == "xml" {
                    continue;
                }
                // Only output if different from inherited
                let inherited_val = inherited_ns.get(prefix);
                if inherited_val != Some(uri) {
                    // C14N spec step 3e: if the prefix is not in the
                    // inherited/rendered set and the URI is empty,
                    // do nothing (don't output xmlns="" when no ancestor
                    // had a default namespace to undeclare).
                    if uri.is_empty() && inherited_val.is_none() {
                        continue;
                    }
                    ns_decls.push(NsDecl {
                        prefix: prefix.clone(),
                        uri: uri.clone(),
                    });
                }
            }

            // C14N spec: if the nearest visible ancestor had a non-empty
            // default namespace but this element's default namespace node
            // is NOT in the node set, output xmlns="" to undeclare it.
            if has_ns_filter {
                if let Some(inherited_default) = inherited_ns.get("") {
                    if !inherited_default.is_empty() && !visible_ns.contains_key("") {
                        ns_decls.push(NsDecl {
                            prefix: String::new(),
                            uri: String::new(),
                        });
                    }
                }
            }

            ns_decls.sort();

            // Collect attributes (non-namespace)
            // Skip if the node set excludes attribute nodes entirely.
            let attrs_excluded = self.node_set.is_some_and(|ns| ns.excludes_attrs());
            let mut attrs: Vec<Attr> = Vec::new();
            if !attrs_excluded {
                let elem = element_of(self.doc, id)?;
                for attr in &elem.attributes {
                    // Borrow from the document borrow (`'a`), not by cloning
                    // the arena `Cow`s: for an owned document (`into_static`)
                    // a `Cow::clone` deep-copies every string.
                    attrs.push(Attr {
                        ns_uri: Cow::Borrowed(attr.name.namespace_uri.as_deref().unwrap_or("")),
                        prefix: find_attr_prefix(attr),
                        local_name: Cow::Borrowed(attr.name.local_name.as_ref()),
                        value: Cow::Borrowed(attr.value.as_ref()),
                    });
                }
            } // end if !attrs_excluded
            attrs.sort();

            // Also check for xml:* attributes that need to be inherited.
            // Per C14N 1.0 spec (and libxml2): xml:* inheritance only happens
            // when the element is visible but its immediate parent is NOT
            // visible in the node set. If the parent IS visible, it will
            // output its own xml:* attrs, so no inheritance is needed.
            // Skip when attribute nodes are excluded from the node set.
            if self.node_set.is_some() && !attrs_excluded {
                let parent_not_visible = self
                    .doc
                    .parent(id)
                    .is_none_or(|p| self.doc.element(p).is_none() || !self.is_visible(p));
                if parent_not_visible {
                    let extra = self.collect_inherited_xml_attrs(id, &attrs);
                    attrs.extend(extra);

                    // C14N 1.1: absolutize xml:base for elements whose parent
                    // is not in the node set.
                    if self.c14n11_mode {
                        let abs_base = compute_absolute_base_uri(self.doc, id);
                        let xml_ns = "http://www.w3.org/XML/1998/namespace";
                        if let Some(attr) = attrs.iter_mut().find(|a| {
                            a.ns_uri.as_ref() == xml_ns && a.local_name.as_ref() == "base"
                        }) {
                            // Replace the value with the absolute base URI
                            if !abs_base.is_empty() {
                                attr.value = Cow::Owned(abs_base);
                            }
                        } else if !abs_base.is_empty() {
                            // Synthesize xml:base if there are ancestor base URIs
                            // that would change the effective base
                            attrs.push(Attr {
                                ns_uri: Cow::Borrowed(xml_ns),
                                prefix: Some(Cow::Borrowed("xml")),
                                local_name: Cow::Borrowed("base"),
                                value: Cow::Owned(abs_base),
                            });
                        }
                    }
                }
            }
            // Re-sort after possible additions
            attrs.sort();

            // Output: <name ns-decls attrs>. The qualified name is written
            // straight from the arena (no per-element String); ns decls and
            // attributes stream through their zero-allocation write_to forms.
            output.write_byte(b'<');
            {
                let elem = element_of(self.doc, id)?;
                if let Some(prefix) = &elem.name.prefix {
                    output.write(prefix.as_bytes());
                    output.write_byte(b':');
                }
                output.write(elem.name.local_name.as_bytes());
            }
            for ns_decl in &ns_decls {
                ns_decl.write_to(output);
            }
            for attr in &attrs {
                attr.write_to(output);
            }
            output.write_byte(b'>');

            // Process children with updated namespace context.
            // Per C14N spec (section 2.3): the "nearest ancestor element in
            // the node-set" check for namespace output means children should
            // only see namespace declarations that this element has in its
            // namespace node-set. When ns filtering is active, child_ns is
            // set to this element's visible_ns (not accumulated from ancestors).
            let child_ns = if has_ns_filter {
                // With namespace node filtering: children see only this
                // element's visible namespace nodes. This ensures that when
                // a child has a namespace node in its set that the parent
                // didn't, it correctly outputs a new declaration.
                let mut cn = BTreeMap::new();
                for (prefix, uri) in &visible_ns {
                    if prefix != "xml" {
                        cn.insert(prefix.clone(), uri.clone());
                    }
                }
                cn
            } else {
                // Without namespace filtering, children see the bindings
                // already rendered by visible ancestors overlaid with the
                // current in-scope map. The overlay matters when a prefixed
                // undeclaration (`xmlns:p=""`) removed `p` from the in-scope
                // map: nothing is emitted for the undeclaration, so the
                // rendered binding stays in force and a descendant that
                // restores `p` to the same URI must not re-emit it. Starting
                // from `inscope_ns` alone would forget that rendered state
                // and change the canonical bytes.
                let mut cn = inherited_ns.clone();
                for (prefix, uri) in inscope_ns.iter() {
                    if prefix != "xml" {
                        cn.insert(prefix.clone(), uri.clone());
                    }
                }
                cn
            };

            for child in self.doc.children_iter(id) {
                self.process_node(child, output, inscope_ns, &child_ns)?;
            }

            // Close tag (name written again from the arena; no String kept)
            output.write(b"</");
            {
                let elem = element_of(self.doc, id)?;
                if let Some(prefix) = &elem.name.prefix {
                    output.write(prefix.as_bytes());
                    output.write_byte(b':');
                }
                output.write(elem.name.local_name.as_bytes());
            }
            output.write_byte(b'>');
        } else {
            // Element not visible, but per C14N 1.0 spec (section 2.3):
            // "If the element is not in the node-set, then the result is
            // obtained by processing the namespace axis, then the attribute
            // axis, then the child nodes of the element that are in the
            // node-set."
            //
            // When namespace node filtering is active, visible namespace
            // nodes on invisible elements are output as text (not attached
            // to an element tag). This produces the ` xmlns:prefix="URI"`
            // text that appears "floating" in the canonical form.
            let has_ns_filter = self.node_set.is_some_and(|ns| ns.has_ns_visible());
            if has_ns_filter {
                let eid = id.index();
                // has_ns_filter guarantees this is Some; resolve it without a
                // panic-inducing unwrap so a corrupted arena errors instead.
                let Some(ns) = self.node_set else {
                    return Err(Error::Canonicalization(
                        "node set disappeared during canonicalization".into(),
                    ));
                };

                // This element's in-scope namespaces are already applied in
                // `inscope_ns`; filter by ns_visible.
                let visible_ns: BTreeMap<String, String> = inscope_ns
                    .iter()
                    .filter(|(prefix, _)| ns.is_ns_visible(eid, prefix))
                    .map(|(p, u)| (p.clone(), u.clone()))
                    .collect();

                // Output namespace declarations for visible ns nodes
                // that differ from what was inherited (nearest visible ancestor).
                let mut ns_decls: Vec<NsDecl> = Vec::new();
                for (prefix, uri) in &visible_ns {
                    if prefix == "xml" {
                        continue;
                    }
                    let inherited_val = inherited_ns.get(prefix);
                    if inherited_val != Some(uri) {
                        // C14N spec step 3e: skip empty URI when not
                        // previously rendered
                        if uri.is_empty() && inherited_val.is_none() {
                            continue;
                        }
                        ns_decls.push(NsDecl {
                            prefix: prefix.clone(),
                            uri: uri.clone(),
                        });
                    }
                }
                ns_decls.sort();
                for ns_decl in &ns_decls {
                    output.write(ns_decl.render().as_bytes());
                }
            }

            // Children inherit the SAME inherited_ns (not the invisible
            // element's visible_ns). Per C14N spec, the "nearest ancestor
            // element in the node-set" check is based on visible ancestors
            // only. Invisible element ns output does not affect what
            // visible descendants render.
            for child in self.doc.children_iter(id) {
                self.process_node(child, output, inscope_ns, inherited_ns)?;
            }
        }
        Ok(())
    }

    /// For document-subset C14N 1.0: collect xml:* attributes inherited from
    /// ancestors. Called only when the element's immediate parent is NOT
    /// visible. Per the spec and libxml2, we walk ALL ancestors (regardless
    /// of visibility) collecting xml:* attrs, then remove any already
    /// present on the element's own attribute axis. Nearest ancestor wins.
    fn collect_inherited_xml_attrs(
        &self,
        id: NodeId,
        existing_attrs: &[Attr<'a>],
    ) -> Vec<Attr<'a>> {
        let xml_ns = "http://www.w3.org/XML/1998/namespace";
        // Borrowed-key sets: logarithmic membership without copying names.
        // A `Vec::contains` scan would be quadratic in the number of distinct
        // ancestor `xml:*` attributes, which untrusted input controls.
        let existing_xml: BTreeSet<&str> = existing_attrs
            .iter()
            .filter(|a| a.ns_uri.as_ref() == xml_ns)
            .map(|a| a.local_name.as_ref())
            .collect();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut result: Vec<Attr> = Vec::new();

        let mut current = self.doc.parent(id);
        while let Some(ancestor) = current {
            if let Some(elem) = self.doc.element(ancestor) {
                for attr in &elem.attributes {
                    if attr.name.namespace_uri.as_deref() == Some(xml_ns) {
                        let name = &*attr.name.local_name;
                        if self.c14n11_mode && !matches!(name, "lang" | "space" | "base") {
                            continue;
                        }
                        // Nearest ancestor value wins (first occurrence)
                        if seen.insert(name) {
                            let already_present = existing_xml.contains(name);
                            if !already_present {
                                result.push(Attr {
                                    ns_uri: Cow::Borrowed(xml_ns),
                                    prefix: Some(Cow::Borrowed("xml")),
                                    local_name: Cow::Borrowed(attr.name.local_name.as_ref()),
                                    value: Cow::Borrowed(attr.value.as_ref()),
                                });
                            }
                        }
                    }
                }
            }
            current = self.doc.parent(ancestor);
        }
        result
    }
}

/// Check if any preceding sibling is an element.
fn has_preceding_element(doc: &Document<'_>, id: NodeId) -> bool {
    let mut sib = doc.previous_sibling(id);
    while let Some(s) = sib {
        if doc.element(s).is_some() {
            return true;
        }
        sib = doc.previous_sibling(s);
    }
    false
}

/// Check if any following sibling is an element.
fn has_following_element(doc: &Document<'_>, id: NodeId) -> bool {
    let mut sib = doc.next_sibling(id);
    while let Some(s) = sib {
        if doc.element(s).is_some() {
            return true;
        }
        sib = doc.next_sibling(s);
    }
    false
}

/// Resolve an element node from the arena, mapping a missing entry to a
/// canonicalization error instead of panicking mid-serialization.
///
/// Element node IDs always resolve while a document is alive; this guard
/// exists so an inconsistent arena can never abort the process inside a
/// security-critical serialization path.
fn element_of<'a, 'doc>(
    doc: &'a Document<'doc>,
    id: NodeId,
) -> Result<&'a uppsala::Element<'doc>, Error> {
    doc.element(id)
        .ok_or_else(|| Error::Canonicalization(format!("node {id:?} is not an element")))
}

/// Apply one element's namespace declarations to the incremental in-scope
/// map, returning an undo log for [`restore_namespaces`].
///
/// Undeclaration semantics match the previous walk-up collector: `xmlns=""`
/// (empty prefix, empty URI) is kept as an empty-string entry so C14N can
/// emit `xmlns=""` when the inherited default was non-empty, while an empty
/// URI on a prefixed declaration removes that prefix.
fn apply_inscope_namespaces(
    doc: &Document<'_>,
    id: NodeId,
    inscope_ns: &mut BTreeMap<String, String>,
) -> Vec<(String, Option<String>)> {
    let mut changes = Vec::new();
    if let Some(elem) = doc.element(id) {
        for (prefix, uri) in &elem.namespace_declarations {
            let previous = if uri.is_empty() && prefix.is_empty() {
                inscope_ns.insert(String::new(), String::new())
            } else if uri.is_empty() {
                inscope_ns.remove(prefix.as_ref())
            } else {
                inscope_ns.insert(prefix.to_string(), uri.to_string())
            };
            changes.push((prefix.to_string(), previous));
        }
    }
    changes
}

/// Restore namespace bindings from an undo log in reverse mutation order.
fn restore_namespaces(
    namespaces: &mut BTreeMap<String, String>,
    changes: Vec<(String, Option<String>)>,
) {
    for (prefix, previous) in changes.into_iter().rev() {
        if let Some(uri) = previous {
            namespaces.insert(prefix, uri);
        } else {
            namespaces.remove(&prefix);
        }
    }
}

/// Find the prefix for an attribute's namespace: the `xml` pseudo-prefix for
/// XML-namespace attributes, the attribute's own non-empty prefix when
/// namespaced, and `None` for unqualified attributes or an empty prefix
/// (matching the previous qualified-name construction rules exactly).
fn find_attr_prefix<'a>(attr: &'a uppsala::Attribute<'_>) -> Option<Cow<'a, str>> {
    if attr.name.namespace_uri.is_some() {
        if attr.name.namespace_uri.as_deref() == Some("http://www.w3.org/XML/1998/namespace") {
            return Some(Cow::Borrowed("xml"));
        }
        // `Attr::write_to` renders every `Some(prefix)` as `prefix:`, so a
        // namespaced attribute whose arena prefix is the empty string must
        // map to `None` or it would serialize as the invalid name `:local`.
        // Borrowed from the attribute, never cloned out of the arena `Cow`.
        return attr
            .name
            .prefix
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(Cow::Borrowed);
    }
    None
}

/// Compute the absolute base URI for an element by walking up ancestors
/// and resolving xml:base attributes according to RFC 3986.
///
/// Used by C14N 1.1 for document-subset canonicalization when an element's
/// parent is not in the node set.
fn compute_absolute_base_uri(doc: &Document<'_>, id: NodeId) -> String {
    let xml_ns = "http://www.w3.org/XML/1998/namespace";

    // Collect xml:base values from the element up to the root.
    // Order: element first, then parent, grandparent, etc.
    let mut base_chain: Vec<String> = Vec::new();
    let mut current = Some(id);
    while let Some(n) = current {
        if let Some(elem) = doc.element(n) {
            for attr in &elem.attributes {
                if attr.name.namespace_uri.as_deref() == Some(xml_ns)
                    && &*attr.name.local_name == "base"
                {
                    base_chain.push(attr.value.to_string());
                    break;
                }
            }
        }
        current = doc.parent(n);
    }

    if base_chain.is_empty() {
        return String::new();
    }

    // Resolve from root to element: the last item is closest to root.
    // Start with the most distant ancestor's base and resolve each
    // descendant's base against it.
    base_chain.reverse(); // now root-first order
    let mut absolute = String::new();
    for base_val in &base_chain {
        if absolute.is_empty() {
            absolute = base_val.clone();
        } else {
            absolute = resolve_uri_reference(&absolute, base_val);
        }
    }

    absolute
}

/// Simple RFC 3986 URI reference resolution.
///
/// Resolves `reference` against `base_uri`.
fn resolve_uri_reference(base: &str, reference: &str) -> String {
    // If reference has a scheme, it's absolute -- use as-is
    if reference.contains("://") {
        return reference.to_owned();
    }

    // Parse base URI components
    let (scheme, authority, base_path) = parse_uri_components(base);

    if reference.starts_with('/') {
        // Absolute path reference: keep scheme + authority, replace path
        format!("{scheme}{authority}{reference}")
    } else if reference.is_empty() {
        base.to_owned()
    } else {
        // Relative path: merge with base path
        let merged = if authority.is_empty() && base_path.is_empty() {
            format!("/{reference}")
        } else {
            // Remove everything after the last '/' in base path
            let last_slash = base_path.rfind('/').map_or(0, |i| i + 1);
            format!("{}{}", &base_path[..last_slash], reference)
        };
        format!("{scheme}{authority}{merged}")
    }
}

/// Parse a URI into (scheme_with_colon, authority_with_slashes, path).
/// E.g. "http://example.org/path/" -> ("http:", "//example.org", "/path/")
fn parse_uri_components(uri: &str) -> (String, String, String) {
    // Find scheme
    let (scheme, rest) = if let Some(pos) = uri.find("://") {
        (uri[..pos + 1].to_owned(), &uri[pos + 1..])
    } else {
        (String::new(), uri)
    };

    // Find authority
    let (authority, path) = if let Some(stripped) = rest.strip_prefix("//") {
        // Authority is //host[:port] up to next '/'
        if let Some(slash_pos) = stripped.find('/') {
            (
                rest[..slash_pos + 2].to_owned(),
                rest[slash_pos + 2..].to_owned(),
            )
        } else {
            (rest.to_owned(), String::new())
        }
    } else {
        (String::new(), rest.to_owned())
    };

    (scheme, authority, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_undeclaration_then_rebinding_does_not_re_emit_declaration() {
        // `p` is rendered on <a>, undeclared on <b> (nothing is emitted for a
        // prefixed undeclaration in C14N 1.0), and restored to the same URI on
        // <c>. The rendered binding is still in force at <c>, so no
        // declaration may be emitted there; re-emitting it would change the
        // canonical bytes and therefore every digest over such content.
        //
        // Namespaces in XML 1.0 forbids `xmlns:p=""` at parse time (enforced by
        // uppsala >= 0.12.2), so construct the programmatic DOM directly to
        // keep testing the canonicalizer's handling of empty prefixed bindings.
        let build_doc = |c_uri: &'static str| {
            let mut doc = Document::new();
            let a = doc.create_element(uppsala::QName::local("a"));
            doc.element_mut(a)
                .unwrap()
                .namespace_declarations
                .push((Cow::Borrowed("p"), Cow::Borrowed("urn:x")));
            let b = doc.create_element(uppsala::QName::local("b"));
            doc.element_mut(b)
                .unwrap()
                .namespace_declarations
                .push((Cow::Borrowed("p"), Cow::Borrowed("")));
            let c = doc.create_element(uppsala::QName::local("c"));
            doc.element_mut(c)
                .unwrap()
                .namespace_declarations
                .push((Cow::Borrowed("p"), Cow::Borrowed(c_uri)));
            doc.append_child(b, c);
            doc.append_child(a, b);
            let root = doc.root();
            doc.append_child(root, a);
            doc
        };

        let doc = build_doc("urn:x");
        let out = canonicalize(&doc, false, None).expect("canonicalize");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<a xmlns:p="urn:x"><b><c></c></b></a>"#
        );

        // Rebinding to a different URI after the undeclaration is a real
        // change and must still be emitted.
        let doc = build_doc("urn:y");
        let out = canonicalize(&doc, false, None).expect("canonicalize");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<a xmlns:p="urn:x"><b><c xmlns:p="urn:y"></c></b></a>"#
        );
    }

    #[test]
    fn prefixed_undeclaration_is_rejected_before_canonicalization() {
        // Namespaces in XML 1.0 §3 forbids an empty value in a prefixed
        // namespace declaration. uppsala rejects it, so C14N never sees
        // `xmlns:p=""`.
        let xml = r#"<a xmlns:p="urn:x"><b xmlns:p=""><c xmlns:p="urn:x"/></b></a>"#;
        assert!(uppsala::parse(xml).is_err());
    }

    #[test]
    fn find_attr_prefix_maps_empty_prefix_to_none() {
        let attr = |uri: Option<&'static str>, prefix: Option<&'static str>| uppsala::Attribute {
            name: uppsala::QName {
                namespace_uri: uri.map(Cow::Borrowed),
                prefix: prefix.map(Cow::Borrowed),
                local_name: Cow::Borrowed("local"),
            },
            value: Cow::Borrowed("v"),
        };

        assert_eq!(find_attr_prefix(&attr(None, None)), None);
        assert_eq!(
            find_attr_prefix(&attr(Some("urn:x"), Some("p"))).as_deref(),
            Some("p")
        );
        assert_eq!(
            find_attr_prefix(&attr(Some("http://www.w3.org/XML/1998/namespace"), None)).as_deref(),
            Some("xml")
        );
        // Namespaced but unprefixed: must not render as `:local`.
        assert_eq!(find_attr_prefix(&attr(Some("urn:x"), Some(""))), None);
        assert_eq!(find_attr_prefix(&attr(Some("urn:x"), None)), None);
        let rendered = crate::render::Attr {
            ns_uri: Cow::Borrowed("urn:x"),
            prefix: find_attr_prefix(&attr(Some("urn:x"), Some(""))),
            local_name: Cow::Borrowed("local"),
            value: Cow::Borrowed("v"),
        }
        .render();
        assert_eq!(rendered, " local=\"v\"");
    }

    #[test]
    fn literal_whitespace_in_attributes_and_cdata_line_ends_are_normalized() {
        // XML 1.0 §3.3.3 reads a literal tab, line feed, or carriage return in an
        // attribute value as a space, and a character reference as its
        // character. §2.11 reads CRLF and a lone CR as a line feed.
        for (xml, expected) in [
            ("<a x=\"p\tq\"/>", "<a x=\"p q\"></a>"),
            ("<a x=\"p\r\nq\"/>", "<a x=\"p q\"></a>"),
            ("<a x=\"p&#x9;q\"/>", "<a x=\"p&#x9;q\"></a>"),
            ("<a><![CDATA[p\r\nq]]></a>", "<a>p\nq</a>"),
            ("<a><![CDATA[p\rq]]></a>", "<a>p\nq</a>"),
        ] {
            let doc = uppsala::parse(xml).unwrap();
            let result = canonicalize(&doc, false, None).unwrap();
            assert_eq!(String::from_utf8(result).unwrap(), expected, "{xml:?}");
        }
    }

    #[test]
    fn test_simple_c14n() {
        let xml = r#"<root><a b="1" a="2"/></root>"#;
        let doc = uppsala::parse(xml).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        // Attributes should be sorted by local name (no namespace)
        assert_eq!(output, r#"<root><a a="2" b="1"></a></root>"#);
    }

    #[test]
    fn test_namespace_rendering() {
        let xml = r#"<root xmlns:a="http://a" xmlns:b="http://b"><a:child/></root>"#;
        let doc = uppsala::parse(xml).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        assert!(output.contains("xmlns:a=\"http://a\""));
        assert!(output.contains("xmlns:b=\"http://b\""));
    }

    #[test]
    fn test_text_escaping() {
        let xml = r#"<root>a &amp; b &lt; c</root>"#;
        let doc = uppsala::parse(xml).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        assert_eq!(output, "<root>a &amp; b &lt; c</root>");
    }

    // --- W3C C14N 1.0 Spec Examples ---
    // From: https://www.w3.org/TR/2001/REC-xml-c14n-20010315#Examples

    #[test]
    fn test_w3c_example_3_1_without_comments() {
        // Example 3.1: PIs, Comments, and Outside of Document Element
        // The XML declaration and DTD are not reproduced.
        // Comments are stripped in the without-comments variant.
        // PIs are normalized (trailing spaces removed from PI without data).
        // Note: The DTD "<!DOCTYPE doc SYSTEM "doc.dtd">" is ignored by the parser.
        let input = "<?xml version=\"1.0\"?>\n\n\
            <?xml-stylesheet   href=\"doc.xsl\" type=\"text/xsl\"   ?>\n\n\
            <doc>Hello, world!<!-- Comment 1 --></doc>\n\n\
            <?pi-without-data     ?>\n\n\
            <!-- Comment 2 -->\n\n\
            <!-- Comment 3 -->";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        // Expected: PI normalized, doc element, PI without data normalized, no comments
        let expected = "<?xml-stylesheet href=\"doc.xsl\" type=\"text/xsl\"   ?>\n\
            <doc>Hello, world!</doc>\n\
            <?pi-without-data?>";
        assert_eq!(output, expected);
    }

    #[test]
    fn test_w3c_example_3_1_with_comments() {
        // Example 3.1 with comments preserved.
        let input = "<?xml version=\"1.0\"?>\n\n\
            <?xml-stylesheet   href=\"doc.xsl\" type=\"text/xsl\"   ?>\n\n\
            <doc>Hello, world!<!-- Comment 1 --></doc>\n\n\
            <?pi-without-data     ?>\n\n\
            <!-- Comment 2 -->\n\n\
            <!-- Comment 3 -->";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, true, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        let expected = "<?xml-stylesheet href=\"doc.xsl\" type=\"text/xsl\"   ?>\n\
            <doc>Hello, world!<!-- Comment 1 --></doc>\n\
            <?pi-without-data?>\n\
            <!-- Comment 2 -->\n\
            <!-- Comment 3 -->";
        assert_eq!(output, expected);
    }

    #[test]
    fn test_w3c_example_3_2_whitespace_in_content() {
        // Example 3.2: Whitespace in Document Content
        // Whitespace within elements is preserved as-is.
        let input = "<doc>\n\
            \x20\x20\x20<clean>   </clean>\n\
            \x20\x20\x20<dirty>   A   B   </dirty>\n\
            \x20\x20\x20<mixed>\n\
            \x20\x20\x20\x20\x20\x20A\n\
            \x20\x20\x20\x20\x20\x20<clean>   </clean>\n\
            \x20\x20\x20\x20\x20\x20B\n\
            \x20\x20\x20\x20\x20\x20<dirty>   A   B   </dirty>\n\
            \x20\x20\x20\x20\x20\x20C\n\
            \x20\x20\x20</mixed>\n\
            </doc>";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        // Output should be identical to input (whitespace is preserved in C14N)
        assert_eq!(output, input);
    }

    #[test]
    fn test_w3c_example_3_4_character_modifications() {
        // Example 3.4: Character Modifications and Character References
        // - Character references are replaced with the actual characters
        // - CDATA sections are replaced with their content (with escaping)
        // - Attribute values are normalized per XML spec
        // Note: DTD-driven attribute normalization (NMTOKENS) is NOT supported
        // by our parser, so normNames differs from the spec output.
        //
        // Modified test (same as Go library) - skip DTD-dependent normalizations.
        let input = "<doc>\n\
            \x20\x20\x20<text>First line&#x0d;&#10;Second line</text>\n\
            \x20\x20\x20<value>&#x32;</value>\n\
            \x20\x20\x20<compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n\
            \x20\x20\x20<compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n\
            \x20\x20\x20<norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n\
            \x20\x20\x20<normNames attr='   A   &#x20;&#13;&#xa;&#9;   B   '/>\n\
            </doc>";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        // Expected output per W3C spec, modified for no-DTD:
        // - &#x0d; -> &#xD; (CR in text)
        // - &#10; -> actual newline
        // - &#x32; -> "2"
        // - CDATA replaced with escaped text
        // - Attribute values use double quotes, entities escaped
        // - normNames NOT NMTOKENS-normalized (no DTD support)
        let expected = "<doc>\n\
            \x20\x20\x20<text>First line&#xD;\n\
            Second line</text>\n\
            \x20\x20\x20<value>2</value>\n\
            \x20\x20\x20<compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n\
            \x20\x20\x20<compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n\
            \x20\x20\x20<norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n\
            \x20\x20\x20<normNames attr=\"   A    &#xD;&#xA;&#x9;   B   \"></normNames>\n\
            </doc>";
        assert_eq!(output, expected);
    }

    #[test]
    fn test_w3c_example_3_6_utf8_encoding() {
        // Example 3.6: UTF-8 Encoding
        // The copyright character (©, U+00A9) encoded as ISO-8859-1 in the
        // XML declaration. C14N output is UTF-8 without XML declaration.
        // Note: Our parser handles UTF-8 input. The copyright sign is U+00A9
        // which is 0xC2 0xA9 in UTF-8.
        let input = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<doc>\u{00A9}</doc>";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        assert_eq!(output, "<doc>\u{00A9}</doc>");
    }

    #[test]
    fn test_comment_stripping() {
        // Multiple adjacent comments should all be stripped in without-comments mode.
        // Ported from Go signedxml GitHub Issue #50.
        let input = "<a><!-- comment0 --><!-- comment1 --><!-- comment2 --></a>";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, false, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        assert_eq!(output, "<a></a>");
    }

    #[test]
    fn test_comment_preservation() {
        // Multiple adjacent comments should all be preserved in with-comments mode.
        let input = "<a><!-- comment0 --><!-- comment1 --><!-- comment2 --></a>";
        let doc = uppsala::parse(input).unwrap();
        let result = canonicalize(&doc, true, None).unwrap();
        let output = String::from_utf8(result).unwrap();
        assert_eq!(
            output,
            "<a><!-- comment0 --><!-- comment1 --><!-- comment2 --></a>"
        );
    }

    /// A large omitted attribute set is inherited once, with nearer overrides preserved.
    #[test]
    fn subset_inherits_many_xml_attributes() {
        use std::fmt::Write;
        let mut xml = String::from("<r");
        let mut expected = String::from("<c");
        for i in 0..2000 {
            write!(xml, " xml:a{i:04}='root'").unwrap();
            let value = match i {
                0 => "child",
                1 => "parent",
                _ => "root",
            };
            write!(expected, " xml:a{i:04}=\"{value}\"").unwrap();
        }
        xml.push_str("><p xml:a0001='parent'><c xml:a0000='child'/></p></r>");
        expected.push_str("></c>");
        let doc = uppsala::parse(&xml).unwrap();
        let parent = doc.first_child(doc.document_element().unwrap()).unwrap();
        let subset = NodeSet::tree_without_comments(doc.first_child(parent).unwrap(), &doc);
        assert_eq!(
            canonicalize(&doc, false, Some(&subset)).unwrap(),
            expected.as_bytes()
        );
    }

    #[test]
    fn c14n11_subset_inherits_only_defined_xml_attributes() {
        let doc = uppsala::parse(
            r#"<r xml:id="R" xml:foo="x" xml:lang="en" xml:space="preserve"><c><d xml:id="D"/></c></r>"#,
        )
        .unwrap();
        let c = doc.first_child(doc.document_element().unwrap()).unwrap();
        let subset = NodeSet::tree_with_comments(c, &doc);
        for with_comments in [false, true] {
            let bytes =
                crate::inclusive11::canonicalize(&doc, with_comments, Some(&subset)).unwrap();
            assert_eq!(
                String::from_utf8(bytes).unwrap(),
                r#"<c xml:lang="en" xml:space="preserve"><d xml:id="D"></d></c>"#
            );
        }
    }

    #[test]
    fn c14n10_subset_inherits_ancestor_xml_id() {
        // C14N 1.0 (unlike C14N 1.1) must inherit `xml:id` from omitted ancestors.
        let doc = uppsala::parse(r#"<r xml:id="R"><c/></r>"#).unwrap();
        let root = doc.document_element().unwrap();
        let c = doc.first_child(root).unwrap();
        let subset = NodeSet::tree_without_comments(c, &doc);
        let fast = String::from_utf8(canonicalize(&doc, false, Some(&subset)).unwrap()).unwrap();
        assert_eq!(fast, r#"<c xml:id="R"></c>"#);

        // Verify parity with the generic C14nContext path.
        let mut slow_buf = Vec::new();
        let mut ctx = C14nContext {
            doc: &doc,
            with_comments: false,
            node_set: Some(&subset),
            c14n11_mode: false,
        };
        let mut inscope = BTreeMap::new();
        ctx.process_node(doc.root(), &mut slow_buf, &mut inscope, &BTreeMap::new())
            .unwrap();
        assert_eq!(fast, String::from_utf8(slow_buf).unwrap());

        // Nearest ancestor wins, and element's own xml:id overrides ancestors.
        let doc2 = uppsala::parse(r#"<r xml:id="R"><p xml:id="P"><c/></p></r>"#).unwrap();
        let p = doc2.first_child(doc2.document_element().unwrap()).unwrap();
        let c2 = doc2.first_child(p).unwrap();
        let subset2 = NodeSet::tree_without_comments(c2, &doc2);
        assert_eq!(
            String::from_utf8(canonicalize(&doc2, false, Some(&subset2)).unwrap()).unwrap(),
            r#"<c xml:id="P"></c>"#
        );

        let doc3 = uppsala::parse(r#"<r xml:id="R"><c xml:id="C"/></r>"#).unwrap();
        let c3 = doc3.first_child(doc3.document_element().unwrap()).unwrap();
        let subset3 = NodeSet::tree_without_comments(c3, &doc3);
        assert_eq!(
            String::from_utf8(canonicalize(&doc3, false, Some(&subset3)).unwrap()).unwrap(),
            r#"<c xml:id="C"></c>"#
        );
    }

    #[test]
    fn inclusive_many_distinct_sibling_prefixes_beyond_64_slots() {
        // Adversarial-scale smoke test: 1,500 sibling elements each declaring a
        // unique prefix (exercising hash index promotion and sparse high-slot
        // pending tracking beyond 64 slots).
        let n = 1500;
        let mut xml = String::with_capacity(n * 36 + 16);
        xml.push_str("<r>");
        for i in 0..n {
            use std::fmt::Write;
            let _ = write!(xml, r#"<p{i}:e xmlns:p{i}="urn:ns:{i}"/>"#);
        }
        xml.push_str("</r>");

        let doc = uppsala::parse(&xml).unwrap();
        let fast = String::from_utf8(canonicalize(&doc, false, None).unwrap()).unwrap();

        let mut expected = String::with_capacity(n * 44 + 16);
        expected.push_str("<r>");
        for i in 0..n {
            use std::fmt::Write;
            let _ = write!(expected, r#"<p{i}:e xmlns:p{i}="urn:ns:{i}"></p{i}:e>"#);
        }
        expected.push_str("</r>");
        assert_eq!(fast, expected);
    }
}
