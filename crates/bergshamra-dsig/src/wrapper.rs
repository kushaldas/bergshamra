#![forbid(unsafe_code)]

//! Build and parse `<_bwrap><ds:Signature>...</ds:Signature></_bwrap>` DOM
//! fragments without sending wide root start tags through uppsala's quadratic
//! duplicate-attribute check (ADR-0015).
//!
//! Only the root namespace declarations whose prefixes are actually referenced
//! by the `<Signature>` fragment (plus any default namespace declaration) are
//! placed on `<_bwrap>` for `uppsala::parse`. All remaining validated root
//! namespace declarations (and any inherited `xml:*` attributes) are attached
//! programmatically to `<_bwrap>` in linear time afterwards, giving `<SignedInfo>`
//! C14N the exact same ancestor namespace/XML-attribute context as in the full
//! document.

use bergshamra_core::Error;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use uppsala::{Attribute, Document, QName};

/// Maximum number of inherited root namespace declarations placed on `<_bwrap>`
/// for `uppsala::parse`. Real `<Signature>` fragments inherit at most a handful
/// of prefixes (e.g. `ds`, `ec`, `dsig11`, default namespace); exceeding this
/// bound indicates an adversarial fragment referencing hundreds of root
/// prefixes.
pub(crate) const MAX_WRAPPER_PARSE_NS: usize = 256;

/// Nesting depth cap for the pre-parse prefix scan, matching `uppsala::parse`.
const MAX_WRAPPER_SCAN_DEPTH: usize = uppsala::parser::DEFAULT_MAX_DEPTH as usize;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

#[inline]
fn is_xml_char(c: char) -> bool {
    matches!(
        c,
        '\u{09}' | '\u{0A}' | '\u{0D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

#[inline]
fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Collect root namespace prefixes actually inherited by element or attribute
/// QNames inside `sig_xml` in a single O(|sig_xml|) markup scan.
///
/// Text nodes, comments (`<!--...-->`), CDATA sections (`<![CDATA[...]]>`),
/// processing instructions (`<?...?>`), attribute values, and prefixes locally
/// shadowed by `xmlns:p="..."` inside `sig_xml` are ignored so colon-separated
/// content outside QNames never consumes `MAX_WRAPPER_PARSE_NS`.
fn collect_inherited_qname_prefixes<'a>(
    sig_xml: &'a str,
    root_prefixes: &HashSet<&str>,
) -> HashSet<&'a str> {
    let mut referenced: HashSet<&'a str> = HashSet::new();
    let mut local_counts: HashMap<&'a str, usize> = HashMap::new();
    let mut scope_stack: Vec<Vec<&'a str>> = Vec::new();
    let mut tag_prefixes: Vec<&'a str> = Vec::new();

    let bytes = sig_xml.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(rel) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        pos += rel;
        let rest = &bytes[pos..];

        if rest.starts_with(b"<!--") {
            let Some(end) = find_subslice(&bytes[pos + 4..], b"-->") else {
                break;
            };
            pos += 4 + end + 3;
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            let Some(end) = find_subslice(&bytes[pos + 9..], b"]]>") else {
                break;
            };
            pos += 9 + end + 3;
            continue;
        }
        if rest.starts_with(b"<?") {
            let Some(end) = find_subslice(&bytes[pos + 2..], b"?>") else {
                break;
            };
            pos += 2 + end + 2;
            continue;
        }
        if rest.starts_with(b"</") {
            if let Some(frame) = scope_stack.pop() {
                for pfx in frame {
                    if let Some(count) = local_counts.get_mut(pfx) {
                        *count -= 1;
                        if *count == 0 {
                            local_counts.remove(pfx);
                        }
                    }
                }
            }
            let Some(end) = bytes[pos + 2..].iter().position(|&b| b == b'>') else {
                break;
            };
            pos += 2 + end + 1;
            continue;
        }
        if rest.starts_with(b"<!") {
            let Some(end) = bytes[pos + 2..].iter().position(|&b| b == b'>') else {
                break;
            };
            pos += 2 + end + 1;
            continue;
        }

        // Start tag: `<QName (S AttrName S? = S? AttrVal)* S? /?>`
        // `<_bwrap>` occupies depth 1, so stop scanning if nesting exceeds
        // `uppsala::parse`'s depth limit; `uppsala::parse` will reject it.
        if 1 + scope_stack.len() >= MAX_WRAPPER_SCAN_DEPTH {
            break;
        }
        pos += 1;
        let name_start = pos;
        while pos < bytes.len()
            && !is_xml_ws(bytes[pos])
            && !matches!(bytes[pos], b'/' | b'>' | b'<')
        {
            pos += 1;
        }
        tag_prefixes.clear();
        let elem_qname = &sig_xml[name_start..pos];
        if let Some((pfx, _)) = elem_qname.split_once(':') {
            if !pfx.is_empty() && pfx != "xml" && pfx != "xmlns" {
                tag_prefixes.push(pfx);
            }
        }

        let mut frame_decls: Vec<&'a str> = Vec::new();
        let mut self_closing = false;

        loop {
            while pos < bytes.len() && is_xml_ws(bytes[pos]) {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            match bytes[pos] {
                b'>' => {
                    pos += 1;
                    break;
                }
                b'/' => {
                    self_closing = true;
                    pos += 1;
                    if bytes.get(pos) == Some(&b'>') {
                        pos += 1;
                    }
                    break;
                }
                b'<' => break,
                _ => {}
            }

            let attr_start = pos;
            while pos < bytes.len()
                && !is_xml_ws(bytes[pos])
                && !matches!(bytes[pos], b'=' | b'/' | b'>' | b'<' | b'"' | b'\'')
            {
                pos += 1;
            }
            if attr_start == pos {
                // Unexpected delimiter inside malformed start tag; advance to
                // guarantee termination and let `uppsala::parse` reject it.
                pos += 1;
                continue;
            }

            let attr_qname = &sig_xml[attr_start..pos];
            if let Some((pfx, local)) = attr_qname.split_once(':') {
                if pfx == "xmlns" {
                    if !local.is_empty() {
                        frame_decls.push(local);
                    }
                } else if !pfx.is_empty() && pfx != "xml" {
                    tag_prefixes.push(pfx);
                }
            }

            while pos < bytes.len() && is_xml_ws(bytes[pos]) {
                pos += 1;
            }
            if bytes.get(pos) == Some(&b'=') {
                pos += 1;
                while pos < bytes.len() && is_xml_ws(bytes[pos]) {
                    pos += 1;
                }
                if let Some(&quote @ (b'"' | b'\'')) = bytes.get(pos) {
                    pos += 1;
                    let Some(rel_end) = bytes[pos..].iter().position(|&b| b == quote) else {
                        pos = bytes.len();
                        break;
                    };
                    pos += rel_end + 1;
                }
            }
        }

        // Local `xmlns:p="..."` bindings apply to the declaring element's own
        // name and attributes as well as its descendants.
        for &pfx in &frame_decls {
            *local_counts.entry(pfx).or_insert(0) += 1;
        }
        for &pfx in &tag_prefixes {
            if !local_counts.contains_key(pfx) && root_prefixes.contains(pfx) {
                referenced.insert(pfx);
            }
        }
        if self_closing {
            for pfx in frame_decls {
                if let Some(count) = local_counts.get_mut(pfx) {
                    *count -= 1;
                    if *count == 0 {
                        local_counts.remove(pfx);
                    }
                }
            }
        } else {
            scope_stack.push(frame_decls);
        }
    }

    referenced
}

/// Prepared `<_bwrap>` payload ready for `uppsala::parse` plus the remaining
/// root declarations to attach directly to `<_bwrap>` after parsing.
#[derive(Debug, Clone)]
pub(crate) struct PreparedWrapper {
    /// `<_bwrap ...>{sig_xml}</_bwrap>` carrying at most `MAX_WRAPPER_PARSE_NS`
    /// namespace declarations (only those referenced by `sig_xml` plus default ns).
    pub(crate) wrapped_xml: String,
    /// Remaining validated root namespace declarations attached programmatically
    /// to `<_bwrap>` after parsing so wide root tags are never reparsed.
    pub(crate) extra_ns_decls: Vec<(String, String)>,
}

/// Categorized failure when preparing or parsing a wrapped `<Signature>` fragment.
#[derive(Debug)]
pub(crate) enum WrapperError {
    /// A root namespace declaration is duplicate or violates XML Namespaces 1.0.
    InvalidRootNs(String),
    /// A root `xml:*` attribute name or value is invalid or duplicated.
    InvalidRootXmlAttr(String),
    /// `sig_xml` itself references more than `MAX_WRAPPER_PARSE_NS` inherited
    /// root prefixes.
    TooManyReferencedNs(String),
    /// `uppsala::parse` rejected the wrapped signature fragment.
    SigParse(String),
}

impl WrapperError {
    pub(crate) fn into_error(self) -> Error {
        match self {
            WrapperError::InvalidRootNs(msg) | WrapperError::SigParse(msg) => Error::XmlParse(msg),
            WrapperError::InvalidRootXmlAttr(msg) | WrapperError::TooManyReferencedNs(msg) => {
                Error::XmlStructure(msg)
            }
        }
    }
}

/// Validate `root_ns_decls` in O(N) time and partition them into:
/// - `inline_decls`: placed on `<_bwrap>` for `uppsala::parse` (at most `MAX_WRAPPER_PARSE_NS`)
/// - `extra_ns_decls`: attached directly to `<_bwrap>`'s DOM node after parsing.
pub(crate) fn prepare_wrapped_signature(
    sig_xml: &str,
    root_ns_decls: &[(String, String)],
) -> Result<PreparedWrapper, WrapperError> {
    let mut seen_prefixes: HashSet<&str> = HashSet::with_capacity(root_ns_decls.len());
    for (pfx, uri) in root_ns_decls {
        if !seen_prefixes.insert(pfx.as_str()) {
            return Err(WrapperError::InvalidRootNs(format!(
                "duplicate namespace declaration for prefix {pfx:?}"
            )));
        }
        if !uri.chars().all(is_xml_char) {
            return Err(WrapperError::InvalidRootNs(
                "invalid XML character in namespace URI".into(),
            ));
        }
        if pfx.is_empty() {
            if uri == XML_NS || uri == XMLNS_NS {
                return Err(WrapperError::InvalidRootNs(
                    "reserved namespace must not be declared as the default namespace".into(),
                ));
            }
        } else {
            if pfx == "xmlns" {
                return Err(WrapperError::InvalidRootNs(
                    "the prefix 'xmlns' must not be declared".into(),
                ));
            }
            if !bergshamra_xml::document::is_ncname(pfx) {
                return Err(WrapperError::InvalidRootNs(format!(
                    "invalid namespace prefix in root_ns_decls: {pfx}"
                )));
            }
            if pfx == "xml" && uri != XML_NS {
                return Err(WrapperError::InvalidRootNs(
                    "the prefix 'xml' must not be bound to any other namespace".into(),
                ));
            }
            if pfx != "xml" && uri == XML_NS {
                return Err(WrapperError::InvalidRootNs(
                    "the XML namespace must not be bound to another prefix".into(),
                ));
            }
            if uri == XMLNS_NS {
                return Err(WrapperError::InvalidRootNs(
                    "the xmlns namespace must not be declared".into(),
                ));
            }
            if uri.is_empty() {
                return Err(WrapperError::InvalidRootNs(format!(
                    "namespace prefix '{pfx}' must not be bound to an empty URI"
                )));
            }
        }
    }

    let referenced = collect_inherited_qname_prefixes(sig_xml, &seen_prefixes);

    let mut inline_count = 0usize;
    let mut extra_ns_decls = Vec::new();
    let mut wrapped_xml = String::with_capacity(sig_xml.len() + 256);
    wrapped_xml.push_str("<_bwrap");
    for (pfx, uri) in root_ns_decls {
        if pfx.is_empty() || referenced.contains(pfx.as_str()) {
            inline_count += 1;
            if inline_count > MAX_WRAPPER_PARSE_NS {
                return Err(WrapperError::TooManyReferencedNs(format!(
                    "signature fragment references more than {MAX_WRAPPER_PARSE_NS} inherited root namespace declarations"
                )));
            }
            wrapped_xml.push_str(" xmlns");
            if !pfx.is_empty() {
                wrapped_xml.push(':');
                wrapped_xml.push_str(pfx);
            }
            wrapped_xml.push_str("=\"");
            wrapped_xml.push_str(&bergshamra_c14n::escape::escape_attr(uri));
            wrapped_xml.push('"');
        } else {
            extra_ns_decls.push((pfx.clone(), uri.clone()));
        }
    }
    wrapped_xml.push('>');
    wrapped_xml.push_str(sig_xml);
    wrapped_xml.push_str("</_bwrap>");

    Ok(PreparedWrapper {
        wrapped_xml,
        extra_ns_decls,
    })
}

/// Validate `root_xml_attrs` in O(N) time and normalize each name to its local
/// part (stripping an optional leading `"xml:"`).
pub(crate) fn validate_root_xml_attrs(
    root_xml_attrs: &[(String, String)],
) -> Result<Vec<(String, String)>, WrapperError> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(root_xml_attrs.len());
    let mut out = Vec::with_capacity(root_xml_attrs.len());
    for (name, val) in root_xml_attrs {
        let local = name.strip_prefix("xml:").unwrap_or(name);
        if !bergshamra_xml::document::is_ncname(local) {
            return Err(WrapperError::InvalidRootXmlAttr(format!(
                "invalid xml:* attribute name in root_xml_attrs: {name}"
            )));
        }
        if !seen.insert(local) {
            return Err(WrapperError::InvalidRootXmlAttr(format!(
                "duplicate xml:* attribute in root_xml_attrs: xml:{local}"
            )));
        }
        if !val.chars().all(is_xml_char) {
            return Err(WrapperError::InvalidRootXmlAttr(format!(
                "invalid XML character in xml:{local} attribute value"
            )));
        }
        out.push((local.to_owned(), val.clone()));
    }
    Ok(out)
}

/// Attach additional validated root namespace declarations and `xml:*`
/// attributes directly to `<_bwrap>` in O(N) time without reparsing.
pub(crate) fn attach_wrapper_context(
    sig_doc: &mut Document<'static>,
    extra_ns_decls: &[(String, String)],
    validated_xml_attrs: &[(String, String)],
) -> Result<(), WrapperError> {
    if extra_ns_decls.is_empty() && validated_xml_attrs.is_empty() {
        return Ok(());
    }
    let wrap_root = sig_doc
        .document_element()
        .ok_or_else(|| WrapperError::SigParse("missing wrapper root".into()))?;
    let el = sig_doc
        .element_mut(wrap_root)
        .ok_or_else(|| WrapperError::SigParse("wrapper root is not an element".into()))?;
    if !extra_ns_decls.is_empty() {
        el.namespace_declarations.reserve(extra_ns_decls.len());
        for (pfx, uri) in extra_ns_decls {
            el.namespace_declarations.push((
                if pfx.is_empty() {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(pfx.clone())
                },
                Cow::Owned(uri.clone()),
            ));
        }
    }
    if !validated_xml_attrs.is_empty() {
        el.attributes.reserve(validated_xml_attrs.len());
        for (local, val) in validated_xml_attrs {
            el.attributes.push(Attribute {
                name: QName::full("xml", XML_NS, local.clone()),
                value: Cow::Owned(val.clone()),
            });
        }
    }
    Ok(())
}

/// Parse a `PreparedWrapper` into a `Document<'static>` and attach any
/// remaining root namespace declarations and `xml:*` attributes directly to
/// `<_bwrap>` in O(N) time.
pub(crate) fn parse_prepared_wrapper(
    wrapped_xml: &str,
    extra_ns_decls: &[(String, String)],
    validated_xml_attrs: &[(String, String)],
) -> Result<Document<'static>, WrapperError> {
    let mut sig_doc = uppsala::parse(wrapped_xml)
        .map_err(|e| WrapperError::SigParse(e.to_string()))?
        .into_static();
    attach_wrapper_context(&mut sig_doc, extra_ns_decls, validated_xml_attrs)?;
    Ok(sig_doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_wrapped_signature_filters_unused_root_namespaces_and_preserves_extra() {
        let mut root_ns_decls = Vec::with_capacity(4002);
        root_ns_decls.push((String::new(), "urn:default".to_owned()));
        root_ns_decls.push((
            "ds".to_owned(),
            "http://www.w3.org/2000/09/xmldsig#".to_owned(),
        ));
        for i in 0..4000 {
            root_ns_decls.push((format!("p{i}"), format!("urn:ns:{i}")));
        }

        let sig_xml = "<ds:Signature><ds:SignedInfo/></ds:Signature>";
        let prepared =
            prepare_wrapped_signature(sig_xml, &root_ns_decls).expect("valid root namespaces");

        // Only default namespace and `ds` are referenced; none of `p0..p3999`
        // should be copied onto `<_bwrap>` for uppsala::parse.
        assert!(prepared.wrapped_xml.contains(r#"xmlns="urn:default""#));
        assert!(prepared
            .wrapped_xml
            .contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert!(!prepared.wrapped_xml.contains("xmlns:p0="));
        assert!(!prepared.wrapped_xml.contains("xmlns:p3999="));
        assert_eq!(prepared.extra_ns_decls.len(), 4000);

        let doc = parse_prepared_wrapper(&prepared.wrapped_xml, &prepared.extra_ns_decls, &[])
            .expect("parse prepared wrapper");
        let root = doc.document_element().expect("wrapper root");
        let elem = doc.element(root).expect("wrapper element");
        assert_eq!(elem.namespace_declarations.len(), 4002);
    }

    #[test]
    fn prepare_wrapped_signature_rejects_duplicate_and_invalid_root_namespaces() {
        let mut decls: Vec<(String, String)> = (0..2000)
            .map(|i| (format!("p{i}"), format!("urn:ns:{i}")))
            .collect();
        decls.push(("p123".to_owned(), "urn:duplicate".to_owned()));
        let err = prepare_wrapped_signature("<ds:Signature/>", &decls)
            .expect_err("duplicate root xmlns must be rejected");
        assert!(matches!(err, WrapperError::InvalidRootNs(_)), "{err:?}");

        for bad in [
            ("xmlns", "urn:bad"),
            ("1bad", "urn:bad"),
            ("xml", "urn:not-xml"),
            ("other", XML_NS),
            ("p", XMLNS_NS),
            ("p", ""),
            ("", XML_NS),
            ("", XMLNS_NS),
        ] {
            let err =
                prepare_wrapped_signature("<Signature/>", &[(bad.0.to_owned(), bad.1.to_owned())])
                    .expect_err("reserved/invalid binding must fail");
            assert!(
                matches!(err, WrapperError::InvalidRootNs(_)),
                "for {bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn prepare_wrapped_signature_rejects_fragment_referencing_too_many_root_prefixes() {
        let count = MAX_WRAPPER_PARSE_NS + 2;
        let mut decls = Vec::with_capacity(count + 1);
        decls.push((
            "ds".to_owned(),
            "http://www.w3.org/2000/09/xmldsig#".to_owned(),
        ));
        let mut sig = String::from("<ds:Signature>");
        for i in 0..count {
            decls.push((format!("p{i}"), format!("urn:ns:{i}")));
            sig.push_str(&format!("<p{i}:x/>"));
        }
        sig.push_str("</ds:Signature>");

        let err = prepare_wrapped_signature(&sig, &decls)
            .expect_err("fragment referencing > MAX_WRAPPER_PARSE_NS prefixes must fail");
        assert!(
            matches!(err, WrapperError::TooManyReferencedNs(_)),
            "{err:?}"
        );
    }

    #[test]
    fn prepare_wrapped_signature_ignores_colons_outside_inherited_qnames() {
        let count = MAX_WRAPPER_PARSE_NS + 44; // 300 unused root declarations
        let mut decls = Vec::with_capacity(count + 1);
        decls.push((
            "ds".to_owned(),
            "http://www.w3.org/2000/09/xmldsig#".to_owned(),
        ));
        for i in 0..count {
            decls.push((format!("p{i}"), format!("urn:ns:{i}")));
        }

        let colon_list: String = (0..count)
            .map(|i| format!("p{i}:x"))
            .collect::<Vec<_>>()
            .join(" ");
        let local_elems: String = (0..count)
            .map(|i| format!(r#"<p{i}:local xmlns:p{i}="urn:local:{i}"/>"#))
            .collect();

        // Colon-separated tokens in text, comments, CDATA, PIs, attribute
        // values, and locally shadowed elements must NOT count toward the
        // inherited-namespace limit; only genuinely inherited QNames (`ds`,
        // `p7`, `p9`) should be copied onto `<_bwrap>`.
        let sig_xml = format!(
            concat!(
                r#"<ds:Signature>"#,
                r#"<ds:Object data="{colon_list}">"#,
                r#"{colon_list}"#,
                r#"<!-- {colon_list} -->"#,
                r#"<![CDATA[{colon_list}]]>"#,
                r#"<?pi {colon_list}?>"#,
                r#"{local_elems}"#,
                r#"<p7:real p9:attr="ok"/>"#,
                r#"</ds:Object>"#,
                r#"</ds:Signature>"#,
            ),
            colon_list = colon_list,
            local_elems = local_elems,
        );

        let prepared = prepare_wrapped_signature(&sig_xml, &decls)
            .expect("non-QName colon tokens must not trigger inherited-namespace limit");
        let wrap_open = &prepared.wrapped_xml[..prepared.wrapped_xml.find('>').unwrap() + 1];
        assert!(wrap_open.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert!(wrap_open.contains(r#"xmlns:p7="urn:ns:7""#));
        assert!(wrap_open.contains(r#"xmlns:p9="urn:ns:9""#));
        assert!(!wrap_open.contains("xmlns:p0="));
        assert!(!wrap_open.contains("xmlns:p299="));
        assert_eq!(prepared.extra_ns_decls.len(), count - 2);

        let doc = parse_prepared_wrapper(&prepared.wrapped_xml, &prepared.extra_ns_decls, &[])
            .expect("prepared wrapper must parse cleanly");
        let root = doc.document_element().expect("wrapper root");
        assert_eq!(
            doc.element(root).unwrap().namespace_declarations.len(),
            count + 1
        );
    }

    #[test]
    fn prepare_and_parse_wrapper_rejects_excessive_nesting() {
        let depth = MAX_WRAPPER_SCAN_DEPTH + 100;
        let mut inner = String::with_capacity(depth * 7);
        for _ in 0..depth {
            inner.push_str("<a>");
        }
        for _ in 0..depth {
            inner.push_str("</a>");
        }
        let sig_xml = format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{inner}</ds:Signature>"#
        );
        let prepared = prepare_wrapped_signature(&sig_xml, &[])
            .expect("prefix scan must terminate cleanly when depth cap is exceeded");
        let err = parse_prepared_wrapper(&prepared.wrapped_xml, &prepared.extra_ns_decls, &[])
            .expect_err("deeply nested wrapped signature must fail uppsala depth check");
        assert!(
            err.into_error().to_string().contains("maximum depth"),
            "expected maximum depth error"
        );
    }
}
