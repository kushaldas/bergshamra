#![forbid(unsafe_code)]

//! XML document wrapper over uppsala with ID attribute registration.

use bergshamra_core::Error;
use std::collections::HashMap;
use uppsala::{Document, NodeId};

/// XML 1.0 (fifth edition) NameStartChar and NameChar, excluding the colon.
pub fn is_ncname(name: &str) -> bool {
    fn start(c: char) -> bool {
        matches!(c, 'A'..='Z' | '_' | 'a'..='z'
            | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}')
    }
    fn continuation(c: char) -> bool {
        start(c)
            || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
    }
    let mut chars = name.chars();
    chars.next().is_some_and(start) && chars.all(continuation)
}

/// Reject malformed element and attribute names retained by the DOM parser.
pub fn validate_node_qnames(doc: &Document<'_>, id: NodeId) -> Result<(), Error> {
    let Some((_, prefix, local)) = doc.element_qname_parts(id) else {
        return Ok(());
    };
    let mut invalid = None;
    let mut check = |part| {
        if invalid.is_none() && !is_ncname(part) {
            invalid = Some(part);
        }
    };
    if let Some(prefix) = prefix {
        check(prefix);
    }
    check(local);
    doc.for_each_attribute_full(id, |_, prefix, local, _| {
        if let Some(prefix) = prefix.filter(|p| !p.is_empty()) {
            check(prefix);
        }
        check(local);
    });
    doc.for_each_ns_decl(id, |prefix, _| {
        if !prefix.is_empty() {
            check(prefix);
        }
    });
    match invalid {
        Some(name) => Err(Error::XmlParse(format!("invalid XML NCName: {name:?}"))),
        None => Ok(()),
    }
}

/// Validate names before a canonicalization sink receives its first byte.
pub fn validate_document_qnames(doc: &Document<'_>) -> Result<(), Error> {
    if let Some((start, end)) = doc.compact_subtree_range(doc.root()) {
        for index in start..end {
            validate_node_qnames(doc, NodeId::new(index))?;
        }
    } else {
        let mut stack = vec![doc.children_iter(doc.root())];
        while let Some(children) = stack.last_mut() {
            if let Some(id) = children.next() {
                validate_node_qnames(doc, id)?;
                if doc.first_child(id).is_some() {
                    stack.push(doc.children_iter(id));
                }
            } else {
                stack.pop();
            }
        }
    }
    Ok(())
}

/// Decides which attributes are ID attributes.
///
/// An attribute is an ID attribute when its **local name** equals a
/// registered name, whatever prefix or namespace it carries. A name registered
/// in qualified form (`"wsu:Id"`) contributes its local part (`Id`); the prefix
/// is not compared, because a prefix is only a document-local alias. `xml:id`
/// is always an ID attribute.
///
/// Matching on the local name is deliberately the widest reading. The
/// duplicate-ID check exists so that Bergshamra and a downstream consumer can
/// never disagree about which element an ID value names; a consumer that
/// treats `wsu:Id` as an ID must therefore see `Id="a"` and `wsu:Id="a"` on
/// two elements rejected even when the caller registered nothing (ADR 0014).
#[derive(Debug, Clone)]
pub struct IdAttrMatcher<'a> {
    locals: Vec<&'a str>,
    first_bytes: [bool; 256],
}

impl<'a> IdAttrMatcher<'a> {
    const XML_NS: &'static str = "http://www.w3.org/XML/1998/namespace";

    /// Build a matcher from registered names, qualified or not.
    pub fn new<I>(names: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut locals: Vec<&'a str> = Vec::new();
        let mut first_bytes = [false; 256];
        for name in names {
            let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
            let Some(&b0) = local.as_bytes().first() else {
                continue;
            };
            if !locals.contains(&local) {
                locals.push(local);
                first_bytes[b0 as usize] = true;
            }
        }
        Self {
            locals,
            first_bytes,
        }
    }

    /// `true` if no name is registered (only `xml:id` can match).
    pub fn is_empty(&self) -> bool {
        self.locals.is_empty()
    }

    /// Does an attribute with this local name count as an ID attribute?
    #[inline]
    pub fn matches_local(&self, local: &str) -> bool {
        match local.as_bytes().first() {
            Some(&b0) => self.first_bytes[b0 as usize] && self.locals.contains(&local),
            None => false,
        }
    }

    /// Does this attribute count as an ID attribute?
    #[inline]
    pub fn matches(&self, ns_uri: Option<&str>, local: &str) -> bool {
        self.matches_local(local) || (local == "id" && ns_uri == Some(Self::XML_NS))
    }
}

/// Build the ID value → element map for `doc`.
///
/// Fails with `duplicate ID` when one value names two different elements.
/// The same value repeated on a single element (`Id="a" wsu:Id="a"`) is not
/// ambiguous and is accepted. With `validate_qnames`, every node name is also
/// checked with [`validate_node_qnames`] during the same walk.
pub fn build_id_map_with_matcher(
    doc: &Document<'_>,
    matcher: &IdAttrMatcher<'_>,
    validate_qnames: bool,
) -> Result<HashMap<String, NodeId>, Error> {
    let mut map: HashMap<String, NodeId> = HashMap::new();
    let mut dup: Option<String> = None;
    for id in doc.descendants(doc.root()) {
        if validate_qnames {
            validate_node_qnames(doc, id)?;
        }
        if !doc.has_attributes(id) {
            continue;
        }
        doc.for_each_attribute_full(id, |ns_uri, _prefix, local, val| {
            if dup.is_some() || !matcher.matches(ns_uri, local) {
                return;
            }
            match map.get(val) {
                Some(&existing) if existing == id => {}
                Some(_) => dup = Some(val.to_owned()),
                None => {
                    map.insert(val.to_owned(), id);
                }
            }
        });
        if let Some(val) = dup {
            return Err(Error::XmlStructure(format!("duplicate ID: {val}")));
        }
    }
    Ok(map)
}

/// An owned XML document.  Stores the text and pre-computed metadata.
///
/// To work with the parsed tree, call [`XmlDocument::parse_doc`] which
/// returns a temporary `Document` borrowing from the text.
pub struct XmlDocument {
    text: String,
    /// Additional ID attribute names to register (beyond the default `Id`, `ID`, `id`).
    extra_id_attrs: Vec<String>,
}

impl XmlDocument {
    /// Parse and validate XML from a string, taking ownership.
    pub fn parse(text: String) -> Result<Self, Error> {
        // Validate that the XML parses successfully.
        let _doc = uppsala::parse(&text).map_err(|e| Error::XmlParse(e.to_string()))?;
        Ok(Self {
            text,
            extra_id_attrs: Vec::new(),
        })
    }

    /// Parse and validate XML from bytes.
    pub fn parse_bytes(data: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(data)
            .map_err(|e| Error::XmlParse(format!("invalid UTF-8: {e}")))?
            .to_owned();
        Self::parse(text)
    }

    /// Get the raw XML text.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Register additional ID attribute names (e.g., `"wsu:Id"`).
    ///
    /// Only the local part is significant: `"wsu:Id"` and `"Id"` both make
    /// every attribute whose local name is `Id` an ID attribute. See
    /// [`IdAttrMatcher`].
    pub fn add_id_attr(&mut self, name: &str) {
        self.extra_id_attrs.push(name.to_owned());
    }

    /// Parse the document and return a temporary `Document`.
    ///
    /// This re-parses the XML from the stored text.  For performance,
    /// call this once at the top of a processing pipeline and pass the
    /// resulting document reference down through the call chain.
    pub fn parse_doc(&self) -> Result<Document<'_>, Error> {
        uppsala::parse(&self.text).map_err(|e| Error::XmlParse(e.to_string()))
    }

    /// Build the ID → NodeId mapping for a parsed document using the default
    /// ID attributes (`Id`, `ID`, `id`) plus `extra_id_attrs`.
    ///
    /// Attributes are matched by local name regardless of prefix, and `xml:id`
    /// is always included; see [`IdAttrMatcher`].
    pub fn build_id_map_with_extra(
        doc: &Document<'_>,
        extra_id_attrs: &[String],
    ) -> Result<HashMap<String, NodeId>, Error> {
        let matcher = IdAttrMatcher::new(
            ["Id", "ID", "id"]
                .into_iter()
                .chain(extra_id_attrs.iter().map(String::as_str)),
        );
        build_id_map_with_matcher(doc, &matcher, false)
    }

    /// Build the ID → NodeId mapping using the default ID attributes (`Id`, `ID`, `id`).
    pub fn build_default_id_map(doc: &Document<'_>) -> Result<HashMap<String, NodeId>, Error> {
        Self::build_id_map_with_extra(doc, &[])
    }

    /// Build the ID → NodeId mapping for a parsed document.
    ///
    /// Returns an error if the same ID value appears more than once across the
    /// default ID attributes (`Id`, `ID`, `id`) or any caller-registered
    /// attributes. Silent duplicate overwrites are unsafe for security-sensitive
    /// XML lookup because an attacker could make the map point at a different
    /// element than the one a signature or policy was intended to cover.
    pub fn build_id_map(&self, doc: &Document<'_>) -> Result<HashMap<String, NodeId>, Error> {
        Self::build_id_map_with_extra(doc, &self.extra_id_attrs)
    }

    /// Find an element by its registered ID value in a parsed document.
    pub fn find_by_id(
        _doc: &Document<'_>,
        id_map: &HashMap<String, NodeId>,
        id: &str,
    ) -> Option<NodeId> {
        id_map.get(id).copied()
    }

    /// Find the first descendant element with the given local name and namespace.
    pub fn find_element(doc: &Document<'_>, ns: &str, local_name: &str) -> Option<NodeId> {
        let results = doc.get_elements_by_tag_name_ns(ns, local_name);
        results.into_iter().next()
    }

    /// Find all descendant elements with the given local name and namespace.
    pub fn find_elements(doc: &Document<'_>, ns: &str, local_name: &str) -> Vec<NodeId> {
        doc.get_elements_by_tag_name_ns(ns, local_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn duplicate_error_message(result: Result<HashMap<String, NodeId>, Error>) -> String {
        result
            .expect_err("duplicate IDs must be rejected")
            .to_string()
    }

    /// Baseline: unique ID values across default attributes are indexed and can
    /// be found through the public helper API.
    #[test]
    fn build_id_map_indexes_unique_default_ids() {
        let xdoc =
            XmlDocument::parse(r#"<root><a Id="a1"/><b ID="b1"/><c id="c1"/></root>"#.into())
                .expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let id_map = xdoc.build_id_map(&doc).expect("unique IDs should map");

        assert_eq!(id_map.len(), 3);
        assert!(
            XmlDocument::find_by_id(&doc, &id_map, "a1").is_some(),
            "default Id value should be registered"
        );
        assert!(
            XmlDocument::find_by_id(&doc, &id_map, "b1").is_some(),
            "default ID value should be registered"
        );
        assert!(
            XmlDocument::find_by_id(&doc, &id_map, "c1").is_some(),
            "default id value should be registered"
        );
    }

    /// A repeated `Id` value must fail closed instead of letting the later node
    /// overwrite the earlier map entry.
    #[test]
    fn build_id_map_rejects_duplicate_id_attribute() {
        let xdoc = XmlDocument::parse(r#"<root><a Id="dup"/><b Id="dup"/></root>"#.into())
            .expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));

        assert!(
            msg.contains("duplicate ID: dup"),
            "error should name the duplicated value, got: {msg}"
        );
    }

    /// Duplicate values across the default `Id`, `ID`, and `id` attributes are
    /// just as ambiguous as duplicates on the same attribute name.
    #[test]
    fn build_id_map_rejects_cross_default_attribute_duplicate() {
        let xdoc = XmlDocument::parse(r#"<root><a Id="dup"/><b ID="dup"/></root>"#.into())
            .expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));

        assert!(
            msg.contains("duplicate ID: dup"),
            "error should name the duplicated value, got: {msg}"
        );
    }

    /// Caller-registered ID attributes participate in the same duplicate-ID
    /// invariant as the built-in XML Signature ID names.
    #[test]
    fn build_id_map_rejects_custom_attribute_duplicate() {
        let mut xdoc =
            XmlDocument::parse(r#"<root><a CustomId="dup"/><b CustomId="dup"/></root>"#.into())
                .expect("valid XML");
        xdoc.add_id_attr("CustomId");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));

        assert!(
            msg.contains("duplicate ID: dup"),
            "error should name the duplicated value, got: {msg}"
        );
    }

    /// A caller-registered attribute must also conflict with any default ID
    /// attribute using the same value.
    #[test]
    fn build_id_map_rejects_default_and_custom_attribute_duplicate() {
        let mut xdoc =
            XmlDocument::parse(r#"<root><a Id="dup"/><b CustomId="dup"/></root>"#.into())
                .expect("valid XML");
        xdoc.add_id_attr("CustomId");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));

        assert!(
            msg.contains("duplicate ID: dup"),
            "error should name the duplicated value, got: {msg}"
        );
    }

    /// Regression (differential review 2026-12-09, finding 1): a prefixed
    /// attribute whose local name is a default ID name is an ID attribute even
    /// when nothing is registered, so it collides with an unprefixed one.
    #[test]
    fn build_id_map_treats_prefixed_default_names_as_ids() {
        let xml = r#"<root xmlns:wsu="urn:wsu" Id="a"><x wsu:Id="a"/></root>"#;
        let xdoc = XmlDocument::parse(xml.into()).expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));
        assert!(msg.contains("duplicate ID: a"), "got: {msg}");

        let xml = r#"<root xmlns:wsu="urn:wsu"><x wsu:Id="b"/><y xml:id="c"/></root>"#;
        let xdoc = XmlDocument::parse(xml.into()).expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let id_map = xdoc.build_id_map(&doc).expect("unique IDs");
        assert!(
            id_map.contains_key("b"),
            "wsu:Id must be indexed by default"
        );
        assert!(id_map.contains_key("c"), "xml:id must be indexed");
    }

    /// A qualified registration matches on the local name, so the prefix a
    /// document happens to use for the namespace does not matter.
    #[test]
    fn build_id_map_qualified_registration_ignores_document_prefix() {
        let xml = r#"<root xmlns:u="urn:wsu"><x u:Ref="b"/><y Ref="c"/></root>"#;
        let mut xdoc = XmlDocument::parse(xml.into()).expect("valid XML");
        xdoc.add_id_attr("wsu:Ref");
        let doc = xdoc.parse_doc().expect("parse document");
        let id_map = xdoc.build_id_map(&doc).expect("unique IDs");
        assert!(id_map.contains_key("b"));
        assert!(id_map.contains_key("c"));
    }

    /// One value repeated on a single element names one element and is not a
    /// duplicate; the same value on a second element is.
    #[test]
    fn build_id_map_allows_same_value_on_one_element_only() {
        let xml = r#"<root xmlns:wsu="urn:wsu"><x Id="a" wsu:Id="a"/></root>"#;
        let xdoc = XmlDocument::parse(xml.into()).expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let id_map = xdoc
            .build_id_map(&doc)
            .expect("same element is unambiguous");
        assert_eq!(id_map.len(), 1);

        let xml = r#"<root xmlns:wsu="urn:wsu"><x Id="a" wsu:Id="a"/><y ID="a"/></root>"#;
        let xdoc = XmlDocument::parse(xml.into()).expect("valid XML");
        let doc = xdoc.parse_doc().expect("parse document");
        let msg = duplicate_error_message(xdoc.build_id_map(&doc));
        assert!(msg.contains("duplicate ID: a"), "got: {msg}");
    }

    #[test]
    fn validate_node_qnames_allows_empty_attribute_prefix_and_validates_local() {
        use std::borrow::Cow;
        use uppsala::{Attribute, QName};

        const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

        let mut doc = Document::new();
        let root = doc.create_element(QName::local("Root"));
        doc.append_child(doc.root(), root);
        {
            let el = doc.element_mut(root).unwrap();
            // Empty stored prefix on unnamespaced, xml-namespaced, and custom
            // namespaced attributes is treated as absent by both C14N renderers.
            el.attributes.push(Attribute {
                name: QName {
                    namespace_uri: None,
                    prefix: Some(Cow::Borrowed("")),
                    local_name: Cow::Borrowed("id"),
                },
                value: Cow::Borrowed("r1"),
            });
            el.attributes.push(Attribute {
                name: QName {
                    namespace_uri: Some(Cow::Borrowed(XML_NS)),
                    prefix: Some(Cow::Borrowed("")),
                    local_name: Cow::Borrowed("lang"),
                },
                value: Cow::Borrowed("en"),
            });
            el.attributes.push(Attribute {
                name: QName {
                    namespace_uri: Some(Cow::Borrowed("urn:example")),
                    prefix: Some(Cow::Borrowed("")),
                    local_name: Cow::Borrowed("flag"),
                },
                value: Cow::Borrowed("1"),
            });
        }
        validate_node_qnames(&doc, root)
            .expect("empty stored attribute prefix must be allowed when local name is valid");

        // Invalid local name must still be rejected when attribute prefix is empty.
        let mut bad_local = Document::new();
        let bad_local_root = bad_local.create_element(QName::local("Root"));
        bad_local.append_child(bad_local.root(), bad_local_root);
        bad_local
            .element_mut(bad_local_root)
            .unwrap()
            .attributes
            .push(Attribute {
                name: QName {
                    namespace_uri: Some(Cow::Borrowed(XML_NS)),
                    prefix: Some(Cow::Borrowed("")),
                    local_name: Cow::Borrowed("1bad"),
                },
                value: Cow::Borrowed("en"),
            });
        assert!(matches!(
            validate_node_qnames(&bad_local, bad_local_root),
            Err(Error::XmlParse(_))
        ));

        // Invalid non-empty attribute prefix must still be rejected.
        let mut bad_pfx = Document::new();
        let bad_pfx_root = bad_pfx.create_element(QName::local("Root"));
        bad_pfx.append_child(bad_pfx.root(), bad_pfx_root);
        bad_pfx
            .element_mut(bad_pfx_root)
            .unwrap()
            .attributes
            .push(Attribute {
                name: QName {
                    namespace_uri: Some(Cow::Borrowed("urn:example")),
                    prefix: Some(Cow::Borrowed("1bad")),
                    local_name: Cow::Borrowed("ok"),
                },
                value: Cow::Borrowed("v"),
            });
        assert!(matches!(
            validate_node_qnames(&bad_pfx, bad_pfx_root),
            Err(Error::XmlParse(_))
        ));

        // Empty stored element prefix is NOT ignored by C14N element rendering
        // and must remain rejected.
        let mut bad_elem = Document::new();
        let bad_elem_root = bad_elem.create_element(QName {
            namespace_uri: None,
            prefix: Some(Cow::Borrowed("")),
            local_name: Cow::Borrowed("Root"),
        });
        bad_elem.append_child(bad_elem.root(), bad_elem_root);
        assert!(matches!(
            validate_node_qnames(&bad_elem, bad_elem_root),
            Err(Error::XmlParse(_))
        ));
    }
}
