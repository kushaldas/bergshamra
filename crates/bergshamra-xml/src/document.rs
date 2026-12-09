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
        if let Some(prefix) = prefix {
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
    pub fn build_id_map_with_extra(
        doc: &Document<'_>,
        extra_id_attrs: &[String],
    ) -> Result<HashMap<String, NodeId>, Error> {
        let mut map = HashMap::new();
        let mut dup: Option<String> = None;
        for id in doc.descendants(doc.root()) {
            if !doc.has_attributes(id) {
                continue;
            }
            doc.for_each_attribute_full(id, |_ns, prefix, local, val| {
                if dup.is_some() {
                    return;
                }
                let matched = (prefix.is_none()
                    && (local == "Id" || local == "ID" || local == "id"))
                    || (!extra_id_attrs.is_empty()
                        && extra_id_attrs.iter().any(|attr_name| {
                            match (prefix, attr_name.split_once(':')) {
                                (Some(p), Some((ap, al))) => p == ap && local == al,
                                (None, None) => local == attr_name.as_str(),
                                _ => false,
                            }
                        }));
                if matched && map.insert(val.to_owned(), id).is_some() {
                    dup = Some(val.to_owned());
                }
            });
            if let Some(val) = dup {
                return Err(Error::XmlStructure(format!("duplicate ID: {val}")));
            }
        }
        Ok(map)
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
}
