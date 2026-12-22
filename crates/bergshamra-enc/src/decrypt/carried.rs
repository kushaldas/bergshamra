use bergshamra_core::{ns, ns::node, Error};
use std::collections::HashSet;
use uppsala::{Document, NodeId};

pub(super) fn select(
    doc: &Document<'_>,
    allowed: &[&str],
    ambiguous_ids: &HashSet<String>,
) -> Result<(NodeId, NodeId), Error> {
    let root = doc
        .document_element()
        .ok_or_else(|| Error::MissingElement("wrapper".into()))?;
    let data = one(
        &doc.child_elements_by_name_ns(root, ns::ENC, node::ENCRYPTED_DATA),
        node::ENCRYPTED_DATA,
    )?;
    let info = one(
        &doc.child_elements_by_name_ns(data, ns::DSIG, node::KEY_INFO),
        node::KEY_INFO,
    )?;
    let name = only_child(doc, info, ns::DSIG, node::KEY_NAME)?;
    let name = label(doc, name)?;
    let containers =
        std::iter::once(root).chain(doc.child_elements_by_name_ns(root, ns::DSIG, node::KEY_INFO));
    let mut selected = None;
    for key in containers
        .flat_map(|parent| doc.child_elements_by_name_ns(parent, ns::ENC, node::ENCRYPTED_KEY))
    {
        let labels = doc.child_elements_by_name_ns(key, ns::ENC, node::CARRIED_KEY_NAME);
        if labels.is_empty() || label(doc, one(&labels, node::CARRIED_KEY_NAME)?)? != name {
            continue;
        }
        if crate::encrypt::direct_ml_kem_recipient(doc, [key])?.is_some() {
            return Err(Error::Key("direct ML-KEM cannot carry a shared key".into()));
        }
        let Some(recipient) = attribute(doc, key, ns::attr::RECIPIENT)? else {
            continue;
        };
        if recipient.trim().is_empty() || !allowed.contains(&recipient) {
            continue;
        }
        validate_reference(doc, key, data, ambiguous_ids)?;
        if selected.replace(key).is_some() {
            return Err(Error::Key("ambiguous carried key".into()));
        }
    }
    let key = selected
        .ok_or_else(|| Error::Key("no matching carried key for allowed recipients".into()))?;
    for parent in [data, key] {
        let cipher = one(
            &doc.child_elements_by_name_ns(parent, ns::ENC, node::CIPHER_DATA),
            node::CIPHER_DATA,
        )?;
        only_child(doc, cipher, ns::ENC, node::CIPHER_VALUE)?;
    }
    Ok((data, key))
}

fn elements<'a>(doc: &'a Document<'_>, parent: NodeId) -> impl Iterator<Item = NodeId> + 'a {
    doc.children_iter(parent)
        .filter(|&id| doc.element(id).is_some())
}

fn one(ids: &[NodeId], name: &str) -> Result<NodeId, Error> {
    match ids {
        [id] => Ok(*id),
        _ => Err(Error::Key(format!("expected exactly one {name}"))),
    }
}

fn label(doc: &Document<'_>, id: NodeId) -> Result<String, Error> {
    let value = doc.text_content_deep(id);
    if elements(doc, id).next().is_some() || value.trim().is_empty() {
        return Err(Error::Key("expected nonempty key name text".into()));
    }
    Ok(value)
}

fn attribute<'a>(doc: &'a Document<'_>, id: NodeId, name: &str) -> Result<Option<&'a str>, Error> {
    if doc
        .element(id)
        .unwrap()
        .attributes
        .iter()
        .any(|a| a.name.local_name == name && a.name.namespace_uri.is_some())
    {
        return Err(Error::Key(format!("unexpected qualified {name}")));
    }
    Ok(doc.get_attribute_exact(id, None, name))
}

fn validate_reference(
    doc: &Document<'_>,
    key: NodeId,
    data: NodeId,
    ambiguous: &HashSet<String>,
) -> Result<(), Error> {
    let lists = doc.child_elements_by_name_ns(key, ns::ENC, node::REFERENCE_LIST);
    if lists.is_empty() {
        return Ok(());
    }
    let list = one(&lists, node::REFERENCE_LIST)?;
    let reference = only_child(doc, list, ns::ENC, node::DATA_REFERENCE)?;
    let id = attribute(doc, data, "Id")?
        .ok_or_else(|| Error::MissingAttribute("EncryptedData Id".into()))?;
    if elements(doc, reference).next().is_some()
        || !bergshamra_xml::document::is_ncname(id)
        || ambiguous.contains(id)
        || attribute(doc, reference, "URI")?.and_then(|uri| uri.strip_prefix('#')) != Some(id)
    {
        return Err(Error::InvalidUri(
            "expected a unique reference to EncryptedData".into(),
        ));
    }
    Ok(())
}

fn only_child(
    doc: &Document<'_>,
    parent: NodeId,
    namespace: &str,
    name: &str,
) -> Result<NodeId, Error> {
    let mut children = elements(doc, parent);
    match children.next() {
        Some(id)
            if children.next().is_none()
                && doc.element(id).unwrap().matches_name_ns(namespace, name) =>
        {
            Ok(id)
        }
        _ => Err(Error::Key(format!("expected only {name}"))),
    }
}
