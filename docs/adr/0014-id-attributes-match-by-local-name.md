# ADR-0014: ID Attributes Are Matched by Local Name

**Date:** 2026-12-09
**Status:** Accepted
**Context:** Deciding which attributes count as ID attributes when XML-DSig
signing and verification build the ID map, resolve `URI="#id"` references and
reject duplicate ID values, on both the DOM path and the streaming C14N path.

## Problem

Bergshamra rejects any document in which one ID value names two elements. The
check exists because of XML Signature Wrapping: if the verifier resolves
`#a` to one element and the application that consumes the verified document
resolves `a` to another, a valid signature says nothing about the data the
application acts on. The check only works if Bergshamra's idea of "ID
attribute" is at least as wide as the consumer's.

Through 0.12.2 the ID map was built with `Element::get_attribute("Id")`, which
uppsala matches on the local name. `wsu:Id`, `saml:ID` and any other prefixed
form were therefore ID attributes without registration.

The 0.12.3 work replaced that lookup with a single attribute walk and, in doing
so, narrowed the rule: only unprefixed default names, `xml:id`, and qualified
names the caller registered through `add_id_attr` were matched, and a
registered `wsu:Id` was compared against the literal prefix in the document.
The differential review of 2026-12-09 confirmed three consequences against a
build of `main`:

| Case | 0.12.2 | narrowed rule |
|------|--------|---------------|
| `Id="a"` on the signed root, `wsu:Id="a"` on another element | `duplicate ID: a` | `Valid` |
| `Reference URI="#b"`, target carries only `wsu:Id="b"`, nothing registered | `Valid` | `ID not found: b` |
| `wsu:Id` registered, document binds the namespace to prefix `u:` | n/a | `ID not found: b` |

The first row removes the wrapping defence for every WS-Security consumer that
did not know it now had to register `wsu:Id`. The second is a silent
compatibility break. The third shows that prefix comparison is the wrong
primitive: a prefix is a document-local alias chosen by whoever wrote the
document, including an attacker.

## Decision

An attribute is an ID attribute when its **local name** equals a registered
name, whatever prefix or namespace it carries. `xml:id` is always an ID
attribute.

- The default names are `Id`, `ID`, `id` and `AssertionID` for
  `bergshamra-dsig`, and `Id`, `ID`, `id` for `XmlDocument::build_id_map`.
- A name registered in qualified form contributes its local part.
  `add_id_attr("wsu:Id")` and `add_id_attr("Id")` are equivalent. The prefix in
  the registration is not compared with anything.
- One value that appears more than once on a **single** element
  (`Id="a" wsu:Id="a"`) names one element and is accepted. The same value on
  two different elements is `duplicate ID`.
- The rule is implemented once, in
  `bergshamra_xml::document::IdAttrMatcher`, and used by
  `build_id_map_with_matcher` (DOM), by both `build_id_map` helpers in
  `bergshamra-dsig`, and by the streaming scanner and
  `inspect_enveloped_signature` in `bergshamra-c14n::stream`. The DOM and
  streaming paths cannot drift apart again without changing that type.

## Why This Is Safe

### The widest reading is the conservative one

Duplicate detection can only fail open by matching too little. Matching every
attribute with an ID-like local name means that any consumer whose rule is
"unprefixed `Id`", "`wsu:Id`", "`saml:ID`", or "anything called `Id`" sees a
subset of what Bergshamra indexed. If Bergshamra accepted the document, each of
those consumers resolves a given value to at most one element, and it is the
element Bergshamra resolved.

### Resolving through a prefixed attribute does not widen what is trusted

A reference `#b` now resolves to an element whose only ID attribute is
`x:Id="b"`. Because values are unique across the whole widened set, there is no
second candidate, so resolution is unambiguous. The digest still covers exactly
the element that was resolved, and `VerifyResult` still reports which node that
was.

### Same-element repetition is not ambiguity

`Id="a" wsu:Id="a"` on one element maps `a` to that element under every
reading. Rejecting it would break WS-Security messages that carry both forms
and would not prevent any attack. 0.12.2 accepted this shape for `Id` plus
`wsu:Id`, since `get_attribute` returned one attribute per local name.

### Namespace matching was considered and is weaker here

Matching registered names on namespace URI is the textbook answer, but the
registration API takes a plain string and has no namespace to compare. More
importantly, a namespace-exact rule is narrower than the local-name rule, and
narrower is the unsafe direction for duplicate detection.

## Alternatives Considered

### Option A: Keep the narrowed rule and document that `wsu:Id` must be registered

Rejected. It turns a default-on protection into an opt-in one for exactly the
deployments (SOAP, WS-Security) where wrapping attacks are best known, and it
breaks documents that verified with 0.12.2.

### Option B: Local name for duplicate detection, narrowed rule for resolution

Rejected. Two rules means an ID value can be "taken" but not resolvable, which
is confusing to diagnose, and it keeps the compatibility break in the second
row of the table.

### Option C: Add `add_id_attr_ns(namespace, local)` and match on namespace

Deferred. It is a reasonable addition for callers who want a *narrower* lookup
rule, but it cannot replace local-name matching for duplicate detection. No
caller has asked for it.

### Option D: Treat same-element repetition as a duplicate

Rejected for the compatibility reason given above.

## Consequences

### Positive

- The wrapping defence covers prefixed ID attributes again, with no
  configuration.
- Documents referencing `wsu:Id` targets verify as they did in 0.12.2.
- Registration no longer depends on the prefix a document author chose.
- One implementation serves the DOM and streaming paths.

### Negative

- A document that reuses one value across unrelated vocabularies
  (`a:id="1"` and `b:id="1"` on different elements) is rejected. This was
  already the case through 0.12.2.
- Registering `"foo:Bar"` also makes unprefixed `Bar` and `other:Bar` ID
  attributes. Callers who relied on the short-lived prefix-exact behaviour of
  the unreleased 0.12.3 tree see more attributes indexed, never fewer.

### Neutral

- `XmlDocument::build_id_map` indexes `xml:id` and prefixed default names
  again, as it did in 0.12.2.
- `Id="a" ID="a"` on one element is now accepted; 0.12.2 reported it as a
  duplicate.

## Validation

- `bergshamra-xml`: `build_id_map_treats_prefixed_default_names_as_ids`,
  `build_id_map_qualified_registration_ignores_document_prefix`,
  `build_id_map_allows_same_value_on_one_element_only`.
- `bergshamra-c14n`: `stream_treats_prefixed_default_id_names_as_ids`,
  `stream_recognizes_registered_qualified_id_attrs`.
- `bergshamra-dsig`: `unregistered_prefixed_id_resolves_as_reference_target`,
  `unregistered_prefixed_id_collides_with_unprefixed_id`,
  `registered_qualified_id_is_independent_of_document_prefix`. Each runs on the
  streaming path and, with a `<!DOCTYPE>`, on the DOM fallback.
- The two documents from the review that distinguished `main` from the branch
  now give the `main` result: the `Id`/`wsu:Id` collision is rejected and the
  `#b` reference to a `wsu:Id` target verifies.

## Location

- `crates/bergshamra-xml/src/document.rs`: `IdAttrMatcher`,
  `build_id_map_with_matcher`, `XmlDocument::build_id_map_with_extra`
- `crates/bergshamra-dsig/src/verify.rs`, `crates/bergshamra-dsig/src/sign.rs`:
  `build_id_map`
- `crates/bergshamra-c14n/src/stream.rs`: `inspect_enveloped_signature`,
  `run_stream_segment`, `try_stream_canonicalize_with_threshold`
