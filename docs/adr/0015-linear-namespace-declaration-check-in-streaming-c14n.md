# ADR-0015: Linear-Time Repeated-Declaration Check in Streaming C14N

**Date:** 2026-12-09
**Status:** Accepted
**Context:** CPU cost of the streaming canonicalizer
(`bergshamra-c14n::stream`) on a start tag with a very large number of
namespace declarations. `bergshamra_dsig::verify::verify` runs this scanner
over the whole document before the signature has been checked, so the input is
unauthenticated.

## Problem

XML forbids declaring the same prefix twice on one element. The streaming
scanner enforced that by keeping the prefixes seen on the current start tag in
a `Vec<&str>` and calling `contains` for each new declaration. That is a linear
scan per declaration, so an element with *n* declarations cost O(n²) string
comparisons.

Measured in release mode during the differential review of 2026-12-09:

| Input | Before | After |
|-------|--------|-------|
| 64,000 `xmlns:*` on one element, 1.15 MB, streaming C14N | 10.8 s | 42 ms |
| `verify()` on that document with a forged signature | 10.7 s, then `Invalid` | 50 ms, then `Invalid` |

A sender needs no key to make a verifier spend ten seconds per megabyte.

## Decision

Track the prefixes declared on the current start tag in `ElemNsSeen`: a short
list scanned linearly for the first 16 declarations, backed by an
`FxHashSet<&str>` that takes over beyond that. The set is cleared per element
and only touched when it has been used, so ordinary elements, which carry a
handful of declarations, pay nothing extra and allocate nothing.

Both places that parse a start tag use it: the root element in
`try_stream_canonicalize_with_threshold` and every other element in
`run_stream_segment`.

## Alternatives Considered

### Option A: Reuse the per-slot epoch marker in `StreamNs`

`StreamNs` already has a generation-tagged `decl_seen_epoch` array used when
emitting declarations. Reusing it would avoid a second structure, but the
repeated-declaration check runs *before* the prefix is interned (interning is
part of `push_inscope`, which must not happen for a rejected tag), and the
`xml` prefix is never interned at all. Threading that through would have
changed the order of operations on the hot path for no measurable gain.

### Option B: Cap the number of attributes per element

Rejected as the fix. A cap is a policy that legitimate documents can exceed,
and with a linear algorithm it is not needed for the streaming path. It
remains an option for the DOM path; see below.

### Option C: Always use a hash set

Rejected. Hashing every prefix on every element is slower than scanning two or
three entries, and this is the hottest loop in the scanner.

## Consequences

### Positive

- Streaming C14N is linear in the size of a start tag.
- A forged document of this shape is rejected in milliseconds on the
  streaming path.

### Negative: the DOM path is still quadratic

This change does not cover documents that take the DOM path. uppsala's own
duplicate-attribute check is quadratic, for plain attributes as well as
namespace declarations: 64,000 attributes on one element (768 KB) take about
12.5 s to parse with uppsala 0.12.2. This predates the streaming scanner and is
unchanged from `main`.

An attacker can steer a document onto the DOM path, for example with a
`<!DOCTYPE>`, so verifiers that accept untrusted input should keep bounding
input size until the parser is fixed. The fix belongs in uppsala; a
per-element attribute cap in the verifier is the fallback if that is delayed.

### Neutral

- Behaviour is unchanged: a repeated prefix on one start tag still makes the
  scanner decline the document, and the DOM parser then reports the error.

## Validation

- `elem_ns_seen_switches_to_hash_set_past_linear_limit` checks that the set
  takes over after the limit and that repeats are reported on both sides of
  it.
- `stream_handles_many_namespace_declarations_on_one_element` compares
  streaming and DOM output for 2,000 declarations on the root and on a child
  element, in Inclusive and Exclusive mode, and checks that a repeated prefix
  among them is refused.
- No wall-clock assertion is included, since those are unreliable in CI. The
  timings above were taken with a standalone release-mode harness.

## Location

- `crates/bergshamra-c14n/src/stream.rs`: `ElemNsSeen`,
  `run_stream_segment`, `try_stream_canonicalize_with_threshold`
