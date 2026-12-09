#![forbid(unsafe_code)]

//! High-throughput C14N-to-digest sinks for XML-DSig signing and verification.
//!
//! - Uses concrete [`bergshamra_crypto::digest::DigestContext`] (no heap box or
//!   vtable indirection).
//! - For documents below [`PIPELINE_THRESHOLD`], batches C14N writes into a
//!   64 KiB buffer on the calling thread.
//! - For large documents (`>= 512 KiB`, such as multi-megabyte SAML federations),
//!   overlaps C14N production and hardware-accelerated hashing (SHA-NI / AVX2)
//!   across two threads using a fixed pool of recycled 128 KiB buffers.

use bergshamra_c14n::C14nSink;
use bergshamra_core::Error;
use bergshamra_crypto::digest::DigestContext;
use std::sync::mpsc::{self, Receiver, SyncSender};

/// Inputs at or above this byte length use the 2-thread pipelined hasher.
pub(crate) const PIPELINE_THRESHOLD: usize = 512 * 1024;
const INLINE_BUF_CAPACITY: usize = 64 * 1024;
const INLINE_MIN_BUF_CAPACITY: usize = 1024;
const INLINE_UNKNOWN_BUF_CAPACITY: usize = 4096;
const PIPE_CHUNK_CAPACITY: usize = 96 * 1024;
const PIPE_POOL_BUFFERS: usize = 16;

/// Estimate the byte length of a same-document reference's target for sizing
/// digest buffers and deciding whether to spawn the pipelined hashing thread.
///
/// When `resolved_node` is present (`#id` / `#xpointer(id(...))`), uses that
/// subtree's serialized size hint rather than the entire document so small
/// references inside large documents stay on the single-threaded inline path.
pub(crate) fn reference_digest_size_hint(
    doc: &uppsala::Document<'_>,
    resolved_node: Option<uppsala::NodeId>,
) -> usize {
    match resolved_node {
        Some(node) => {
            let hint = doc.node_serialized_size_hint(node);
            if hint > 0 {
                hint
            } else if doc.document_element() == Some(node) {
                let root_hint = doc.node_serialized_size_hint(doc.root());
                if root_hint > 0 {
                    root_hint
                } else {
                    doc.input_text().len()
                }
            } else {
                0
            }
        }
        None => {
            let root_hint = doc.node_serialized_size_hint(doc.root());
            if root_hint > 0 {
                root_hint
            } else {
                doc.input_text().len()
            }
        }
    }
}

/// Single-threaded buffered digest sink for small/medium inputs.
pub(crate) struct BufferedDigestSink {
    ctx: DigestContext,
    buf: Vec<u8>,
}

impl BufferedDigestSink {
    #[cfg(test)]
    pub(crate) const BUFFER_CAPACITY: usize = INLINE_BUF_CAPACITY;

    #[cfg(test)]
    pub(crate) fn new(digest_uri: &str) -> Result<Self, Error> {
        Self::with_size_hint(digest_uri, INLINE_BUF_CAPACITY)
    }

    pub(crate) fn with_size_hint(digest_uri: &str, size_hint: usize) -> Result<Self, Error> {
        let initial_cap = if size_hint == 0 {
            INLINE_UNKNOWN_BUF_CAPACITY
        } else {
            size_hint.clamp(INLINE_MIN_BUF_CAPACITY, INLINE_BUF_CAPACITY)
        };
        Ok(Self {
            ctx: DigestContext::from_uri(digest_uri)?,
            buf: Vec::with_capacity(initial_cap),
        })
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.buf.capacity()
    }

    #[inline]
    fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.ctx.update(&self.buf);
            self.buf.clear();
        }
    }

    pub(crate) fn finalize(mut self) -> Result<Vec<u8>, Error> {
        self.flush();
        self.ctx.finalize()
    }
}

impl C14nSink for BufferedDigestSink {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= INLINE_BUF_CAPACITY {
            self.flush();
            self.ctx.update(bytes);
            return;
        }
        if self.buf.len() + bytes.len() > INLINE_BUF_CAPACITY {
            self.flush();
        }
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    fn write_byte(&mut self, byte: u8) {
        if self.buf.len() == INLINE_BUF_CAPACITY {
            self.flush();
        }
        self.buf.push(byte);
    }
}

/// Pipelined producer sink that hands full 128 KiB chunks to a dedicated
/// hashing thread and recycles emptied buffers without per-chunk allocation.
pub(crate) struct PipelinedDigestSink {
    current: Vec<u8>,
    to_hasher: SyncSender<Vec<u8>>,
    recycle: Receiver<Vec<u8>>,
}

impl PipelinedDigestSink {
    #[inline]
    fn flush_chunk(&mut self) {
        if self.current.is_empty() {
            return;
        }
        let next = self
            .recycle
            .recv()
            .unwrap_or_else(|_| Vec::with_capacity(PIPE_CHUNK_CAPACITY));
        let full = std::mem::replace(&mut self.current, next);
        let _ = self.to_hasher.send(full);
    }
}

impl C14nSink for PipelinedDigestSink {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let space = PIPE_CHUNK_CAPACITY.saturating_sub(self.current.len());
            if space == 0 {
                self.flush_chunk();
                continue;
            }
            let take = bytes.len().min(space);
            self.current.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.current.len() >= PIPE_CHUNK_CAPACITY {
                self.flush_chunk();
            }
        }
    }

    #[inline]
    fn write_byte(&mut self, byte: u8) {
        if self.current.len() >= PIPE_CHUNK_CAPACITY {
            self.flush_chunk();
        }
        self.current.push(byte);
    }
}

/// Run `produce_inline` or `produce_pipelined` depending on `size_hint`,
/// returning `(digest_bytes, producer_result)`.
pub(crate) fn compute_digest_streaming<R, FI, FP>(
    digest_uri: &str,
    size_hint: usize,
    produce_inline: FI,
    produce_pipelined: FP,
) -> Result<(Vec<u8>, R), Error>
where
    FI: FnOnce(&mut BufferedDigestSink) -> Result<R, Error>,
    FP: FnOnce(&mut PipelinedDigestSink) -> Result<R, Error>,
{
    if size_hint < PIPELINE_THRESHOLD {
        let mut sink = BufferedDigestSink::with_size_hint(digest_uri, size_hint)?;
        let res = produce_inline(&mut sink)?;
        let digest = sink.finalize()?;
        return Ok((digest, res));
    }

    let mut ctx = DigestContext::from_uri(digest_uri)?;
    std::thread::scope(|scope| {
        let (to_hasher_tx, to_hasher_rx) = mpsc::sync_channel::<Vec<u8>>(PIPE_POOL_BUFFERS);
        let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(PIPE_POOL_BUFFERS);

        // Pre-allocate buffer pool: 1 active + (PIPE_POOL_BUFFERS - 1) in recycle channel.
        let initial = Vec::with_capacity(PIPE_CHUNK_CAPACITY);
        for _ in 1..PIPE_POOL_BUFFERS {
            let _ = recycle_tx.send(Vec::with_capacity(PIPE_CHUNK_CAPACITY));
        }

        let hasher = scope.spawn(move || -> Result<Vec<u8>, Error> {
            while let Ok(mut chunk) = to_hasher_rx.recv() {
                ctx.update(&chunk);
                chunk.clear();
                let _ = recycle_tx.send(chunk);
            }
            ctx.finalize()
        });

        let mut sink = PipelinedDigestSink {
            current: initial,
            to_hasher: to_hasher_tx,
            recycle: recycle_rx,
        };
        let prod_res = produce_pipelined(&mut sink);
        if prod_res.is_ok() {
            sink.flush_chunk();
        }
        // Dropping `sink` closes `to_hasher`, signalling the hasher thread to finish.
        drop(sink);

        let digest_res = hasher
            .join()
            .map_err(|_| Error::Crypto("pipelined digest worker panicked".into()))?;
        let res = prod_res?;
        let digest = digest_res?;
        Ok((digest, res))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bergshamra_core::algorithm;
    use std::time::Duration;

    /// Run `f` on its own thread so a pipeline deadlock fails the test instead
    /// of hanging the whole test binary.
    fn with_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(60))
            .expect("pipelined digest did not finish (deadlock or worker panic)")
    }

    /// Deterministic, non-repeating-per-chunk byte stream so reordered,
    /// dropped or duplicated chunks change the digest.
    fn pattern(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    /// Feed `data` through a mix of `write_byte` and `write` calls whose sizes
    /// sit below, at, and above the chunk capacity.
    fn mixed_writes<S: C14nSink>(sink: &mut S, data: &[u8]) {
        let sizes = [
            1,
            7,
            PIPE_CHUNK_CAPACITY - 1,
            0,
            PIPE_CHUNK_CAPACITY,
            3,
            PIPE_CHUNK_CAPACITY + 1,
            2 * PIPE_CHUNK_CAPACITY + 513,
            4096,
            INLINE_BUF_CAPACITY,
        ];
        let mut rest = data;
        let mut turn = 0usize;
        while !rest.is_empty() {
            if turn.is_multiple_of(3) {
                sink.write_byte(rest[0]);
                rest = &rest[1..];
            } else {
                let take = sizes[turn % sizes.len()].min(rest.len());
                sink.write(&rest[..take]);
                rest = &rest[take..];
            }
            turn += 1;
        }
    }

    #[test]
    fn pipelined_mixed_writes_match_one_shot_digest() {
        // Several times the buffer pool, so every buffer is recycled.
        let len = 3 * PIPE_POOL_BUFFERS * PIPE_CHUNK_CAPACITY + 12_345;
        assert!(len >= PIPELINE_THRESHOLD);
        for uri in [algorithm::SHA1, algorithm::SHA256, algorithm::SHA512] {
            let data = pattern(len);
            let expected = bergshamra_crypto::digest::digest(uri, &data).unwrap();
            let (digest, written) = with_timeout(move || {
                compute_digest_streaming(
                    uri,
                    PIPELINE_THRESHOLD,
                    |_inline| -> Result<usize, Error> {
                        panic!("size_hint at the threshold must take the pipelined branch")
                    },
                    |sink| {
                        mixed_writes(sink, &data);
                        Ok(data.len())
                    },
                )
            })
            .unwrap();
            assert_eq!(written, len);
            assert_eq!(digest, expected, "{uri}");
        }
    }

    #[test]
    fn pipelined_and_inline_branches_agree_at_chunk_boundaries() {
        for len in [
            0,
            1,
            PIPE_CHUNK_CAPACITY - 1,
            PIPE_CHUNK_CAPACITY,
            PIPE_CHUNK_CAPACITY + 1,
            PIPE_POOL_BUFFERS * PIPE_CHUNK_CAPACITY,
            PIPE_POOL_BUFFERS * PIPE_CHUNK_CAPACITY + 1,
        ] {
            let data = pattern(len);
            let expected = bergshamra_crypto::digest::digest(algorithm::SHA256, &data).unwrap();

            let inline_data = data.clone();
            let (inline, ()) = compute_digest_streaming(
                algorithm::SHA256,
                PIPELINE_THRESHOLD - 1,
                |sink| {
                    mixed_writes(sink, &inline_data);
                    Ok(())
                },
                |_pipelined| -> Result<(), Error> {
                    panic!("size_hint below the threshold must take the inline branch")
                },
            )
            .unwrap();
            assert_eq!(inline, expected, "inline, len {len}");

            let (pipelined, ()) = with_timeout(move || {
                compute_digest_streaming(
                    algorithm::SHA256,
                    usize::MAX,
                    |_inline| -> Result<(), Error> { panic!("expected the pipelined branch") },
                    |sink| {
                        mixed_writes(sink, &data);
                        Ok(())
                    },
                )
            })
            .unwrap();
            assert_eq!(pipelined, expected, "pipelined, len {len}");
        }
    }

    #[test]
    fn pipelined_producer_error_shuts_down_the_hasher() {
        // Fail before any write, mid-chunk, and after cycling the whole pool.
        for written_before_error in [
            0,
            17,
            PIPE_CHUNK_CAPACITY + 1,
            3 * PIPE_POOL_BUFFERS * PIPE_CHUNK_CAPACITY + 5,
        ] {
            let result = with_timeout(move || {
                compute_digest_streaming(
                    algorithm::SHA256,
                    PIPELINE_THRESHOLD,
                    |_inline| -> Result<(), Error> { panic!("expected the pipelined branch") },
                    |sink| -> Result<(), Error> {
                        mixed_writes(sink, &pattern(written_before_error));
                        Err(Error::XmlStructure("producer failed".into()))
                    },
                )
            });
            assert!(
                matches!(&result, Err(Error::XmlStructure(msg)) if msg == "producer failed"),
                "{written_before_error} bytes before error: {result:?}"
            );
        }
    }

    #[test]
    fn pipelined_branch_rejects_unknown_digest_before_producing() {
        let result = compute_digest_streaming(
            "urn:not-a-digest",
            PIPELINE_THRESHOLD,
            |_inline| -> Result<(), Error> { panic!("producer must not run") },
            |_pipelined| -> Result<(), Error> { panic!("producer must not run") },
        );
        assert!(result.is_err());
    }

    #[test]
    fn reference_digest_size_hint_uses_resolved_subtree_not_whole_doc() {
        let big_body = "a".repeat(PIPELINE_THRESHOLD + 64 * 1024);
        let xml = format!(
            r#"<Root Id="root"><Small Id="small">hello</Small><Big Id="big">{big_body}</Big></Root>"#
        );
        let doc = uppsala::parse(&xml).expect("parse large doc");
        let root_elem = doc.document_element().expect("root element");
        let children = doc.children(root_elem);
        let small = children[0];
        let big = children[1];

        // Whole-document and large-subtree hints stay >= PIPELINE_THRESHOLD,
        // while the tiny `#small` subtree stays at its ~30-byte source length.
        let whole_hint = reference_digest_size_hint(&doc, None);
        let small_hint = reference_digest_size_hint(&doc, Some(small));
        let big_hint = reference_digest_size_hint(&doc, Some(big));

        assert!(whole_hint >= PIPELINE_THRESHOLD, "whole_hint={whole_hint}");
        assert!(big_hint >= PIPELINE_THRESHOLD, "big_hint={big_hint}");
        assert!(
            small_hint > 0 && small_hint < 128,
            "small subtree hint must reflect subtree size, got {small_hint}"
        );

        // Once the document is mutated (invalidating parsed source ranges),
        // a non-root `#id` subtree must NOT fall back to the whole document size.
        let mut mutated = uppsala::parse(&xml).expect("parse large doc");
        let m_root = mutated.document_element().expect("root element");
        let m_small = mutated.children(m_root)[0];
        let extra = mutated.create_element(uppsala::QName::local("Extra"));
        mutated.append_child(m_root, extra);

        assert_eq!(reference_digest_size_hint(&mutated, Some(m_small)), 0);
        assert!(reference_digest_size_hint(&mutated, None) >= PIPELINE_THRESHOLD);
        assert!(reference_digest_size_hint(&mutated, Some(m_root)) >= PIPELINE_THRESHOLD);
    }

    #[test]
    fn buffered_digest_sink_sizes_buffer_to_hint_and_handles_larger_output() {
        let mut small_sink = BufferedDigestSink::with_size_hint(algorithm::SHA256, 64).unwrap();
        assert!(
            small_sink.buffer_capacity() < BufferedDigestSink::BUFFER_CAPACITY,
            "small hint should not pre-allocate full 64 KiB buffer (got {})",
            small_sink.buffer_capacity()
        );

        // Even if actual written data exceeds the small initial hint and buffer
        // capacity, the sink must grow/flush and match the one-shot digest.
        let data = pattern(INLINE_BUF_CAPACITY + 12_345);
        mixed_writes(&mut small_sink, &data);
        let got = small_sink.finalize().unwrap();
        let expected = bergshamra_crypto::digest::digest(algorithm::SHA256, &data).unwrap();
        assert_eq!(got, expected);
    }
}
