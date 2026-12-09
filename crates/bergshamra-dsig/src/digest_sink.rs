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
const PIPE_CHUNK_CAPACITY: usize = 96 * 1024;
const PIPE_POOL_BUFFERS: usize = 16;

/// Single-threaded buffered digest sink for small/medium inputs.
pub(crate) struct BufferedDigestSink {
    ctx: DigestContext,
    buf: Vec<u8>,
}

impl BufferedDigestSink {
    #[cfg(test)]
    pub(crate) const BUFFER_CAPACITY: usize = INLINE_BUF_CAPACITY;

    pub(crate) fn new(digest_uri: &str) -> Result<Self, Error> {
        Ok(Self {
            ctx: DigestContext::from_uri(digest_uri)?,
            buf: Vec::with_capacity(INLINE_BUF_CAPACITY),
        })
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
        let mut sink = BufferedDigestSink::new(digest_uri)?;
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
