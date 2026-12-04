use std::pin::Pin;
use std::time::Duration;

use anyhow::Context as _;
use futures_util::{Stream, StreamExt as _};

use super::message::ServerMessage;
use crate::normalizer::{NormalizedSession, SegmentEvent};
use crate::session::ShadowProtocolVersion;

// The normalizer drops a request without telling us, for example while output is still queued, so we ask again
// while we wait.
const KEY_FRAME_RETRY_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SegmentState {
    AwaitingBegin { next_sequence: u64 },
    Streaming { next_sequence: u64 },
    Ended,
}

pub(super) struct SessionSegments<S> {
    inner: Pin<Box<S>>,
    state: SegmentState,
    version: ShadowProtocolVersion,
}

impl<S> SessionSegments<S>
where
    S: Stream<Item = anyhow::Result<SegmentEvent>>,
{
    pub(super) fn new(inner: S, version: ShadowProtocolVersion) -> Self {
        Self {
            inner: Box::pin(inner),
            state: SegmentState::AwaitingBegin { next_sequence: 0 },
            version,
        }
    }

    pub(super) fn into_inner(self) -> S
    where
        S: Unpin,
    {
        *Pin::into_inner(self.inner)
    }

    pub(super) fn version(&self) -> ShadowProtocolVersion {
        self.version
    }

    /// # Cancel safety
    ///
    /// Cancel-safe: it only awaits the next event, and updates its state right after receiving one.
    pub(super) async fn next(&mut self) -> anyhow::Result<ServerMessage> {
        anyhow::ensure!(self.state != SegmentState::Ended, "segment stream already ended");

        loop {
            let Some(event) = self.inner.as_mut().next().await else {
                anyhow::ensure!(
                    matches!(self.state, SegmentState::AwaitingBegin { .. }),
                    "segment stream ended inside a segment"
                );
                return Ok(ServerMessage::StreamEnded);
            };

            match event? {
                SegmentEvent::Begin(info) => {
                    let SegmentState::AwaitingBegin { next_sequence } = self.state else {
                        anyhow::bail!("segment began before the previous segment ended");
                    };
                    anyhow::ensure!(
                        info.sequence == next_sequence,
                        "segment sequence is not contiguous: expected {next_sequence}, got {}",
                        info.sequence
                    );
                    self.state = SegmentState::Streaming {
                        next_sequence: next_sequence.checked_add(1).context("segment sequence overflow")?,
                    };
                    debug!(
                        sequence = info.sequence,
                        width = info.width,
                        height = info.height,
                        "Segment begin"
                    );
                    if info.sequence > 0 {
                        return Ok(ServerMessage::SegmentStarted);
                    }
                }
                SegmentEvent::Data(data) => {
                    anyhow::ensure!(
                        matches!(self.state, SegmentState::Streaming { .. }),
                        "segment data arrived outside a segment"
                    );
                    debug!(bytes = data.len(), "Segment data");
                    return Ok(ServerMessage::Chunk(data));
                }
                SegmentEvent::End => {
                    let SegmentState::Streaming { next_sequence } = self.state else {
                        anyhow::bail!("segment ended outside a segment");
                    };
                    debug!("Segment end");
                    if self.version == ShadowProtocolVersion::V1 {
                        // A V1 client cannot switch to another output segment, so its stream ends at the first boundary.
                        self.state = SegmentState::Ended;
                        return Ok(ServerMessage::StreamEnded);
                    }
                    self.state = SegmentState::AwaitingBegin { next_sequence };
                }
            }
        }
    }
}

impl SessionSegments<NormalizedSession> {
    /// Answers with new data when it is ready, and otherwise asks the normalizer for a synthetic key frame.
    pub(super) async fn next_or_key_frame(&mut self) -> anyhow::Result<ServerMessage> {
        // A request sent before the byte budget allows a key frame is dropped. Waiting for the budget itself,
        // not for the next retry, lets small key frames come as fast as the budget allows.
        let mut request_at = tokio::time::Instant::now();
        if let Some(allowed_at) = self.inner.next_key_frame_allowed_at() {
            request_at = request_at.max(allowed_at.into());
        }
        let response = loop {
            tokio::select! {
                biased;
                response = self.next() => break response,
                () = tokio::time::sleep_until(request_at) => {
                    self.inner.request_key_frame();
                    request_at = tokio::time::Instant::now() + KEY_FRAME_RETRY_INTERVAL;
                }
            }
        };
        self.inner.key_frame_answered();
        response
    }
}
