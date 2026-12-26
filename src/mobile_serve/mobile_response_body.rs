use bytes::Bytes;
use hyper::body::Body;
use hyper::body::Frame;
use hyper::body::SizeHint;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use tokio::sync::mpsc::Receiver;

/// HTTP response body supporting both buffered JSON responses and bounded-memory file streams.
#[derive(Debug)]
pub enum MobileResponseBody {
    /// Buffered body sent in one frame.
    Full(Option<Bytes>),
    /// Streaming body fed from a background file reader with backpressure.
    Stream {
        rx: Receiver<std::io::Result<Bytes>>,
        remaining: Option<u64>,
    },
}

impl MobileResponseBody {
    /// Construct an empty response body.
    #[must_use]
    pub const fn empty() -> Self {
        Self::Full(None)
    }

    /// Construct a buffered response body.
    #[must_use]
    pub const fn full(bytes: Bytes) -> Self {
        Self::Full(Some(bytes))
    }

    /// Construct a streaming response body with an optional exact byte length.
    #[must_use]
    pub const fn stream(rx: Receiver<std::io::Result<Bytes>>, size: Option<u64>) -> Self {
        Self::Stream {
            rx,
            remaining: size,
        }
    }
}

impl Body for MobileResponseBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(slot) => Poll::Ready(slot.take().map(|bytes| Ok(Frame::data(bytes)))),
            Self::Stream { rx, remaining } => match rx.poll_recv(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(Ok(bytes))) => {
                    if let Some(left) = remaining.as_mut() {
                        *left = left.saturating_sub(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                    }
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                }
                Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(slot) => slot.is_none(),
            Self::Stream { .. } => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(bytes)) => {
                SizeHint::with_exact(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            }
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream {
                remaining: Some(left),
                ..
            } => SizeHint::with_exact(*left),
            Self::Stream {
                remaining: None, ..
            } => SizeHint::default(),
        }
    }
}
