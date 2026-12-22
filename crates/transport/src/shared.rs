//! Provides [`Shared`], for sharing pinned, pollable resources.
//!
//! The number of trait implementations may grow over time, as we need them.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use futures_core::Stream;
use futures_sink::Sink;
use parking_lot::Mutex;

use crate::PinnableMutex;

/// A pinned, shared wrapper around some value
///
/// [`Shared`] is intended to be used for sharing pollable resources that must be pinned.
/// Internally, it uses [`PinnableMutex`], to benefit from [`parking_lot::Mutex`] performance
/// under low-contention (typical for network resources).
///
/// Note that it’s not desirable to use [`tokio::sync::Mutex`], because we are never holding the
/// mutex guard across await points.
///
/// Recommended reads on the topic:
/// - <https://ryhl.io/blog/async-what-is-blocking/>
/// - <https://tokio.rs/tokio/tutorial/shared-state>
///
/// Several handles may write at the same time, from different tasks. A sink only remembers the last
/// waker it was polled with, so every handle that waits to write is remembered here and all of them
/// are woken. There is no such support for reading: one handle at a time may do it.
pub struct Shared<T> {
    inner: Pin<Arc<PinnableMutex<T>>>,
    writers: Arc<Writers>,
    id: usize,
}

/// The handles that wait to write.
#[derive(Default)]
struct Writers {
    next_id: AtomicUsize,
    waiting: Mutex<Vec<(usize, Waker)>>,
}

impl Writers {
    fn next_id(&self) -> usize {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn forget(&self, id: usize) {
        self.waiting.lock().retain(|(other, _)| *other != id);
    }
}

impl Wake for Writers {
    fn wake(self: Arc<Self>) {
        // Released before waking: a waker may poll right away.
        let waiting = std::mem::take(&mut *self.waiting.lock());
        for (_, waker) in waiting {
            waker.wake();
        }
    }
}

impl<T> Shared<T> {
    pub fn new(stream: T) -> Self {
        let writers = Arc::new(Writers::default());
        Self {
            inner: Arc::pin(PinnableMutex::new(stream)),
            id: writers.next_id(),
            writers,
        }
    }

    #[must_use]
    pub fn shared(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            id: self.writers.next_id(),
            writers: Arc::clone(&self.writers),
        }
    }

    /// Polls the inner value for writing, with a waker that wakes every waiting handle.
    fn poll_write_with<R>(
        &self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<R>,
    ) -> Poll<R> {
        let mut inner = self.inner.as_ref().lock();
        self.writers.forget(self.id);
        // Before polling: the wake-up may come from another thread during the poll.
        self.writers.waiting.lock().push((self.id, cx.waker().clone()));
        let waker = Waker::from(Arc::clone(&self.writers));
        let result = poll(inner.as_mut(), &mut Context::from_waker(&waker));
        if result.is_ready() {
            self.writers.forget(self.id);
        }
        result
    }
}

impl<S, T> Stream for Shared<S>
where
    S: Stream<Item = T>,
{
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_ref().lock().as_mut().poll_next(cx)
    }
}

impl<S, T, E> Sink<T> for Shared<S>
where
    S: Sink<T, Error = E>,
{
    type Error = E;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_write_with(cx, |inner, cx| inner.poll_ready(cx))
    }

    fn start_send(self: Pin<&mut Self>, item: T) -> Result<(), Self::Error> {
        self.inner.as_ref().lock().as_mut().start_send(item)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_write_with(cx, |inner, cx| inner.poll_flush(cx))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_write_with(cx, |inner, cx| inner.poll_close(cx))
    }
}

impl<T> Drop for Shared<T> {
    fn drop(&mut self) {
        self.writers.forget(self.id);
    }
}
