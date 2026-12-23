//! The bytes received from the peer for a channel, until the target takes them.

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use jmux_proto::{ChannelOpen, DistantChannelId, Message};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::MessageSender;

/// The window given to the peer for each channel: what it may send before the target takes it.
pub(crate) const RECEIVE_WINDOW_SIZE: u32 = ChannelOpen::DEFAULT_INITIAL_WINDOW_SIZE;

/// How much the target takes before the peer is told, so that it is not told for every packet.
const WINDOW_ADJUSTMENT_THRESHOLD: usize = 64 * 1024;

/// Packets are gathered in blocks of this size, so that small ones do not cost more memory than what they carry.
const BLOCK_SIZE: usize = 16 * 1024;

/// Creates the queue of a channel.
pub(crate) fn receive_queue(distant_id: DistantChannelId) -> (QueueSender, QueueReceiver) {
    let queue = Arc::new(Queue {
        state: Mutex::new(State::default()),
        data_available: Notify::new(),
        space_available: Notify::new(),
    });
    let sender = QueueSender(Arc::clone(&queue));
    let receiver = QueueReceiver {
        queue,
        distant_id,
        taken: 0,
    };
    (sender, receiver)
}

#[derive(Debug, Default)]
struct State {
    blocks: VecDeque<BytesMut>,
    /// The bytes received that the target did not take yet, those being written included.
    held: usize,
    /// Nothing more is received for the channel, whose ID the peer may give to another one.
    sender_dropped: bool,
    /// Nothing more is written to the target.
    receiver_dropped: bool,
}

#[derive(Debug)]
struct Queue {
    state: Mutex<State>,
    data_available: Notify,
    space_available: Notify,
}

/// Dropped when the peer sends nothing more: the receiver gets what is left, then `None`.
#[derive(Debug)]
pub(crate) struct QueueSender(Arc<Queue>);

impl QueueSender {
    /// Queues `data`, and returns whether the peer respected its window.
    ///
    /// The data is queued in any case. When the peer did not respect its window, the caller must wait for
    /// [`Overrun::ended`] before it queues more, which is what bounds the memory a channel holds.
    pub(crate) fn push(&self, data: &Bytes) -> Result<(), Overrun> {
        let mut state = self.0.state.lock();

        if state.receiver_dropped {
            return Ok(());
        }

        match state.blocks.back_mut() {
            Some(block) if data.len() <= block.capacity() - block.len() => block.extend_from_slice(data),
            _ => {
                let mut block = BytesMut::with_capacity(BLOCK_SIZE.max(data.len()));
                block.extend_from_slice(data);
                state.blocks.push_back(block);
            }
        }
        state.held += data.len();
        let overrun = state.exceeds_window();
        drop(state);

        self.0.data_available.notify_one();

        if overrun {
            Err(Overrun(Arc::clone(&self.0)))
        } else {
            Ok(())
        }
    }
}

impl Drop for QueueSender {
    fn drop(&mut self) {
        self.0.state.lock().sender_dropped = true;
        self.0.data_available.notify_one();
        self.0.space_available.notify_one();
    }
}

impl State {
    fn exceeds_window(&self) -> bool {
        self.held > usize::try_from(RECEIVE_WINDOW_SIZE).expect("u32-to-usize")
    }
}

/// The peer sent more than the window of a channel.
#[derive(Debug)]
pub(crate) struct Overrun(Arc<Queue>);

impl Overrun {
    /// Waits until the target took enough, or until the channel ends.
    pub(crate) async fn ended(&self) {
        loop {
            let space_available = self.0.space_available.notified();
            {
                let state = self.0.state.lock();
                if state.sender_dropped || state.receiver_dropped || !state.exceeds_window() {
                    return;
                }
            }
            space_available.await;
        }
    }
}

#[derive(Debug)]
pub(crate) struct QueueReceiver {
    queue: Arc<Queue>,
    distant_id: DistantChannelId,
    /// The bytes the target took since the peer was last told.
    taken: usize,
}

impl QueueReceiver {
    /// The next bytes to write to the target, or `None` once there will be no more.
    pub(crate) async fn recv(&mut self) -> Option<BytesMut> {
        loop {
            {
                let mut state = self.queue.state.lock();
                if let Some(block) = state.blocks.pop_front() {
                    return Some(block);
                }
                if state.sender_dropped {
                    return None;
                }
            }
            self.queue.data_available.notified().await;
        }
    }

    /// Reports that the target took `size` bytes, which the peer may send again.
    pub(crate) async fn taken(&mut self, size: usize, msg_to_send_tx: &MessageSender) {
        self.queue.state.lock().held -= size;
        self.queue.space_available.notify_one();
        self.taken += size;

        if self.taken < WINDOW_ADJUSTMENT_THRESHOLD {
            return;
        }

        // Failing to reserve means that the tunnel is closed.
        let Ok(permit) = msg_to_send_tx.reserve().await else {
            return;
        };

        // The sender is dropped before the CLOSE message is queued. Under the lock, the adjustment comes before that
        // message or not at all, so it cannot reach another channel that reuses the ID.
        let state = self.queue.state.lock();
        if !state.sender_dropped {
            let adjustment = u32::try_from(self.taken).expect("the window is a u32, and a packet fits in what is left");
            permit.send(Message::window_adjust(self.distant_id, adjustment));
        }
        drop(state);
        self.taken = 0;
    }
}

impl Drop for QueueReceiver {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock();
        state.receiver_dropped = true;
        state.blocks.clear();
        drop(state);
        self.queue.space_available.notify_one();
    }
}
