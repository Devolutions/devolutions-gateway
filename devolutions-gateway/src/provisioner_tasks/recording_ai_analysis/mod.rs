//! AI analysis (`recording.ai-analysis`): describes what the user did in one recorded session, and adds the result to
//! the session as a new log.
//!
//! The work goes in steps, keeping its files in a workspace folder:
//! 1. stream the terminal recordings into transcript chunk files (`chunk-NNNN.txt`), see [`transcript`];
//! 2. save what the AI answered for each chunk as a checkpoint (`chunk-NNNN.json`), see [`checkpoint`];
//! 3. merge the checkpoints into a `.slog` file, see [`slog`].

mod checkpoint;
mod slog;
mod transcript;
