//! Error types.

use crate::policy::PolicyError;

/// A layer or step that could not be applied. The program is not started.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error)]
#[error("{layer}: {message}")]
pub struct SetupError {
    /// The layer or step that failed.
    pub layer: String,
    /// What went wrong.
    pub message: String,
}

impl SetupError {
    /// Builds an error for `layer`.
    pub fn new(layer: impl std::fmt::Display, message: impl std::fmt::Display) -> Self {
        SetupError {
            layer: layer.to_string(),
            message: message.to_string(),
        }
    }

    /// Returns a closure that wraps any displayable error for `layer`.
    pub fn from<E: std::fmt::Display>(
        layer: impl std::fmt::Display + Copy,
    ) -> impl Fn(E) -> SetupError {
        move |e| SetupError::new(layer, e)
    }
}

/// Everything that can go wrong when running a sandbox.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The policy is invalid.
    #[error("policy: {0}")]
    Policy(#[from] PolicyError),
    /// A layer could not be applied, so the program was not started.
    #[error("sandbox setup failed, program not started: {0}")]
    Setup(#[from] SetupError),
    /// The host cannot run sandboxes at all.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// An I/O error in the parent process.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The helper process misbehaved.
    #[error("sandbox helper: {0}")]
    Helper(String),
}
