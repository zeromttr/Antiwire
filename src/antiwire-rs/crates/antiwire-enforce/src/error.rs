use firew_rs::Error as FirewError;

pub type Result<T> = std::result::Result<T, EnforceError>;

#[derive(Debug, thiserror::Error)]
pub enum EnforceError {
    #[error("firewall backend error: {0}")]
    Firewall(#[from] FirewError),
    #[error("firewall state is inconsistent: {0}")]
    Inconsistent(String),
    #[error("invalid enforcement operation: {0}")]
    InvalidOp(String),
    #[error("firewall filter is not started")]
    NotStarted,
    #[error("firewall filter is already started")]
    AlreadyStarted,
    #[error("firewall worker unavailable: {0}")]
    WorkerUnavailable(String),
    /// The worker was closed at shutdown and installs nothing more.
    #[error("firewall enforcement has shut down")]
    Closed,
}

impl EnforceError {
    #[must_use]
    pub fn is_inconsistent(&self) -> bool {
        matches!(self, Self::Inconsistent(_))
            || matches!(self, Self::Firewall(error) if matches!(error.kind(), firew_rs::ErrorKind::PartialMutation | firew_rs::ErrorKind::RollbackFailed))
    }
}
