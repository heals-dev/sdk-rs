use std::fmt;

/// What can go wrong setting up or using a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The configuration is incomplete or invalid.
    Config(String),
    /// A pinned healer key file can't be read.
    Keys(String),
    /// Mutual TLS files can't be loaded.
    Tls(String),
    /// A remedy is invalid, or registered at the wrong time.
    Remedy(String),
    /// A signal is invalid.
    Signal(String),
    /// The probe isn't started.
    NotStarted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(m) => write!(f, "heals: config: {m}"),
            Error::Keys(m) => write!(f, "heals: healer keys: {m}"),
            Error::Tls(m) => write!(f, "heals: tls: {m}"),
            Error::Remedy(m) => write!(f, "heals: remedy: {m}"),
            Error::Signal(m) => write!(f, "heals: signal: {m}"),
            Error::NotStarted => write!(f, "heals: start the probe before reporting signals"),
        }
    }
}

impl std::error::Error for Error {}
