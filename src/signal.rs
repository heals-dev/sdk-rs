use std::time::SystemTime;

use crate::{Error, fingerprint, json, pb};

/// How bad a signal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Severity {
    Debug,
    Info,
    Warning,
    #[default]
    Error,
    Critical,
}

/// Something that went wrong, or a vital sign. The same kind, source and
/// subject make the same fingerprint, so repeats become one incident.
#[derive(Debug, Clone)]
pub struct Signal {
    kind: String,
    source: String,
    subject: String,
    severity: Severity,
    data: serde_json::Map<String, serde_json::Value>,
    at: Option<SystemTime>,
}

impl Signal {
    /// A signal of `kind` (crash, vital, telemetry, log, …) from `source`.
    pub fn new(kind: impl Into<String>, source: impl Into<String>) -> Self {
        Signal {
            kind: kind.into(),
            source: source.into(),
            subject: String::new(),
            severity: Severity::default(),
            data: Default::default(),
            at: None,
        }
    }

    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    /// Small JSON-like data; keep it free of secrets.
    pub fn data(mut self, key: impl Into<String>, value: impl Into<serde_json::Value>) -> Self {
        self.data.insert(key.into(), value.into());
        self
    }

    pub fn at(mut self, at: SystemTime) -> Self {
        self.at = Some(at);
        self
    }

    pub(crate) fn wire(&self, patient: &str) -> Result<pb::Signal, Error> {
        if self.kind.is_empty() || self.source.is_empty() {
            return Err(Error::Signal("a signal needs a kind and a source".into()));
        }
        let severity = match self.severity {
            Severity::Debug => pb::Severity::Debug,
            Severity::Info => pb::Severity::Info,
            Severity::Warning => pb::Severity::Warning,
            Severity::Error => pb::Severity::Error,
            Severity::Critical => pb::Severity::Critical,
        };
        Ok(pb::Signal {
            id: crate::new_id(),
            source: self.source.clone(),
            r#type: format!("heals.signal.{}", self.kind),
            subject: self.subject.clone(),
            time: Some(self.at.unwrap_or_else(SystemTime::now).into()),
            data: Some(json::to_struct(&self.data)),
            patient: patient.to_string(),
            severity: severity as i32,
            fingerprint: fingerprint::of(patient, &self.kind, &self.source, &self.subject),
        })
    }
}
