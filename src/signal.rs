use std::time::SystemTime;

use crate::{Error, fingerprint, json, pb};

/// How deep signal data may nest: the data object is level 1, each object
/// or array in it one more. Deeper data is refused when reported.
pub const MAX_DATA_DEPTH: usize = 16;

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

    /// The signal as sent, or `None` when its data surely encodes to more
    /// than [`crate::MAX_SIGNAL_BYTES`]: it would be dropped, so it isn't
    /// converted at all.
    pub(crate) fn wire(&self, patient: &str) -> Result<Option<pb::Signal>, Error> {
        if self.kind.is_empty() || self.source.is_empty() {
            return Err(Error::Signal("a signal needs a kind and a source".into()));
        }
        if !json::within_depth(&self.data, MAX_DATA_DEPTH) {
            return Err(Error::Signal(format!(
                "data nests deeper than {MAX_DATA_DEPTH} levels"
            )));
        }
        if json::larger_than(&self.data, crate::MAX_SIGNAL_BYTES) {
            return Ok(None);
        }
        let severity = match self.severity {
            Severity::Debug => pb::Severity::Debug,
            Severity::Info => pb::Severity::Info,
            Severity::Warning => pb::Severity::Warning,
            Severity::Error => pb::Severity::Error,
            Severity::Critical => pb::Severity::Critical,
        };
        // NUL becomes U+FFFD in every string, as in the data: a store can
        // refuse NUL. The fingerprint is of the text as sent.
        let (kind, source, subject) = (
            json::no_nul(&self.kind),
            json::no_nul(&self.source),
            json::no_nul(&self.subject),
        );
        Ok(Some(pb::Signal {
            id: crate::new_id(),
            r#type: format!("heals.signal.{kind}"),
            time: Some(self.at.unwrap_or_else(SystemTime::now).into()),
            data: Some(json::to_struct(&self.data)),
            patient: patient.to_string(),
            severity: severity as i32,
            fingerprint: fingerprint::of(patient, &kind, &source, &subject),
            source,
            subject,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost_types::value::Kind;

    #[test]
    fn nul_becomes_a_replacement_character_in_every_string() {
        let s = Signal::new("cr\0sh", "w\0")
            .subject("or\0ders")
            .data("re\0ason", "bad\0input")
            .data("deep", serde_json::json!({"k\0": ["x\0"]}))
            .wire("p")
            .unwrap()
            .unwrap();
        let text = format!("{s:?}");
        assert!(!text.contains("\\0"), "{text}");
        assert_eq!(s.r#type, "heals.signal.cr\u{FFFD}sh");
        assert_eq!(
            (s.source.as_str(), s.subject.as_str()),
            ("w\u{FFFD}", "or\u{FFFD}ders")
        );
        let data = s.data.unwrap();
        assert_eq!(
            data.fields["re\u{FFFD}ason"].kind,
            Some(Kind::StringValue("bad\u{FFFD}input".into()))
        );
        let back = json::from_struct(Some(&data));
        assert_eq!(
            back["deep"],
            serde_json::json!({"k\u{FFFD}": ["x\u{FFFD}"]})
        );
    }

    #[test]
    fn data_deeper_than_the_limit_is_refused() {
        let nest = |levels: usize| {
            let mut v = serde_json::json!(1);
            for _ in 0..levels {
                v = serde_json::json!([v]);
            }
            v
        };
        // The data object is level 1, so MAX_DATA_DEPTH - 1 more fit.
        assert!(
            Signal::new("log", "w")
                .data("d", nest(MAX_DATA_DEPTH - 1))
                .wire("p")
                .is_ok()
        );
        assert!(matches!(
            Signal::new("log", "w")
                .data("d", nest(MAX_DATA_DEPTH))
                .wire("p"),
            Err(Error::Signal(_))
        ));
        // Far deeper is refused too, without looking all the way down.
        assert!(
            Signal::new("log", "w")
                .data("d", nest(1000))
                .wire("p")
                .is_err()
        );
    }
}
