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
    /// A signal of `kind` (crash, vital, telemetry, log, …) from `source`:
    /// names from the code, not a client's input (see the README on the
    /// buffer).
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

    /// When it happened. A time outside years 1 to 9999 (what a protobuf
    /// Timestamp can hold) is sent as the time it is reported instead.
    pub fn at(mut self, at: SystemTime) -> Self {
        self.at = Some(at);
        self
    }

    /// The signal as sent, or `None` when it surely encodes to more than
    /// [`crate::MAX_SIGNAL_BYTES`] (its kind, source, subject and data): it
    /// would be dropped, so it isn't copied or converted at all.
    pub(crate) fn wire(&self, patient: &str) -> Result<Option<pb::Signal>, Error> {
        if self.kind.is_empty() || self.source.is_empty() {
            return Err(Error::Signal("a signal needs a kind and a source".into()));
        }
        if !json::within_depth(&self.data, MAX_DATA_DEPTH) {
            return Err(Error::Signal(format!(
                "data nests deeper than {MAX_DATA_DEPTH} levels"
            )));
        }
        // Kind, source and subject are sent too: their length is charged
        // before they are copied, so a signal surely too large costs no copy
        // of any of them.
        let text = self.kind.len() + self.source.len() + self.subject.len();
        let Some(left) = crate::MAX_SIGNAL_BYTES.checked_sub(text) else {
            return Ok(None);
        };
        if json::larger_than(&self.data, left) {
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
            time: Some(timestamp(self.at)),
            data: Some(json::to_struct(&self.data)),
            patient: patient.to_string(),
            severity: severity as i32,
            fingerprint: fingerprint::of(patient, &kind, &source, &subject),
            source,
            subject,
        }))
    }
}

/// The earliest and latest seconds a protobuf Timestamp can hold
/// (0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z).
const TIMESTAMP_SECONDS: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;

/// Further from the epoch than any Timestamp can be (about 9,500 years):
/// a time this far isn't converted at all, since the conversion panics on
/// one 2^63 seconds or more before the epoch.
const FAR: std::time::Duration = std::time::Duration::from_secs(300_000_000_000);

/// `at` as a Timestamp; now when it is unset or out of range, so one bad
/// event time can't make the signal, or its batch, unusable for the healer
/// (or panic).
fn timestamp(at: Option<SystemTime>) -> prost_types::Timestamp {
    at.filter(|t| {
        let off = t
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_else(|e| e.duration());
        off < FAR
    })
    .map(prost_types::Timestamp::from)
    .filter(|t| TIMESTAMP_SECONDS.contains(&t.seconds))
    .unwrap_or_else(|| SystemTime::now().into())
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

    /// A time a Timestamp can't hold is sent as the time of reporting.
    #[test]
    fn an_out_of_range_time_is_sent_as_now() {
        use std::time::{Duration, UNIX_EPOCH};
        let year = Duration::from_secs(365 * 24 * 60 * 60);
        let sent = |at: SystemTime| {
            let s = Signal::new("log", "w").at(at).wire("p").unwrap().unwrap();
            s.time.unwrap().seconds
        };
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // Also one 2^63 s before the epoch, whose conversion panics.
        let mut far = vec![UNIX_EPOCH + year * 9000, UNIX_EPOCH - year * 2000];
        far.extend(UNIX_EPOCH.checked_sub(Duration::from_secs(1 << 63)));
        for at in far {
            let secs = sent(at);
            assert!(secs >= before && secs < before + 60, "{secs}");
        }
        let fine = UNIX_EPOCH + year * 30;
        assert_eq!(sent(fine), (year * 30).as_secs() as i64);
    }

    /// A kind, source or subject that alone passes the limit drops the
    /// signal before anything is copied or converted.
    #[test]
    fn text_fields_count_towards_the_signal_size() {
        let long = "x".repeat(crate::MAX_SIGNAL_BYTES);
        assert!(Signal::new("k", "s").wire("p").unwrap().is_some());
        for s in [
            Signal::new(long.clone(), "s"),
            Signal::new("k", long.clone()),
            Signal::new("k", "s").subject(long.clone()),
            Signal::new("k", "x".repeat(crate::MAX_SIGNAL_BYTES - 10)).data("d", "y".repeat(20)),
        ] {
            assert!(s.wire("p").unwrap().is_none());
        }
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
