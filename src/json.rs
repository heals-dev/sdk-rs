//! Conversion between `google.protobuf.Struct` (how params and signal data
//! travel) and `serde_json` values. Numbers are doubles on the wire.

use prost_types::{ListValue, Struct, Value, value::Kind};
use serde_json::{Map, Number, Value as Json};

/// A Struct as a JSON object; `None` is an empty object.
pub fn from_struct(s: Option<&Struct>) -> Map<String, Json> {
    s.map(|s| {
        s.fields
            .iter()
            .map(|(k, v)| (k.clone(), from_value(v)))
            .collect()
    })
    .unwrap_or_default()
}

fn from_value(v: &Value) -> Json {
    match &v.kind {
        None | Some(Kind::NullValue(_)) => Json::Null,
        Some(Kind::BoolValue(b)) => Json::Bool(*b),
        Some(Kind::NumberValue(n)) => Number::from_f64(*n).map(Json::Number).unwrap_or(Json::Null),
        Some(Kind::StringValue(s)) => Json::String(s.clone()),
        Some(Kind::StructValue(s)) => Json::Object(from_struct(Some(s))),
        Some(Kind::ListValue(l)) => Json::Array(l.values.iter().map(from_value).collect()),
    }
}

/// A JSON object as a Struct. Every NUL in a key or a string becomes
/// U+FFFD: a store can refuse NUL, and a batch it can't store must not hold
/// up the link.
pub fn to_struct(m: &Map<String, Json>) -> Struct {
    Struct {
        fields: m.iter().map(|(k, v)| (no_nul(k), to_value(v))).collect(),
    }
}

/// `s` with every NUL replaced by U+FFFD.
pub fn no_nul(s: &str) -> String {
    s.replace('\0', "\u{FFFD}")
}

/// Whether the object `m` nests no more than `max` levels: `m` itself is
/// level 1, and each object or array in it one more. Never looks deeper
/// than `max`, so a deep value can't exhaust the stack here.
pub fn within_depth(m: &Map<String, Json>, max: usize) -> bool {
    fn ok(v: &Json, left: usize) -> bool {
        match v {
            Json::Array(a) => left > 0 && a.iter().all(|v| ok(v, left - 1)),
            Json::Object(o) => left > 0 && o.values().all(|v| ok(v, left - 1)),
            _ => true,
        }
    }
    max > 0 && m.values().all(|v| ok(v, max - 1))
}

/// Whether the object `m` surely encodes, as a Struct, to more than `limit`
/// bytes. It counts a lower bound (every value at least 2 bytes, every key
/// and string its length) and stops as soon as that passes `limit`, so data
/// far too large to send costs about `limit / 2` steps here, not a full
/// conversion.
pub fn larger_than(m: &Map<String, Json>, limit: usize) -> bool {
    fn add(v: &Json, left: &mut usize) -> bool {
        let own = match v {
            Json::String(s) => s.len(),
            _ => 0,
        };
        let Some(rest) = left.checked_sub(2 + own) else {
            return true;
        };
        *left = rest;
        match v {
            Json::Array(a) => a.iter().any(|v| add(v, left)),
            Json::Object(o) => fields(o, left),
            _ => false,
        }
    }
    fn fields(o: &Map<String, Json>, left: &mut usize) -> bool {
        o.iter().any(|(k, v)| match left.checked_sub(k.len()) {
            Some(rest) => {
                *left = rest;
                add(v, left)
            }
            None => true,
        })
    }
    let mut left = limit;
    fields(m, &mut left)
}

fn to_value(v: &Json) -> Value {
    let kind = match v {
        Json::Null => Kind::NullValue(0),
        Json::Bool(b) => Kind::BoolValue(*b),
        Json::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or(0.0)),
        Json::String(s) => Kind::StringValue(no_nul(s)),
        Json::Array(a) => Kind::ListValue(ListValue {
            values: a.iter().map(to_value).collect(),
        }),
        Json::Object(o) => Kind::StructValue(to_struct(o)),
    };
    Value { kind: Some(kind) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let j: Json =
            serde_json::json!({"a": 1.5, "b": "x", "c": true, "d": null, "e": [1.0, {"f": "g"}]});
        let m = j.as_object().unwrap().clone();
        assert_eq!(from_struct(Some(&to_struct(&m))), m);
        assert!(from_struct(None).is_empty());
    }

    /// The lower bound never exceeds the encoded size, and passes the limit
    /// for data far over it.
    #[test]
    fn larger_than_is_a_lower_bound() {
        let samples = [
            serde_json::json!({}),
            serde_json::json!({"a": null, "bb": [null, true, 1.5, "xyz", {"c": []}]}),
            serde_json::json!({"l": vec![serde_json::Value::Null; 1000]}),
        ];
        for j in samples {
            let m = j.as_object().unwrap();
            let size = prost::Message::encoded_len(&to_struct(m));
            assert!(!larger_than(m, size), "{j}");
        }
        let huge = serde_json::json!({"l": vec![serde_json::Value::Null; 1_000_000]});
        assert!(larger_than(huge.as_object().unwrap(), 64 << 10));
    }

    /// A healer can send a Value with no kind set (a map entry without a
    /// value); it decodes as null, at any depth, never a panic.
    #[test]
    fn a_value_without_a_kind_is_null() {
        let none = Value { kind: None };
        let list = Value {
            kind: Some(Kind::ListValue(ListValue {
                values: vec![none.clone()],
            })),
        };
        let s = Struct {
            fields: [("a".to_string(), none), ("b".to_string(), list)].into(),
        };
        let m = from_struct(Some(&s));
        assert_eq!(Json::Object(m), serde_json::json!({"a": null, "b": [null]}));
    }
}
