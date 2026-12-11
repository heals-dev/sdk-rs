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

/// A JSON object as a Struct.
pub fn to_struct(m: &Map<String, Json>) -> Struct {
    Struct {
        fields: m.iter().map(|(k, v)| (k.clone(), to_value(v))).collect(),
    }
}

fn to_value(v: &Json) -> Value {
    let kind = match v {
        Json::Null => Kind::NullValue(0),
        Json::Bool(b) => Kind::BoolValue(*b),
        Json::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or(0.0)),
        Json::String(s) => Kind::StringValue(s.clone()),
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
