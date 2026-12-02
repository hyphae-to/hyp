//! Versioned, bounded bridge mailbox envelope. Only projected provider fields cross into
//! the structured inbox; the original CloudEvent and private download URLs are never stored here.
use serde_json::{Map, Value, json};

const FORMAT: &str = "hyphae.bridge.v1";

fn string_field(out: &mut Map<String, Value>, data: &Map<String, Value>, key: &str, limit: usize) {
    if let Some(value) = data.get(key).and_then(Value::as_str) {
        out.insert(
            key.into(),
            Value::String(value.chars().take(limit).collect()),
        );
    }
}

/// Projects already redacted Slack data, preserving provider spelling inside `bridge`.
/// Trust assertions remain provider data, independent of the inbox's verified provenance.
fn project(data: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, limit) in [
        ("channel", 128),
        ("channel_type", 16),
        ("via", 32),
        ("ts", 32),
        ("thread_ts", 32),
        ("user", 128),
        ("role", 32),
        ("from_name", 256),
        ("kind", 32),
        ("email_from", 256),
        ("email_from_name", 256),
        ("email_subject", 512),
    ] {
        string_field(&mut out, data, key, limit);
    }
    if data.get("thread_ts") == Some(&Value::Null) {
        out.insert("thread_ts".into(), Value::Null);
    }
    for key in ["untrusted", "secret_removed"] {
        if let Some(value) = data.get(key).and_then(Value::as_bool) {
            out.insert(key.into(), Value::Bool(value));
        }
    }
    if let Some(files) = data.get("files").and_then(Value::as_array) {
        let files = files
            .iter()
            .filter_map(Value::as_object)
            .take(10)
            .map(|file| {
                let mut safe = Map::new();
                for (key, limit) in [("id", 128), ("name", 256), ("mimetype", 256)] {
                    string_field(&mut safe, file, key, limit);
                }
                if let Some(size) = file
                    .get("size")
                    .and_then(Value::as_u64)
                    .filter(|n| *n <= 9_007_199_254_740_991)
                {
                    safe.insert("size".into(), json!(size));
                }
                Value::Object(safe)
            })
            .collect();
        out.insert("files".into(), Value::Array(files));
    }
    out
}

/// Keeps the human-readable body and safe metadata together through gating and archival.
pub fn encode_slack_bridge_body(text: &str, data: &Value) -> String {
    let Some(data) = data.as_object() else {
        return text.to_string();
    };
    json!({ "format": FORMAT, "text": text, "bridge": project(data) }).to_string()
}

/// Legacy plain-text bridge rows continue to return their original body.
pub fn decode_bridge_body(raw: &str) -> Option<(String, Value)> {
    let value: Value = serde_json::from_str(raw).ok()?;
    if value.get("format")?.as_str()? != FORMAT {
        return None;
    }
    let text = value.get("text")?.as_str()?.to_string();
    let data = value.get("bridge")?.as_object()?;
    Some((text, Value::Object(project(data))))
}
