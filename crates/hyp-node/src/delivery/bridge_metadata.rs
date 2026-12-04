//! Versioned, bounded bridge mailbox envelope. Only projected provider fields cross into
//! the structured inbox; the original CloudEvent and private download URLs are never stored here.
use hyp_store::{MailboxEntry, MailboxKind};
use serde_json::{Map, Value, json};

const FORMAT: &str = "hyphae.bridge.v1";
const TELEGRAM_FORMAT: &str = "hyphae.telegram.v1";
const MAX_TELEGRAM_ID: u64 = 9_007_199_254_740_991;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct TelegramReplyOrigin {
    pub chat_id: i64,
    pub message_id: u64,
    pub message_thread_id: Option<u64>,
}

impl TelegramReplyOrigin {
    fn is_valid(&self) -> bool {
        let valid_id = |id| (1..=MAX_TELEGRAM_ID).contains(&id);
        valid_id(self.chat_id.unsigned_abs())
            && valid_id(self.message_id)
            && self.message_thread_id.is_none_or(valid_id)
    }
}

/// Store only routing coordinates from the version of the plugin that emits topic IDs.
pub fn encode_telegram_bridge_body(text: &str, data: &Value) -> Option<String> {
    data.get("message_thread_id")?;
    let origin: TelegramReplyOrigin = serde_json::from_value(data.clone()).ok()?;
    if !origin.is_valid()
        || (data["is_topic_message"] == true && origin.message_thread_id.is_none())
    {
        return None;
    }
    Some(json!({ "format": TELEGRAM_FORMAT, "text": text, "origin": origin }).to_string())
}

pub fn decode_telegram_bridge_body(entry: &MailboxEntry) -> Option<(String, TelegramReplyOrigin)> {
    decode_telegram_envelope(entry.kind, &entry.origin_node, &entry.source, &entry.text)
}

pub(crate) fn decode_telegram_envelope(
    kind: MailboxKind,
    origin_node: &str,
    source: &str,
    raw: &str,
) -> Option<(String, TelegramReplyOrigin)> {
    if kind != MailboxKind::Plugin
        || origin_node != "bridge:telegram"
        || !source.starts_with("telegram:")
    {
        return None;
    }
    let mut value: Value = serde_json::from_str(raw).ok()?;
    if value["format"] != TELEGRAM_FORMAT {
        return None;
    }
    let origin: TelegramReplyOrigin = serde_json::from_value(value["origin"].take()).ok()?;
    if !origin.is_valid() {
        return None;
    }
    Some((value["text"].as_str()?.to_owned(), origin))
}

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
