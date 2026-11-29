//! Answer bank (port các hàm bank trong server.js): kho đáp án theo user + bài tập,
//! lưu in-memory và đẩy KV qua state snapshot.
use crate::state::State;
use serde_json::{json, Value};

pub fn normalize_key(olm_user: &str, exercise_id: &str) -> String {
    format!("{}:{}", olm_user.trim().to_lowercase(), exercise_id.trim())
}

pub fn upsert(olm_user: &str, exercise_id: &str, answers: Vec<Value>, extra: Value) {
    let key = normalize_key(olm_user, exercise_id);
    let entry = json!({
        "olm_user": olm_user,
        "exercise_id": exercise_id,
        "answers": answers,
        "extra": extra,
        "count": answers.len(),
        "updatedAt": crate::crypto::unix_secs(),
    });
    State::bank_upsert(&key, entry);
}

pub fn lookup(olm_user: &str, exercise_id: &str) -> Option<Value> {
    State::bank_get(&normalize_key(olm_user, exercise_id))
}

pub fn list() -> Vec<Value> {
    State::bank_list()
        .into_iter()
        .map(|(k, mut v)| {
            v["key"] = json!(k);
            v
        })
        .collect()
}

pub fn delete(olm_user: &str, exercise_id: &str) -> bool {
    State::bank_delete(&normalize_key(olm_user, exercise_id))
}
pub fn delete_key(key: &str) -> bool {
    State::bank_delete(key)
}
pub fn clear() {
    State::bank_clear();
}

pub fn export_json() -> Value {
    json!({ "exportedAt": crate::crypto::unix_secs(), "items": list() })
}

pub fn export_text() -> String {
    let mut out = String::from("# GOD MODE Answer Bank\n");
    for item in list() {
        let user = item.get("olm_user").and_then(|v| v.as_str()).unwrap_or("?");
        let ex = item.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("?");
        out.push_str(&format!("\n## {} / {}\n", user, ex));
        if let Some(ans) = item.get("answers").and_then(|v| v.as_array()) {
            for (i, a) in ans.iter().enumerate() {
                out.push_str(&format!("{}. {}\n", i + 1, a));
            }
        }
    }
    out
}
