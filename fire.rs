//! Phần "fire" server-side (port findCorrectInfoCS/buildParamsCS/_wrongAnsCS/buildFirePayload,
//! extractAnswers cheerio, ansfile decode/normalize). Dùng cho /fire, /ansfile/decode, /answers/lookup.
use regex::Regex;
use serde_json::{json, Value};

pub struct QAns {
    pub qtype: i64,
    pub ans: Vec<String>,
    pub count: i64,
    pub skill: Option<String>,
    pub sub_id: Option<String>,
    pub is_text: bool,
}

const OLM_CS_KEY: &[u8] = b"1047823200";

pub fn decrypt_olm_cs(b64: &str) -> Option<String> {
    let raw = crate::crypto::b64dec(b64).ok()?;
    let dec: Vec<u8> = raw
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ OLM_CS_KEY[i % OLM_CS_KEY.len()])
        .collect();
    // JS gốc dùng decodeURIComponent(escape(...)): bytes Latin1 → UTF-8 lossy.
    Some(String::from_utf8_lossy(&dec).to_string())
}

fn sub_id_of(node: &Value) -> Option<String> {
    node.get("id")
        .or_else(|| node.get("_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            node.pointer("/props/id").and_then(|v| v.as_str()).map(|s| s.to_string())
        })
}
fn skill_of(node: &Value) -> Option<String> {
    node.get("skill").or_else(|| node.get("id_skill"))
        .and_then(|v| v.as_str()).map(|s| s.to_string())
}

pub fn find_correct_info(node: &Value) -> Vec<QAns> {
    let mut results: Vec<QAns> = Vec::new();
    let sub_id = sub_id_of(node);
    let skill = skill_of(node);

    // fillme-input / content chứa data-accept
    if node.get("type").and_then(|v| v.as_str()) == Some("fillme-input")
        || node.get("content").and_then(|v| v.as_str()).is_some()
    {
        if let Some(content) = node.get("content").and_then(|v| v.as_str()) {
            if content.contains("data-accept=") {
                let re = Regex::new(r#"data-accept="([^"]+)""#).unwrap();
                for m in re.captures_iter(content) {
                    results.push(QAns {
                        qtype: 4,
                        ans: vec![m[1].to_string()],
                        count: 1,
                        skill: skill.clone(),
                        sub_id: sub_id.clone(),
                        is_text: true,
                    });
                }
                if !results.is_empty() {
                    return results;
                }
            }
            results.push(QAns {
                qtype: 4,
                ans: vec![content.to_string()],
                count: 1,
                skill: skill.clone(),
                sub_id: sub_id.clone(),
                is_text: true,
            });
            return results;
        }
    }

    // Hợp án con
    let options = node.get("children").and_then(|v| v.as_array()).cloned();
    if let Some(opts) = &options {
        let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let list_type = node.get("listType").and_then(|v| v.as_str()).unwrap_or("");
        if name == "true-false" || list_type == "true-false" {
            let ans = opts
                .iter()
                .map(|o| {
                    let c = o.get("correct");
                    let ok = c.and_then(|v| v.as_bool()).unwrap_or(false)
                        || c.and_then(|v| v.as_str()) == Some("true")
                        || c.and_then(|v| v.as_i64()) == Some(1);
                    if ok { "1".to_string() } else { "0".to_string() }
                })
                .collect();
            results.push(QAns { qtype: 13, ans, count: opts.len() as i64, skill: skill.clone(), sub_id: sub_id.clone(), is_text: false });
            return results;
        }
        if name == "link-list" || list_type == "matching" {
            results.push(QAns {
                qtype: 6,
                ans: (0..opts.len()).map(|i| i.to_string()).collect(),
                count: opts.len() as i64,
                skill: skill.clone(),
                sub_id: sub_id.clone(),
                is_text: false,
            });
            return results;
        }
        if opts.iter().any(|c| c.get("correct").is_some()) {
            let true_index = opts.iter().position(|o| {
                let c = o.get("correct");
                c.and_then(|v| v.as_bool()).unwrap_or(false)
                    || c.and_then(|v| v.as_str()) == Some("true")
                    || c.and_then(|v| v.as_i64()) == Some(1)
            }).unwrap_or(0);
            results.push(QAns {
                qtype: 1,
                ans: vec![true_index.to_string()],
                count: opts.len() as i64,
                skill,
                sub_id,
                is_text: false,
            });
            return results;
        }
    }

    // Đệ quy
    for key in ["children", "questions", "items", "list"] {
        if let Some(arr) = node.get(key).and_then(|v| v.as_array()) {
            for child in arr {
                results.extend(find_correct_info(child));
            }
        }
    }
    if let Some(root) = node.get("root") {
        results.extend(find_correct_info(root));
    }

    // Nội dung mã hoá JSON
    let content = node.get("json_content").or_else(|| node.get("content"));
    if let Some(c) = content.and_then(|v| v.as_str()) {
        let trimmed = c.trim();
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            if let Some(dec) = decrypt_olm_cs(c) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&dec) {
                    results.extend(find_correct_info(&parsed));
                }
            }
        } else if let Ok(parsed) = serde_json::from_str::<Value>(c) {
            results.extend(find_correct_info(&parsed));
        }
    }

    if results.is_empty() {
        results.push(QAns { qtype: 1, ans: vec!["0".into()], count: 4, skill: None, sub_id: None, is_text: false });
    }
    results
}

pub fn build_params(sq: &QAns) -> Value {
    if sq.qtype == 6 {
        let order: Vec<Value> = (0..std::cmp::max(sq.count, 15)).map(|i| json!(i)).collect();
        json!({ "js": "", "order_l": order, "order_r": order })
    } else {
        let order: Vec<Value> = (0..sq.count.max(1)).map(|i| json!(i)).collect();
        json!({ "js": "", "order": order })
    }
}

pub fn wrong_ans(sq: &QAns) -> Vec<String> {
    match sq.qtype {
        4 => vec![],
        13 => sq.ans.iter().map(|a| if a == "1" { "0".into() } else { "1".into() }).collect(),
        6 => {
            let n = std::cmp::max(sq.count as usize, 2);
            sq.ans.iter().enumerate().map(|(idx, _)| (idx % n).to_string()).collect()
        }
        _ => {
            let c = sq.ans.first().and_then(|a| a.parse::<i64>().ok()).unwrap_or(0);
            let n = std::cmp::max(sq.count, 2);
            vec![((c + 1).rem_euclid(n)) .to_string()]
        }
    }
}

/// Sinh form-urlencoded cho /fire (nộp giả lên OLM). mode: practice|exam|video.
pub fn build_fire_payload(
    questions: &[Value],
    mode: &str,
    target_score: f64,
    total_seconds: u64,
    meta: &Value,
) -> Vec<(String, String)> {
    let mut form: Vec<(String, String)> = Vec::new();
    let total = questions.len() as i64;
    let tgt_correct = ((total as f64) * (target_score / 10.0)).round() as i64;
    let now = crate::crypto::unix_secs();
    let time_init = now.saturating_sub(total_seconds);

    let mut fake_log: Vec<Value> = Vec::new();
    for (i, q) in questions.iter().enumerate() {
        let subs = find_correct_info(q);
        let make_wrong = target_score < 10.0 && (i as i64) >= tgt_correct;
        let qid = q.get("id").or_else(|| q.get("_id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let score = q.get("score").or_else(|| q.get("point")).and_then(|v| v.as_f64()).unwrap_or(subs.len() as f64);
        if mode != "video" {
            form.push(("quiz_list[]".into(), qid.clone()));
            form.push((format!("score_list[{}]", qid), if make_wrong { "0".into() } else { score.to_string() }));
            let skills: Vec<String> = subs.iter().filter_map(|s| s.skill.clone()).collect();
            for sk in skills {
                form.push(("correct_skill[]".into(), sk));
            }
        }
        let mut ans_list: Vec<String> = Vec::new();
        let mut type_list: Vec<i64> = Vec::new();
        let mut params_list: Vec<Value> = Vec::new();
        let mut res: Vec<i64> = Vec::new();
        for sq in &subs {
            let chosen = if make_wrong { wrong_ans(sq) } else if sq.qtype == 4 || sq.qtype == 13 || sq.qtype == 6 {
                sq.ans.clone()
            } else {
                vec![sq.ans.first().cloned().unwrap_or_else(|| "0".into())]
            };
            ans_list.push(serde_json::to_string(&chosen).unwrap_or_default());
            type_list.push(sq.qtype);
            params_list.push(build_params(sq));
            res.push(if make_wrong { 0 } else { 1 });
        }
        fake_log.push(json!({
            "answer": serde_json::to_string(&ans_list).unwrap_or_default(),
            "params": if subs.len() == 1 { params_list.first().cloned().unwrap_or(json!({})) } else { json!({"js":"","prs":params_list}) },
            "type": type_list,
            "result": res,
            "idq": qid.parse::<i64>().unwrap_or(i as i64),
            "score": if make_wrong { 0.0 } else { score },
        }));
    }

    form.push(("id_cate".into(), meta.get("id_cate").and_then(|v| v.as_str()).unwrap_or("").to_string()));
    form.push(("id_user".into(), meta.get("id_user").and_then(|v| v.as_str()).unwrap_or("").to_string()));
    form.push(("type_vip".into(), "530".into()));
    form.push(("time_stored".into(), "0".into()));
    form.push(("date_end".into(), now.to_string()));
    form.push(("data_log".into(), serde_json::to_string(&fake_log).unwrap_or_default()));

    match mode {
        "video" => {
            form.push(("type".into(), "5".into()));
            form.push(("total_time".into(), (900u64).to_string()));
            form.push(("current_time".into(), (900u64).to_string()));
            form.push(("score_10".into(), target_score.to_string()));
            form.push(("totalq".into(), total.to_string()));
            form.push(("answered".into(), total.to_string()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("count_problems".into(), total.to_string()));
            form.push(("percent".into(), (target_score * 10.0).round().to_string()));
        }
        "exam" => {
            form.push(("time_init".into(), time_init.to_string()));
            form.push(("time_spent".into(), total_seconds.to_string()));
            form.push(("type_exam".into(), "1".into()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("wrong".into(), (total - tgt_correct).to_string()));
        }
        _ => {
            form.push(("time_init".into(), time_init.to_string()));
            form.push(("time_spent".into(), total_seconds.to_string()));
            form.push(("type".into(), "3".into()));
            form.push(("score".into(), (target_score * 10.0).round().to_string()));
            form.push(("score_10".into(), target_score.to_string()));
            form.push(("answered".into(), total.to_string()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("wrong".into(), (total - tgt_correct).to_string()));
            form.push(("count_problems".into(), total.to_string()));
        }
    }
    form.push(("count_redo".into(), "0".into()));
    form.push(("ended".into(), "1".into()));
    form.push(("save_star".into(), "1".into()));
    form
}

/// extractAnswers từ HTML OLM (thay cheerio bằng regex có cấu trúc).
pub fn extract_answers(html: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let correct_re = Regex::new(r#"(?is)<[^>]*class="[^"]*correctAnswer[^"]*"[^>]*>(.*?)</(?:div|span|p|td|li|label)>"#).unwrap();
    let tag_strip = Regex::new(r"(?s)<[^>]+>").unwrap();
    for m in correct_re.captures_iter(html) {
        let text = tag_strip.replace_all(m.get(1).unwrap().as_str(), "");
        let text = html_escape::decode(&text);
        if !text.trim().is_empty() {
            out.push(json!({ "type": 4, "ans": vec![text.trim().to_string()], "source": "correctAnswer" }));
        }
    }
    let accept_re = Regex::new(r#"data-accept="([^"]+)""#).unwrap();
    for m in accept_re.captures_iter(html) {
        out.push(json!({ "type": 4, "ans": vec![m[1].to_string()], "source": "data-accept" }));
    }
    out
}

pub fn ansfile_decode(raw: &str) -> Result<Value, String> {
    let bytes = crate::crypto::b64dec(raw.trim()).or_else(|_| {
        // Cho phép cả JSON thô
        serde_json::from_str::<Vec<u8>>(raw).map_err(|e| e.to_string())
    })?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok(v)
}

/// Giải mã HTML entity cơ bản.
mod html_escape {
    pub fn decode(s: &str) -> String {
        s.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&nbsp;", " ")
    }
}
