// SPDX-License-Identifier: MIT

//! A small language server for safeguard configuration files.
//!
//! Speaks the Language Server Protocol over a byte stream (stdio) and reuses
//! the CLI's configuration validation, so editor diagnostics match what
//! `--show-config` and the analysis run would report. Supported requests:
//! `initialize`, `shutdown`/`exit`, full document synchronization
//! (`didOpen`/`didChange`/`didClose`), diagnostics, hover, and completion.
//!
//! The server only parses configuration text. It never loads WASM, follows
//! references, or executes anything from the documents it is sent. Work per
//! message is bounded by [`MAX_MESSAGE_BYTES`], [`MAX_DOCUMENT_BYTES`],
//! [`MAX_DIAGNOSTICS`], [`MAX_OPEN_DOCUMENTS`] and [`MAX_COMPLETIONS`].

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::config_schema::{self, ConfigEditorCatalog};

/// Largest accepted JSON-RPC message body.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Largest document that is validated; bigger ones get one diagnostic.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Most diagnostics published for one document.
pub const MAX_DIAGNOSTICS: usize = 100;
/// Most documents kept open at once.
pub const MAX_OPEN_DOCUMENTS: usize = 64;
/// Most completion items returned.
pub const MAX_COMPLETIONS: usize = 200;

/// Stable rule identifiers attached to diagnostics as their `code`.
pub const RULE_INVALID_CONFIG: &str = "SG-CONFIG-001";
pub const RULE_DOCUMENT_TOO_LARGE: &str = "SG-CONFIG-002";

const SOURCE: &str = "soroban-upgrade-safeguard";

/// Serve the protocol on `input`/`output` until `exit`. Returns the process
/// exit code the LSP specification asks for (0 after `shutdown`, else 1).
pub fn serve<R: BufRead, W: Write>(mut input: R, mut output: W) -> io::Result<i32> {
    let catalog = catalog();
    let mut documents: HashMap<String, String> = HashMap::new();
    let mut shutdown = false;

    while let Some(message) = read_message(&mut input)? {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => reply(
                &mut output,
                id,
                json!({
                    "capabilities": {
                        "textDocumentSync": 1,
                        "hoverProvider": true,
                        "completionProvider": {}
                    },
                    "serverInfo": {
                        "name": SOURCE,
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )?,
            "shutdown" => {
                shutdown = true;
                reply(&mut output, id, Value::Null)?;
            }
            "exit" => return Ok(if shutdown { 0 } else { 1 }),
            "textDocument/didOpen" => {
                let doc = &params["textDocument"];
                if let (Some(uri), Some(text)) = (doc["uri"].as_str(), doc["text"].as_str()) {
                    update_document(&mut documents, &mut output, uri, text)?;
                }
            }
            "textDocument/didChange" => {
                let uri = params["textDocument"]["uri"].as_str();
                let text = params["contentChanges"]
                    .as_array()
                    .and_then(|changes| changes.last())
                    .and_then(|change| change["text"].as_str());
                if let (Some(uri), Some(text)) = (uri, text) {
                    update_document(&mut documents, &mut output, uri, text)?;
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = params["textDocument"]["uri"].as_str() {
                    documents.remove(uri);
                    publish(&mut output, uri, Vec::new())?;
                }
            }
            "textDocument/hover" => {
                let result = hover(&documents, &catalog, &params).unwrap_or(Value::Null);
                reply(&mut output, id, result)?;
            }
            "textDocument/completion" => {
                reply(&mut output, id, completion(&catalog))?;
            }
            _ if id.is_some() => error_reply(&mut output, id, -32601, "method not found")?,
            _ => {}
        }
    }
    // The stream closed without `exit`.
    Ok(1)
}

fn catalog() -> ConfigEditorCatalog {
    let mut catalog = config_schema::generate_config_completion();
    let manifest = config_schema::generate_manifest_completion();
    catalog.completions.extend(manifest.completions);
    catalog.hovers.extend(manifest.hovers);
    catalog
}

/// Read one `Content-Length`-framed message. `None` means a clean end of
/// stream. Oversized or malformed frames are skipped without being parsed.
fn read_message<R: BufRead>(input: &mut R) -> io::Result<Option<Value>> {
    loop {
        let mut length: Option<usize> = None;
        let mut saw_header = false;
        loop {
            let mut line = String::new();
            if input.read_line(&mut line)? == 0 {
                return Ok(None);
            }
            let line = line.trim_end();
            if line.is_empty() {
                if saw_header {
                    break;
                }
                continue;
            }
            saw_header = true;
            if let Some(value) = line.strip_prefix("Content-Length:") {
                length = value.trim().parse().ok();
            }
        }
        let Some(length) = length else { continue };
        if length > MAX_MESSAGE_BYTES {
            // Drain the oversized body in bounded chunks instead of buffering it.
            let mut remaining = length;
            let mut sink = [0u8; 8192];
            while remaining > 0 {
                let want = remaining.min(sink.len());
                input.read_exact(&mut sink[..want])?;
                remaining -= want;
            }
            continue;
        }
        let mut body = vec![0u8; length];
        input.read_exact(&mut body)?;
        match serde_json::from_slice(&body) {
            Ok(value) => return Ok(Some(value)),
            Err(_) => continue,
        }
    }
}

fn send<W: Write>(output: &mut W, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    write!(output, "Content-Length: {}\r\n\r\n", body.len())?;
    output.write_all(&body)?;
    output.flush()
}

fn reply<W: Write>(output: &mut W, id: Option<Value>, result: Value) -> io::Result<()> {
    match id {
        Some(id) => send(
            output,
            &json!({"jsonrpc": "2.0", "id": id, "result": result}),
        ),
        None => Ok(()),
    }
}

fn error_reply<W: Write>(
    output: &mut W,
    id: Option<Value>,
    code: i64,
    message: &str,
) -> io::Result<()> {
    send(
        output,
        &json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
    )
}

fn publish<W: Write>(output: &mut W, uri: &str, diagnostics: Vec<Value>) -> io::Result<()> {
    send(
        output,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {"uri": uri, "diagnostics": diagnostics}
        }),
    )
}

fn update_document<W: Write>(
    documents: &mut HashMap<String, String>,
    output: &mut W,
    uri: &str,
    text: &str,
) -> io::Result<()> {
    if documents.len() >= MAX_OPEN_DOCUMENTS && !documents.contains_key(uri) {
        return Ok(());
    }
    // Oversized documents are not stored or validated.
    if text.len() > MAX_DOCUMENT_BYTES {
        documents.remove(uri);
        return publish(
            output,
            uri,
            vec![diagnostic(
                0,
                0,
                0,
                RULE_DOCUMENT_TOO_LARGE,
                format!("Document is larger than {MAX_DOCUMENT_BYTES} bytes and was not analyzed."),
            )],
        );
    }
    documents.insert(uri.to_string(), text.to_string());
    publish(output, uri, diagnostics_for(uri, text))
}

fn diagnostic(line: usize, start: usize, end: usize, code: &str, message: String) -> Value {
    json!({
        "range": {
            "start": {"line": line, "character": start},
            "end": {"line": line, "character": end}
        },
        "severity": 1,
        "code": code,
        "source": SOURCE,
        "message": message
    })
}

/// Validate `text` with the same rules the CLI applies to configuration files.
fn diagnostics_for(uri: &str, text: &str) -> Vec<Value> {
    let lower = uri.to_ascii_lowercase();
    if !(lower.ends_with(".toml") || lower.ends_with(".json")) {
        return Vec::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    match config_schema::validate_config_text(text, Path::new(uri)) {
        Ok(()) => Vec::new(),
        Err(found) => found
            .into_iter()
            .take(MAX_DIAGNOSTICS)
            .map(|d| {
                let line = d.line.unwrap_or(1).saturating_sub(1);
                let start = d.column.unwrap_or(1).saturating_sub(1);
                let end = lines
                    .get(line)
                    .map(|l| l.chars().count())
                    .unwrap_or(start)
                    .max(start);
                let message = match d.field_path {
                    Some(path) => format!("`{path}`: {}", d.message),
                    None => d.message,
                };
                diagnostic(line, start, end, RULE_INVALID_CONFIG, message)
            })
            .collect(),
    }
}

/// The identifier under the cursor (letters, digits, `_`).
fn word_at(documents: &HashMap<String, String>, params: &Value) -> Option<String> {
    let uri = params["textDocument"]["uri"].as_str()?;
    let line = params["position"]["line"].as_u64()? as usize;
    let character = params["position"]["character"].as_u64()? as usize;
    let chars: Vec<char> = documents.get(uri)?.lines().nth(line)?.chars().collect();
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut start = character.min(chars.len());
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = character.min(chars.len());
    while end < chars.len() && is_word(chars[end]) {
        end += 1;
    }
    (start < end).then(|| chars[start..end].iter().collect())
}

fn hover(
    documents: &HashMap<String, String>,
    catalog: &ConfigEditorCatalog,
    params: &Value,
) -> Option<Value> {
    let word = word_at(documents, params)?;
    let entry = catalog
        .hovers
        .iter()
        .find(|h| h.field_path.rsplit('.').next() == Some(word.as_str()))?;
    let mut text = format!(
        "**{}**\n\n`{}`\n\n{}",
        entry.title, entry.type_info, entry.description
    );
    for example in &entry.examples {
        text.push_str(&format!("\n\n```toml\n{example}\n```"));
    }
    Some(json!({"contents": {"kind": "markdown", "value": text}}))
}

fn completion(catalog: &ConfigEditorCatalog) -> Value {
    let items: Vec<Value> = catalog
        .completions
        .iter()
        .take(MAX_COMPLETIONS)
        .map(|c| {
            json!({
                "label": c.key,
                "kind": 10,
                "detail": c.value_type,
                "documentation": c.description
            })
        })
        .collect();
    json!({"isIncomplete": false, "items": items})
}
