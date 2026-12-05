//! A vocabulary above the routes.
//!
//! The channel dispatches envelopes. Every script written against it therefore
//! had to know a method, a path and the body shape of the route it wanted, and
//! the sixteen actions the channel documents were a table in a markdown file -
//! useful to a reader, invisible to the runtime. This module is the resolver that
//! table described: one line of a script in, one envelope out.
//!
//! The line is the shape the rest of the program already tokenizes - the action
//! name, then `key=value` arguments:
//!
//! ```text
//! status
//! open-tab session='{"protocol":"dav","host":"127.0.0.1","port":8080}'
//! list-remote tab=7 path=/photos
//! vault-unlock password='a passphrase with spaces'
//! ```
//!
//! A `GET` action turns its arguments into the query string, so `path=/a b`
//! arrives as `path=%2Fa%20b`; a `POST` action turns them into the JSON body.
//! Values are typed the way a script author expects: `true`, `false` and `null`
//! are those values, an integer is a number, a quoted JSON object or array is
//! passed through (single-quote it, so its own quotes survive tokenizing), and
//! anything else is a string.
//!
//! Nothing here adds privilege. A line resolves to a route in the local API and
//! is dispatched exactly where the page's own request goes, so every guard the
//! route carries - vault lock, scope binding, overwrite confirmation, the granted
//! folder refusals - applies unchanged, and a name outside this list cannot be
//! invented into a route that does not exist.

use serde_json::{json, Map, Value};
use sshboss_types::ApiEnvelope;

/// One named action: what a script writes, and the route it performs.
pub struct Action {
    pub name: &'static str,
    pub method: &'static str,
    pub path: &'static str,
}

impl Action {
    const fn new(name: &'static str, method: &'static str, path: &'static str) -> Self {
        Action { name, method, path }
    }
}

/// The actions a script may name. `docs/automation-channel.md` documents them and
/// `tools/tests/test_automation_actions.py` fails if the two lists disagree, in
/// either direction, or if a route here stops being one the service dispatches.
pub const ACTIONS: &[Action] = &[
    Action::new("status", "GET", "/api/status"),
    Action::new("sessions", "GET", "/api/sessions"),
    Action::new("hostkeys", "GET", "/api/hostkeys"),
    Action::new("list-local", "GET", "/api/local/list"),
    Action::new("list-remote", "GET", "/api/remote/list"),
    Action::new("open-tab", "POST", "/api/tabs/open"),
    Action::new("close-tab", "POST", "/api/tabs/close"),
    Action::new("transfers", "GET", "/api/transfers"),
    Action::new("queue-pause", "POST", "/api/queue/pause"),
    Action::new("queue-resume", "POST", "/api/queue/resume"),
    Action::new("queue-clear", "POST", "/api/queue/clear"),
    Action::new("logs", "GET", "/api/logs"),
    Action::new("vault-status", "GET", "/api/vault/status"),
    Action::new("vault-unlock", "POST", "/api/vault/unlock"),
    Action::new("vault-lock", "POST", "/api/vault/lock"),
    Action::new("pending-shares", "GET", "/api/shell/pending"),
];

/// How many lines one request may run. A script is a sequence of ordinary
/// requests, so the cap is about a caller holding a socket open, not about work.
pub const MAX_SCRIPT_LINES: usize = 64;

/// How long one line may be before it is refused unparsed, for the same reason
/// the channel caps an envelope.
pub const MAX_LINE_LEN: usize = 4096;

/// One parsed line: the action it named and the request it became.
pub struct Invocation {
    pub action: &'static str,
    pub envelope: ApiEnvelope,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScriptError {
    /// The line held nothing but whitespace, which the caller should have skipped.
    Empty,
    LineTooLong(usize),
    /// A line whose first token is not an action name.
    UnknownAction(String),
    /// A token that is neither an action name nor `key=value`.
    NotAnAssignment(String),
    /// The same argument twice, where the second would silently win.
    RepeatedArgument(String),
    /// An argument a `GET` line cannot carry: a query string holds text.
    NotScalar { action: &'static str, name: String },
    UnreadableLine(String),
}

impl std::fmt::Display for ScriptError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScriptError::Empty => write!(out, "the line is empty"),
            ScriptError::LineTooLong(len) => write!(out, "a line may be at most {MAX_LINE_LEN} bytes, and this one is {len}"),
            ScriptError::UnknownAction(name) => {
                let known: Vec<&str> = ACTIONS.iter().map(|action| action.name).collect();
                write!(out, "unknown action '{name}'; the script vocabulary is {}", known.join(", "))
            }
            ScriptError::NotAnAssignment(token) => write!(out, "'{token}' is neither an action name nor key=value"),
            ScriptError::RepeatedArgument(name) => write!(out, "'{name}' is given more than once"),
            ScriptError::NotScalar { action, name } => write!(
                out,
                "'{name}' cannot be sent by '{action}': a GET carries its arguments in the query string, so it can only send text, numbers and booleans",
            ),
            ScriptError::UnreadableLine(reason) => write!(out, "the line could not be read: {reason}"),
        }
    }
}

/// The action a name resolves to, if it is one this build scripts.
pub fn lookup(name: &str) -> Option<&'static Action> {
    ACTIONS.iter().find(|action| action.name.eq_ignore_ascii_case(name))
}

/// Turn one line of a script into the request it names.
pub fn parse_line(line: &str) -> Result<Invocation, ScriptError> {
    if line.len() > MAX_LINE_LEN {
        return Err(ScriptError::LineTooLong(line.len()));
    }
    let tokens = sshboss_engine::script_params::tokenize_script_line(line.trim())
        .map_err(ScriptError::UnreadableLine)?;
    let mut tokens = tokens.into_iter();
    let Some(name) = tokens.next() else { return Err(ScriptError::Empty) };
    let action = lookup(&name).ok_or_else(|| ScriptError::UnknownAction(name.clone()))?;
    let mut arguments: Vec<(String, Value)> = Vec::new();
    for token in tokens {
        let Some((key, raw)) = token.split_once('=') else {
            return Err(ScriptError::NotAnAssignment(token));
        };
        if key.is_empty() {
            return Err(ScriptError::NotAnAssignment(token));
        }
        if arguments.iter().any(|(seen, _)| seen.as_str() == key) {
            return Err(ScriptError::RepeatedArgument(key.to_string()));
        }
        arguments.push((key.to_string(), argument_value(raw)));
    }
    let envelope = if action.method == "GET" {
        let mut pairs = Vec::with_capacity(arguments.len());
        for (key, value) in &arguments {
            let text = scalar_text(value).ok_or_else(|| ScriptError::NotScalar { action: action.name, name: key.clone() })?;
            pairs.push(format!("{}={}", crate::tabs::percent_encode_userinfo(key), crate::tabs::percent_encode_userinfo(&text)));
        }
        let path = if pairs.is_empty() { action.path.to_string() } else { format!("{}?{}", action.path, pairs.join("&")) };
        ApiEnvelope { method: action.method.to_string(), path, body: json!({}) }
    } else {
        let mut body = Map::new();
        for (key, value) in arguments {
            body.insert(key, value);
        }
        ApiEnvelope { method: action.method.to_string(), path: action.path.to_string(), body: Value::Object(body) }
    };
    Ok(Invocation { action: action.name, envelope })
}

/// An argument's value, typed the way a script author would write it.
fn argument_value(raw: &str) -> Value {
    match raw {
        "true" => return json!(true),
        "false" => return json!(false),
        "null" => return Value::Null,
        _ => {}
    }
    if raw.starts_with('{') || raw.starts_with('[') {
        if let Ok(value @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str::<Value>(raw) {
            return value;
        }
    }
    // A leading zero is a name, not a number: `path=007` is a path.
    if !raw.is_empty() && raw.chars().all(|character| character.is_ascii_digit()) && (raw == "0" || !raw.starts_with('0')) {
        if let Ok(number) = raw.parse::<i64>() { return json!(number); }
    }
    json!(raw)
}

/// The text a `GET` line can put in a query string.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null => Some(String::new()),
        Value::Object(_) | Value::Array(_) => None,
    }
}
