//! A compiled ruleset in the nft text syntax.
//!
//! nft takes a run in one syntax: JSON (our rulesets) or text (the admin's
//! `custom_rules_file`). To apply both in one transaction, ours is written as text.

use std::fmt::Write;

use nftables::schema::Nftables;
use serde_json::Value;

/// `ruleset` as an nft script; `None` when it holds something [`crate::RulesetBuilder`] is not
/// known to emit, or a name the text syntax cannot carry. Written from the JSON nft would get,
/// so both forms say the same whatever the `nftables` types are called.
pub fn script(ruleset: &Nftables<'static>) -> Option<String> {
    let doc = serde_json::to_value(ruleset).ok()?;
    let mut out = String::new();
    for object in doc["nftables"].as_array()? {
        let (command, object) = only_entry(object)?;
        let (kind, spec) = only_entry(object)?;
        let family = word(&spec["family"])?;
        match (command, kind) {
            ("add" | "delete", "table") => {
                write!(out, "{command} table {family} {}", word(&spec["name"])?).ok()?;
            }
            ("add", "chain") => write!(
                out,
                "add chain {family} {} {} {{ type {} hook {} priority {}; policy {}; }}",
                word(&spec["table"])?,
                word(&spec["name"])?,
                word(&spec["type"])?,
                word(&spec["hook"])?,
                spec["prio"].as_i64()?,
                word(&spec["policy"])?,
            )
            .ok()?,
            ("add", "flowtable") => {
                let devices: Option<Vec<_>> = spec["dev"].as_array()?.iter().map(quoted).collect();
                write!(
                    out,
                    "add flowtable {family} {} {} {{ hook {} priority {}; devices = {{ {} }}; }}",
                    word(&spec["table"])?,
                    word(&spec["name"])?,
                    word(&spec["hook"])?,
                    spec["prio"].as_i64()?,
                    devices?.join(", "),
                )
                .ok()?;
            }
            ("add", "rule") => {
                let (table, chain) = (word(&spec["table"])?, word(&spec["chain"])?);
                write!(out, "add rule {family} {table} {chain}").ok()?;
                for stmt in spec["expr"].as_array()? {
                    write!(out, " {}", statement(stmt)?).ok()?;
                }
                if let Some(comment) = spec["comment"].as_str() {
                    // A quoted string has no escapes.
                    write!(out, " comment \"{}\"", comment.replace('"', "'")).ok()?;
                }
            }
            _ => return None,
        }
        out.push('\n');
    }
    Some(out)
}

fn only_entry(value: &Value) -> Option<(&str, &Value)> {
    let map = value.as_object().filter(|m| m.len() == 1)?;
    map.iter().next().map(|(k, v)| (k.as_str(), v))
}

/// A bare word: a keyword, an identifier, an address. Anything that could end the statement is
/// refused.
fn word(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    })
}

/// An interface name or pattern.
fn quoted(value: &Value) -> Option<String> {
    let name = value.as_str().filter(|s| !s.contains(['"', '\n']))?;
    Some(format!("\"{name}\""))
}

fn statement(stmt: &Value) -> Option<String> {
    let (kind, spec) = only_entry(stmt)?;
    Some(match kind {
        "accept" | "drop" | "reject" | "masquerade" | "counter" if spec.is_null() => kind.into(),
        "match" => {
            let left = &spec["left"];
            let op = match spec["op"].as_str()? {
                // `in` (a flag is set) is what flags without an operator mean, so `==` is always
                // written.
                "in" => "",
                "==" => "== ",
                "!=" => "!= ",
                ">" => "> ",
                _ => return None,
            };
            format!("{} {op}{}", selector(left)?, operand(left, &spec["right"])?)
        }
        "limit" if spec["rate_unit"] == "packets" && spec["inv"].is_null() => format!(
            "limit rate {}/{} burst {} packets",
            spec["rate"].as_u64()?,
            word(&spec["per"])?,
            spec["burst"].as_u64()?,
        ),
        "mangle" => format!(
            "{} set {}",
            selector(&spec["key"])?,
            spec["value"].as_u64()?
        ),
        "flow" if spec["op"] == "add" => {
            let table = spec["flowtable"].as_str()?.strip_prefix('@')?;
            format!("flow add @{table}")
        }
        "dnat" if spec["flags"].is_null() => format!(
            "dnat {} to {}:{}",
            word(&spec["family"])?,
            word(&spec["addr"])?,
            spec["port"].as_u64()?,
        ),
        _ => return None,
    })
}

/// The left side of a match, or what a mangle sets.
fn selector(left: &Value) -> Option<String> {
    let (kind, spec) = only_entry(left)?;
    Some(match kind {
        "meta" => format!("meta {}", word(&spec["key"])?),
        "ct" if spec["dir"].is_null() => format!("ct {}", word(&spec["key"])?),
        "payload" => format!("{} {}", word(&spec["protocol"])?, word(&spec["field"])?),
        "tcp option" => format!(
            "tcp option {} {}",
            word(&spec["name"])?,
            word(&spec["field"])?
        ),
        "fib" => {
            let flags: Option<Vec<_>> = spec["flags"].as_array()?.iter().map(word).collect();
            format!("fib {} {}", flags?.join(" . "), word(&spec["result"])?)
        }
        _ => return None,
    })
}

/// The right side of a match on `left`.
fn operand(left: &Value, right: &Value) -> Option<String> {
    let key = left.pointer("/meta/key").and_then(Value::as_str);
    match right {
        Value::String(_) if matches!(key, Some("iifname" | "oifname")) => quoted(right),
        Value::String(_) => word(right).map(Into::into),
        Value::Number(n) => Some(n.to_string()),
        // `fib ... oif` has no route back.
        Value::Bool(false) if left.get("fib").is_some() => Some("missing".into()),
        // Flags, any of them.
        Value::Array(flags) => {
            let flags: Option<Vec<_>> = flags.iter().map(word).collect();
            Some(flags?.join(","))
        }
        Value::Object(_) => {
            let prefix = right.get("prefix")?;
            Some(format!(
                "{}/{}",
                word(&prefix["addr"])?,
                prefix["len"].as_u64()?
            ))
        }
        _ => None,
    }
}
