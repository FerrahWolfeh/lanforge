use crate::text;
use nftables::schema::Nftables;
use serde_json::{Value, json};
use std::collections::BTreeSet;

// Rules are checked on the structure nft receives (JSON), never as substrings: compact nft JSON
// writes `"field":"dport"` and `"right":500` apart, so a `contains("\"dport\": 500")` negation can
// never fail.

/// One compiled rule: its chain and its statements.
#[derive(Debug)]
pub(super) struct Rule {
    pub(super) chain: String,
    pub(super) expr: Vec<Value>,
}

/// The commands nft receives. Every ruleset checked here must also have a text form, or a
/// `custom_rules_file` would no longer apply in the same transaction.
pub(super) fn objects(ruleset: &Nftables<'static>) -> Vec<Value> {
    assert!(text::script(ruleset).is_some(), "no text form: {ruleset:?}");
    let v = serde_json::to_value(ruleset).unwrap();
    v["nftables"].as_array().unwrap().clone()
}

pub(super) fn rules(ruleset: &Nftables<'static>) -> Vec<Rule> {
    rules_of(&objects(ruleset))
}

/// The commands of an applied payload (the recorder keeps the batch as JSON).
pub(super) fn payload_objects(payload: &str) -> Vec<Value> {
    let doc: Value = serde_json::from_str(payload).expect("payload is JSON");
    doc["nftables"].as_array().unwrap().clone()
}

/// The rules of an applied payload.
pub(super) fn rules_in(payload: &str) -> Vec<Rule> {
    rules_of(&payload_objects(payload))
}

/// Each chain of an applied payload as `(name, policy)`; the policy is empty for none.
pub(super) fn chains_in(payload: &str) -> Vec<(String, String)> {
    payload_objects(payload)
        .iter()
        .filter_map(|o| o.pointer("/add/chain"))
        .map(|c| {
            (
                c["name"].as_str().unwrap_or_default().to_string(),
                c["policy"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Whether an applied payload declares the flowtable.
pub(super) fn payload_has_flowtable(payload: &str) -> bool {
    payload_objects(payload)
        .iter()
        .any(|o| o.pointer("/add/flowtable").is_some())
}

fn rules_of(objects: &[Value]) -> Vec<Rule> {
    objects
        .iter()
        .filter_map(|o| o.pointer("/add/rule"))
        .map(|r| Rule {
            chain: r["chain"].as_str().unwrap().to_string(),
            expr: r["expr"].as_array().unwrap().clone(),
        })
        .collect()
}

pub(super) fn chain_names(ruleset: &Nftables<'static>) -> Vec<String> {
    objects(ruleset)
        .iter()
        .filter_map(|o| o.pointer("/add/chain/name"))
        .map(|n| n.as_str().unwrap().to_string())
        .collect()
}

pub(super) fn has_flowtable(ruleset: &Nftables<'static>) -> bool {
    objects(ruleset)
        .iter()
        .any(|o| o.pointer("/add/flowtable").is_some())
}

pub(super) fn in_chain<'a>(rules: &'a [Rule], chain: &'a str) -> impl Iterator<Item = &'a Rule> {
    rules.iter().filter(move |r| r.chain == chain)
}

impl Rule {
    /// Some `match` statement whose `(left, right)` satisfies `f`.
    pub(super) fn matching(&self, f: impl Fn(&Value, &Value) -> bool) -> bool {
        self.expr
            .iter()
            .any(|s| s.get("match").is_some_and(|m| f(&m["left"], &m["right"])))
    }

    pub(super) fn meta(&self, key: &str, value: &str) -> bool {
        self.matching(|l, r| l.pointer("/meta/key") == Some(&json!(key)) && r == value)
    }

    pub(super) fn iif(&self, name: &str) -> bool {
        self.meta("iifname", name)
    }

    pub(super) fn iifname(&self) -> Option<&str> {
        self.expr.iter().find_map(|s| {
            let m = s.get("match")?;
            (m.pointer("/left/meta/key") == Some(&json!("iifname")))
                .then(|| m["right"].as_str())
                .flatten()
        })
    }

    /// `<protocol> <field> == value`.
    pub(super) fn payload(&self, protocol: &str, field: &str, value: impl Into<Value>) -> bool {
        let value = value.into();
        self.matching(|l, r| {
            l.pointer("/payload/protocol") == Some(&json!(protocol))
                && l.pointer("/payload/field") == Some(&json!(field))
                && *r == value
        })
    }

    /// A match on any `<protocol> dport` equal to `port` (tcp or udp).
    pub(super) fn dport(&self, port: u16) -> bool {
        self.payload("tcp", "dport", port) || self.payload("udp", "dport", port)
    }

    pub(super) fn any_payload_field(&self, field: &str) -> bool {
        self.matching(|l, _| l.pointer("/payload/field") == Some(&json!(field)))
    }

    pub(super) fn ct_dnat(&self) -> bool {
        self.matching(|l, r| l.pointer("/ct/key") == Some(&json!("status")) && r == "dnat")
    }

    pub(super) fn fib_local(&self) -> bool {
        self.matching(|l, r| l.pointer("/fib/result") == Some(&json!("type")) && r == "local")
    }

    pub(super) fn stmt(&self, key: &str) -> Option<&Value> {
        self.expr.iter().find_map(|s| s.get(key))
    }

    /// The terminal statement: `accept`, `drop`, `reject`, `masquerade`, `dnat`...
    pub(super) fn verdict(&self) -> Option<&str> {
        self.expr
            .last()?
            .as_object()?
            .keys()
            .next()
            .map(String::as_str)
    }
}

/// Every interface name a rule matches on (`iifname` / `oifname`).
pub(super) fn iface_names(rules: &[Rule]) -> BTreeSet<String> {
    rules
        .iter()
        .flat_map(|r| r.expr.iter())
        .filter_map(|s| s.get("match"))
        .filter(|m| {
            matches!(
                m.pointer("/left/meta/key").and_then(Value::as_str),
                Some("iifname" | "oifname")
            )
        })
        .filter_map(|m| m["right"].as_str().map(str::to_string))
        .collect()
}

/// An `input` accept for `proto` `port` coming in on `iface`.
pub(super) fn input_opens(rules: &[Rule], iface: &str, proto: &str, port: u16) -> bool {
    in_chain(rules, "input")
        .any(|r| r.iif(iface) && r.payload(proto, "dport", port) && r.verdict() == Some("accept"))
}

/// Every compiled rule that matches `port` as a destination port, whatever the chain.
pub(super) fn mentions_dport(rules: &[Rule], port: u16) -> bool {
    rules.iter().any(|r| r.dport(port))
}
