// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/display.json` (PROTOCOL.md §8), including the contract's `e879d84a…` anchor.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, hex, vectors};
use pp_core::display::{
    DeviceLabel, Display, FactValue, build_display, canonical_display_bytes, display_digest,
};
use pp_core::wire::WireBinding;
use serde_json::{Value, json};

fn fact_value(v: &Value) -> FactValue {
    match v {
        Value::String(s) => FactValue::Str(s.clone()),
        Value::Bool(b) => FactValue::Bool(*b),
        Value::Number(n) => FactValue::Num(n.as_f64().unwrap()),
        other => panic!("bad fact {other}"),
    }
}

fn fact_list(facts: &[(String, FactValue)]) -> Value {
    Value::Array(
        facts
            .iter()
            .map(|(l, v)| {
                let v = match v {
                    FactValue::Str(s) => json!(s),
                    FactValue::Bool(b) => json!(b),
                    FactValue::Num(n) => json!(n),
                };
                json!([l, v])
            })
            .collect(),
    )
}

fn contract_anchor(case: &Value) {
    let d = &case["display"];
    let opt = |k: &str| d[k].as_str().map(str::to_owned);
    let display = Display {
        headline: d["headline"].as_str().unwrap().to_owned(),
        items: d["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i.as_str().unwrap().to_owned())
            .collect(),
        request_line: opt("requestLine"),
        query: opt("query"),
        facts: case["factList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_str().unwrap().to_owned(), fact_value(&p[1])))
            .collect(),
        attachments: opt("attachments"),
        opaque_body: opt("opaqueBody"),
    };
    let action = case["action"].as_str().unwrap();
    let bytes = canonical_display_bytes(&display, action).unwrap();
    assert_eq!(
        hex(&bytes),
        case["expect"]["canonicalHex"].as_str().unwrap()
    );
    let digest = hex(&display_digest(&display, action).unwrap());
    assert_eq!(digest, case["expect"]["displayDigest"].as_str().unwrap());
    assert!(digest.starts_with("e879d84a"));
    // The serialised Display equals the vector's JSON.
    assert_eq!(serde_json::to_value(&display).unwrap(), *d);
}

#[test]
fn every_display_vector_gives_the_same_action_display_json_canonical_bytes_and_display_digest() {
    let v = vectors("display.json");
    let (mut built, mut refused, mut anchors) = (0, 0, 0);
    for case in cases(&v, "cases") {
        let name = case["name"].as_str().unwrap();
        if case["contractAnchor"] == true {
            contract_anchor(case);
            anchors += 1;
            continue;
        }
        let wire: WireBinding = serde_json::from_value(case["binding"].clone()).unwrap();
        let binding = wire
            .into_core()
            .unwrap_or_else(|e| panic!("case {name}: {e}"));
        let dev = &case["device"];
        let label = DeviceLabel::new(
            dev["name"].as_str().unwrap(),
            dev["assurance"].as_str().unwrap(),
        );
        let expect = &case["expect"];
        let got = label
            .map_err(|e| e.code())
            .and_then(|l| build_display(&binding, &l).map_err(|e| e.code()));
        if expect["ok"] == false {
            assert_eq!(
                got.unwrap_err(),
                expect["code"].as_str().unwrap(),
                "case {name}"
            );
            refused += 1;
            continue;
        }
        let (display, action) = got.unwrap_or_else(|e| panic!("case {name}: {e}"));
        assert_eq!(action, expect["action"].as_str().unwrap(), "case {name}");
        assert_eq!(
            serde_json::to_value(&display).unwrap(),
            expect["display"],
            "case {name}"
        );
        assert_eq!(fact_list(&display.facts), expect["factList"], "case {name}");
        let bytes = canonical_display_bytes(&display, &action).unwrap();
        assert_eq!(
            hex(&bytes),
            expect["canonicalHex"].as_str().unwrap(),
            "case {name}"
        );
        assert_eq!(
            hex(&display_digest(&display, &action).unwrap()),
            expect["displayDigest"].as_str().unwrap(),
            "case {name}"
        );
        // The JSON text keeps fact order (labels are never integer-like).
        let text = serde_json::to_string(&display).unwrap();
        let mut at = 0;
        for (label, _) in &display.facts {
            let pos = text[at..].find(&format!("\"{label}\":")).unwrap() + at;
            at = pos;
        }
        built += 1;
    }
    assert_eq!((built, refused, anchors), (23, 10, 1));
}

#[test]
fn integer_like_fact_labels_come_first_as_in_object_entries() {
    let d = |facts: Vec<(&str, &str)>| Display {
        headline: "h".into(),
        items: vec![],
        request_line: None,
        query: None,
        facts: facts
            .into_iter()
            .map(|(l, v)| (l.to_owned(), FactValue::Str(v.to_owned())))
            .collect(),
        attachments: None,
        opaque_body: None,
    };
    let a = canonical_display_bytes(&d(vec![("x", "1"), ("2", "a"), ("1", "b")]), "a").unwrap();
    let b = canonical_display_bytes(&d(vec![("1", "b"), ("2", "a"), ("x", "1")]), "a").unwrap();
    assert_eq!(a, b);
    // "01" and "4294967295" are not array indices: insertion order.
    let c = canonical_display_bytes(&d(vec![("01", "a"), ("4294967295", "b")]), "a").unwrap();
    let e = canonical_display_bytes(&d(vec![("4294967295", "b"), ("01", "a")]), "a").unwrap();
    assert_ne!(c, e);
    // A duplicate label (impossible in a JS object) and a non-finite number are refused.
    assert!(canonical_display_bytes(&d(vec![("x", "1"), ("x", "2")]), "a").is_err());
    let mut n = d(vec![]);
    n.facts.push(("n".into(), FactValue::Num(f64::NAN)));
    assert!(canonical_display_bytes(&n, "a").is_err());
}

#[test]
fn numbers_are_spelled_as_javascript_string_does() {
    use pp_core::display::js_number;
    for (n, s) in [
        (3.0, "3"),
        (-0.0, "0"),
        (0.1, "0.1"),
        (1.5e-7, "1.5e-7"),
        (0.000001, "0.000001"),
        (1e21, "1e+21"),
        (123456789012345680000.0, "123456789012345680000"),
        (-2.5, "-2.5"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (5e-324, "5e-324"),
    ] {
        assert_eq!(js_number(n).as_deref(), Some(s), "{n}");
    }
    assert_eq!(js_number(f64::INFINITY), None);
}
