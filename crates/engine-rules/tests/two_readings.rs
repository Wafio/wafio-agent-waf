//! Four transforms decode more than in earlier releases, and a condition reads such a value both ways. Over many values
//! and chains: a rule that blocks matches whatever it matched before, and an allow rule matches nothing it did not.

use wafio_bytetext::transforms::transform_readings;
use wafio_engine_rules::{
    CustomGuiRule, RequestRuleContext, RuleCondition, TRANSFORMS_HOOK, gui_rule_matches,
};

/// What the decoders read in two ways, and what keeps them company.
const PARTS: &[&str] = &[
    "&", "&lt", "&lt;", "&copy", "&amp;", "&#60", "&#x3c;", "&#", ";", "=", "x", "1", "a", "A",
    "<", "\\", "\\u{41}", "\\u{", "}", "\\u0041", "\\x3c", "%", "%u", "%uFF1C", "%uff21", "%u003c",
    "%3C", "%25", "dW5p", "b24=", "c2Vs", "ZWN0", "PHN2Zz4", "==", " ", "\n", "-", "_", "+", "/",
    "union", "SElecT", "\u{ff1c}", "\u{a9}", "\"", "'", ".", "0",
];

/// The same for `base64_decode`, which reads a value only as a whole.
const BASE64_PARTS: &[&str] = &[
    "c2Vs", "ZWN0", "dW5p", "b24=", "PHN2", "Zz4", "PHN2Zz4", "Pz8_", "=", " ", "\n", "\t", "-",
    "_", "union",
];

/// The four, which read more now than in earlier releases.
const DECODERS: [&str; 4] = [
    "base64_decode",
    "html_entity_decode",
    "js_decode",
    "url_decode_uni",
];

/// Transforms that may stand before and after the four.
const OTHERS: &[&str] = &[
    "lowercase",
    "uppercase",
    "trim",
    "url_decode",
    "remove_whitespace",
    "compress_whitespace",
    "css_decode",
    "length",
    "hex_decode",
];

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// The text of the chain as this release decodes, and as the earlier ones did.
fn texts(value: &[u8], chain: &[String]) -> (Vec<u8>, Vec<u8>) {
    chain
        .iter()
        .fold((value.to_vec(), value.to_vec()), |(now, before), name| {
            let (made, was) = transform_readings(&before, name);
            (
                transform_readings(&now, name).0.into_owned(),
                was.unwrap_or(made).into_owned(),
            )
        })
}

fn holds(text: &[u8], operator: &str, needle: &[u8], negate: bool) -> bool {
    let found = match operator {
        "contains" => needle.is_empty() || text.windows(needle.len()).any(|w| w == needle),
        "starts_with" => text.starts_with(needle),
        _ => text == needle,
    };
    found != negate
}

#[test]
fn a_block_rule_keeps_what_it_matched_and_an_allow_rule_takes_nothing_new() {
    let _ = TRANSFORMS_HOOK.set(transform_readings);
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for decoder in DECODERS {
        let mut parted = 0;
        let parts = match decoder {
            "base64_decode" => BASE64_PARTS,
            _ => PARTS,
        };
        for i in 0..40_000 {
            let value: String = (0..1 + random.below(6))
                .map(|_| parts[random.below(parts.len())])
                .collect();
            let mut chain: Vec<String> = vec![decoder.into()];
            for _ in 0..random.below(3) {
                let other = OTHERS[random.below(OTHERS.len())];
                let at = random.below(chain.len() + 1);
                chain.insert(at, other.into());
            }
            // Half of the chains have a second of the four, so that what earlier releases made of a text goes on
            // through another of them.
            if random.below(2) == 0 {
                let second = DECODERS[random.below(DECODERS.len())];
                let at = random.below(chain.len() + 1);
                chain.insert(at, second.into());
            }
            let (now, before) = texts(value.as_bytes(), &chain);
            parted += usize::from(now != before);
            // A piece of either text, so that the rule often holds for one of them.
            let of = if random.below(2) == 0 { &before } else { &now };
            let of = String::from_utf8_lossy(of);
            let chars: Vec<char> = of.chars().collect();
            let needle: String = match chars.len() {
                0 => "x".into(),
                len => chars[random.below(len)..]
                    .iter()
                    .take(1 + random.below(6))
                    .collect(),
            };
            let operator = ["contains", "starts_with", "equals"][random.below(3)];
            let negate = random.below(3) == 0;
            let rule = |action: &str| CustomGuiRule {
                enabled: true,
                action: action.into(),
                conditions: vec![RuleCondition {
                    field: "query".into(),
                    operator: operator.into(),
                    value: needle.clone(),
                    negate,
                    case_sensitive: true,
                    transforms: chain.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let request = RequestRuleContext {
                query: value.clone().into_bytes(),
                ..Default::default()
            };
            let earlier = holds(&before, operator, needle.as_bytes(), negate);
            let say = || format!("{i}: {value:?} {chain:?} {operator} {needle:?} {negate}");
            if earlier {
                assert!(gui_rule_matches(&rule("block"), &request), "{}", say());
            } else {
                assert!(!gui_rule_matches(&rule("allow"), &request), "{}", say());
            }
        }
        // Enough of the values are read in two ways for this to prove something.
        assert!(parted > 2_000, "{decoder}: {parted}");
    }
}
