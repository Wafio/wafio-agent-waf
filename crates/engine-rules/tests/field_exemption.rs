//! A tuning rule that switches engines off for named fields of the body.

use wafio_engine_rules::*;

fn plan(tuning: &str) -> TuningPlan {
    let doc = format!(r#"{{"path_exceptions":[{{"path":"/p","tuning":{tuning}}}]}}"#);
    let load = load_rules_json(doc.as_bytes()).unwrap();
    let tuning = load.path_exceptions[0].tuning.as_ref().unwrap();
    merge_effect_into_plan(None, &tuning.effect, &tuning.target)
}

#[test]
fn engines_are_off_for_the_fields_that_are_named() {
    let plan = plan(
        r#"{"target":{"components":["json:/content","form:content"],"match":"exact"},
            "effect":{"skip_semantic_in_target":["cmd"," XSS "]}}"#,
    );
    let skip = &plan.field_skips[0];
    assert_eq!(skip.components, ["json:/content", "form:content"]);
    assert_eq!(skip.engines.iter().collect::<Vec<_>>(), ["cmd", "xss"]);
    assert!(!plan.skips_any_semantic_engine() && !plan.log_only);
}

#[test]
fn a_target_without_that_effect_changes_nothing() {
    let whole =
        plan(r#"{"target":{"components":["json:/content"]},"effect":{"skip_semantic":["cmd"]}}"#);
    assert!(whole.skips_semantic_engine("cmd") && whole.field_skips.is_empty());
    let regex = plan(
        r#"{"target":{"components":["json:/.*"],"match":"regex"},"effect":{"skip_semantic_in_target":["cmd"]}}"#,
    );
    assert!(regex.field_skips.is_empty() && !regex.skips_any_semantic_engine());
}
