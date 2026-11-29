//! Sanity checks for openapi.yaml: it parses, documents the account endpoints, and every
//! `$ref` points at something that exists.

use serde_json::Value;

fn spec() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"))
        .expect("read openapi.yaml");
    serde_saphyr::from_str(&text).expect("openapi.yaml is valid YAML")
}

fn collect_refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                if k == "$ref" {
                    if let Some(s) = val.as_str() {
                        out.push(s.to_string());
                    }
                }
                collect_refs(val, out);
            }
        }
        Value::Array(seq) => seq.iter().for_each(|x| collect_refs(x, out)),
        _ => {}
    }
}

fn resolve<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let path = reference.strip_prefix("#/")?;
    path.split('/').try_fold(root, |node, key| node.get(key))
}

#[test]
fn documents_account_endpoints() {
    let spec = spec();
    let paths = spec.get("paths").expect("paths");
    for p in [
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/user",
        "/api/v1/user/password",
        "/api/v1/user/sessions",
        "/api/v1/user/keys",
        "/api/v1/user/keys/{id}",
        "/api/v1/repos/{id}/keys",
        "/api/v1/repos/{id}/keys/{key_id}",
        "/api/v1/admin/users",
        "/api/v1/admin/users/{id}",
    ] {
        assert!(paths.get(p).is_some(), "{p} missing from openapi.yaml");
    }
}

#[test]
fn every_ref_resolves() {
    let spec = spec();
    let mut refs = Vec::new();
    collect_refs(&spec, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        assert!(resolve(&spec, &r).is_some(), "dangling $ref {r}");
    }
}
