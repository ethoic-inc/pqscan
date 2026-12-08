use std::process::Command;

fn pqscan(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqscan"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run pqscan");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn demo_findings_and_exit_code() {
    let (code, out) = pqscan(&["scan", "examples/demo", "--format", "json"]);
    assert_eq!(code, 1, "high findings must fail by default");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let hits: Vec<(String, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["id"].as_str().unwrap().to_string(),
                f["location"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    for (id, loc) in [
        ("PQ101", "examples/demo/app.py"),
        ("PQ102", "examples/demo/app.py"),
        ("PQ302", "examples/demo/app.py"),
        ("PQ304", "examples/demo/nginx.conf"),
        ("PQ105", "examples/demo/nginx.conf"),
        ("PQ402", "examples/demo/server.crt"),
        ("PQ403", "examples/demo/deploy_key.pub"),
        ("PQ901", "examples/demo/server.go"),
    ] {
        assert!(
            hits.contains(&(id.into(), loc.into())),
            "missing {id} in {loc}: {hits:?}"
        );
    }
    // The suppressed MD5 line must stay quiet.
    assert!(!hits.iter().any(|(id, _)| id == "PQ306"));
}

#[test]
fn fail_on_never_and_sarif_shape() {
    let (code, out) = pqscan(&[
        "scan",
        "examples/demo",
        "--format",
        "sarif",
        "--fail-on",
        "never",
    ]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rule_ids: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for r in run["results"].as_array().unwrap() {
        assert!(
            rule_ids.contains(&r["ruleId"].as_str().unwrap()),
            "result rule missing from driver"
        );
        assert!(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());
    }
}

#[test]
fn exclude_and_bad_path() {
    let (code, out) = pqscan(&[
        "scan",
        "examples/demo",
        "--exclude",
        "*.py",
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    assert_eq!(code, 0);
    assert!(!out.contains("app.py"));
    let (code, _) = pqscan(&["scan", "does/not/exist"]);
    assert_eq!(code, 2);
}
