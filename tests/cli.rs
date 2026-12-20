//! `wist-pki` CLI 集成测试：验证栈脚本依赖的幂等/算法/重签语义确实固化在 Rust 里。

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wist-pki")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run wist-pki")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wist-pki-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn key_ensure_generates_p384_and_derives_public_line_idempotently() {
    let dir = temp_dir("key");
    let key = dir.join("signing.key");
    let pub_line = dir.join("signing.pub");
    let key_s = key.to_str().unwrap();
    let pub_s = pub_line.to_str().unwrap();

    let out = run(&["key", "ensure", "--key", key_s, "--public-line", pub_s]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first_key = std::fs::read_to_string(&key).expect("key");
    let line = std::fs::read_to_string(&pub_line).expect("pub");
    let line = line.trim();
    assert!(line.starts_with("ecdsa-p384-sha384:"), "{line}");
    assert_eq!(line.len(), "ecdsa-p384-sha384:".len() + 194);

    // 第二次运行不重写密钥。
    let out = run(&["key", "ensure", "--key", key_s, "--public-line", pub_s]);
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(&key).expect("key"), first_key);

    // 旧 Ed25519 密钥仍导出裸 64-hex 公钥行。
    let ed_key = dir.join("legacy-ed.key");
    let ed_pub = dir.join("legacy-ed.pub");
    let out = run(&[
        "key",
        "ensure",
        "--key",
        ed_key.to_str().unwrap(),
        "--alg",
        "ed25519",
        "--public-line",
        ed_pub.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ed_line = std::fs::read_to_string(&ed_pub).expect("ed pub");
    let ed_line = ed_line.trim();
    assert_eq!(ed_line.len(), 64, "{ed_line}");
    assert!(
        ed_line.chars().all(|ch| ch.is_ascii_hexdigit()),
        "{ed_line}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leaf_ensure_refreshes_when_san_expands_but_keeps_ca_and_key() {
    let dir = temp_dir("leaf");
    let ca_crt = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    let cert_s = cert.to_str().unwrap();
    let key_s = key.to_str().unwrap();
    let ca_crt_s = ca_crt.to_str().unwrap();
    let ca_key_s = ca_key.to_str().unwrap();

    assert!(
        run(&[
            "ca", "ensure", "--cert", ca_crt_s, "--key", ca_key_s, "--cn", "Test CA", "--days",
            "30",
        ])
        .status
        .success()
    );
    let ca_before = std::fs::read_to_string(&ca_crt).expect("ca");

    let base = [
        "leaf",
        "ensure",
        "--cert",
        cert_s,
        "--key",
        key_s,
        "--cn",
        "svc.example",
        "--days",
        "30",
        "--eku",
        "serverAuth",
        "--refresh",
        "san",
        "--ca-cert",
        ca_crt_s,
        "--ca-key",
        ca_key_s,
    ];
    let mut args = base.to_vec();
    args.push("--san");
    args.push("DNS:svc.example,DNS:localhost,IP:127.0.0.1");
    let out = run(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cert_before = std::fs::read_to_string(&cert).expect("cert");
    let key_before = std::fs::read_to_string(&key).expect("key");

    // 同 SAN → 跳过，不重发证书。
    let out = run(&args);
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(&cert).expect("cert"), cert_before);

    // SAN 扩展 → 重签，但复用私钥且 CA 不变。
    let mut expanded = base.to_vec();
    expanded.push("--san");
    expanded.push("DNS:svc.example,DNS:localhost,DNS:alt.example,IP:127.0.0.1");
    let out = run(&expanded);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(std::fs::read_to_string(&cert).expect("cert"), cert_before);
    assert_eq!(std::fs::read_to_string(&key).expect("key"), key_before);
    assert_eq!(std::fs::read_to_string(&ca_crt).expect("ca"), ca_before);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_ensure_refuses_partial_or_existing_when_requested() {
    let dir = temp_dir("ca");
    let cert = dir.join("ca.crt");
    let key = dir.join("ca.key");
    let cert_s = cert.to_str().unwrap();
    let key_s = key.to_str().unwrap();
    let args = [
        "ca", "ensure", "--cert", cert_s, "--key", key_s, "--cn", "CA", "--days", "30",
    ];
    assert!(run(&args).status.success());
    // 默认幂等跳过。
    assert!(run(&args).status.success());
    // 半在场：只有证书缺私钥时必须失败。
    std::fs::remove_file(&key).expect("remove key");
    let out = run(&args);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("不完整"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
