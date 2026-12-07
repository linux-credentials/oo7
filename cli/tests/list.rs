use std::{path::Path, process::Command};

use oo7::file::UnlockedKeyring;

/// Attributes intentionally not in alphabetical order.
const ATTRIBUTES: [(&str, &str); 4] = [
    ("zzz", "zebra"),
    ("username", "bilelmoussaoui"),
    ("aaa", "aardvark"),
    ("service", "smtp"),
];

async fn create_fake_keyring(dir: &Path) {
    let keyring = UnlockedKeyring::open_at(dir, "fake", None).await.unwrap();

    for n in 0..4 {
        let mut attributes: Vec<(&str, String)> = ATTRIBUTES
            .iter()
            .map(|(k, v)| (*k, v.to_string()))
            .collect();
        attributes.push(("index", n.to_string()));

        keyring
            .create_item(
                &format!("Item {n}"),
                &attributes,
                format!("secret-{n}"),
                false,
            )
            .await
            .unwrap();
    }

    keyring.write().await.unwrap();
}

fn run_list(keyring: &Path, json: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oo7-cli"));
    command.arg("list").arg("--keyring").arg(keyring);
    if json {
        command.arg("--json");
    }

    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn list_output_is_stable_across_invocations() {
    let dir = tempfile::tempdir().unwrap();
    create_fake_keyring(dir.path()).await;
    let keyring = dir.path().join("keyrings/v1/fake.keyring");

    let plain = run_list(&keyring, false);
    let json = run_list(&keyring, true);
    for _ in 0..4 {
        assert_eq!(plain, run_list(&keyring, false));
        assert_eq!(json, run_list(&keyring, true));
    }

    // Attributes are printed in a stable, sorted order.
    assert!(plain.contains(
        "attributes = {\"aaa\": \"aardvark\", \"index\": \"0\", \"service\": \"smtp\", \
         \"username\": \"bilelmoussaoui\", \"zzz\": \"zebra\"}"
    ));
}
