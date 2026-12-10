use oo7::{Secret, file::UnlockedKeyring};
use zbus::wire::{ObjectPath, OwnedObjectPath};

use crate::tests::TestServiceSetup;

/// Create a keyring on disk with a single item, stored with the given secret.
/// `None` stores it without a secret.
async fn create_keyring(
    dir: &std::path::Path,
    name: &str,
    secret: Option<Secret>,
) -> Result<(), Box<dyn std::error::Error>> {
    let keyring = UnlockedKeyring::open_at(dir, name, secret).await?;
    keyring
        .create_item(
            "Unencrypted Item",
            &[("app", "test-unenc")],
            Secret::text("plain-secret"),
            false,
        )
        .await?;
    keyring.write().await?;
    Ok(())
}

#[tokio::test]
async fn discover_unencrypted_keyrings() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopass", None).await?;

    // A keyring stored without a secret is discovered unlocked,
    // even when no secret is available at all
    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let nopass_collection = setup
        .server
        .collection_by_label("Nopass")
        .await
        .expect("nopass collection should be discovered");
    assert!(
        !nopass_collection.is_locked().await,
        "Should be discovered unlocked"
    );

    // Verify items are accessible
    let keyring_guard = nopass_collection.keyring.read().await;
    let unlocked = keyring_guard.as_ref().unwrap().as_unlocked();
    let items = unlocked.search_items(&[("app", "test-unenc")]).await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].label(), "Unencrypted Item");
    assert_eq!(items[0].secret(), Secret::text("plain-secret"));
    drop(keyring_guard);

    // Locking and unlocking without a secret still works
    nopass_collection.set_locked(true, None).await?;
    assert!(nopass_collection.is_locked().await);
    nopass_collection.set_locked(false, None).await?;
    assert!(!nopass_collection.is_locked().await);

    Ok(())
}

#[tokio::test]
async fn discover_unencrypted_keyring_with_empty_secret() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopass", None).await?;

    // An empty secret matches a keyring stored without a secret
    let secret = Secret::text("");
    let setup = TestServiceSetup::with_disk_keyrings(
        temp_dir.path().to_path_buf(),
        None,
        Some(secret.clone()),
    )
    .await?;

    let nopass_collection = setup
        .server
        .collection_by_label("Nopass")
        .await
        .expect("nopass collection should be discovered");
    assert!(
        !nopass_collection.is_locked().await,
        "Should be discovered unlocked"
    );

    Ok(())
}

#[tokio::test]
async fn keep_encrypted_keyring_locked_without_secret() -> Result<(), Box<dyn std::error::Error>> {
    for secret in [None, Some(Secret::text("wrong"))] {
        let temp_dir = tempfile::tempdir()?;
        tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
        create_keyring(temp_dir.path(), "enc", Some(Secret::text("password"))).await?;

        let setup =
            TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, secret)
                .await?;

        let enc_collection = setup
            .server
            .collection_by_label("Enc")
            .await
            .expect("enc collection should be discovered");
        assert!(
            enc_collection.is_locked().await,
            "Should not be unlocked without the matching secret"
        );
    }

    Ok(())
}

#[tokio::test]
async fn unlock_unencrypted_collection_with_empty_secret() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopass", None).await?;

    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let nopass_collection = setup
        .server
        .collection_by_label("Nopass")
        .await
        .expect("nopass collection should be discovered");

    // Unlocking without a secret works
    nopass_collection.set_locked(true, None).await?;
    nopass_collection.set_locked(false, None).await?;
    assert!(!nopass_collection.is_locked().await);

    // So does unlocking with an empty secret
    nopass_collection.set_locked(true, None).await?;
    nopass_collection
        .set_locked(false, Some(Secret::text("")))
        .await?;
    assert!(!nopass_collection.is_locked().await);

    Ok(())
}

#[tokio::test]
async fn unlock_unencrypted_collection_without_prompt() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopass", None).await?;

    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let nopass_collection = setup
        .server
        .collection_by_label("Nopass")
        .await
        .expect("nopass collection should be discovered");
    nopass_collection.set_locked(true, None).await?;

    // Unlocking a keyring stored without a secret never prompts
    let path: OwnedObjectPath = nopass_collection.path().to_owned().into();
    let (unlocked, prompt) = setup
        .server
        .set_locked(false, std::slice::from_ref(&path))
        .await?;
    assert!(prompt.is_empty(), "Unlocking should not require a prompt");
    assert_eq!(unlocked, vec![path]);
    assert!(!nopass_collection.is_locked().await);

    // Same when the unlock targets one of its items
    nopass_collection.set_locked(true, None).await?;
    let item_path: OwnedObjectPath =
        OwnedObjectPath::try_from(format!("{}/1", nopass_collection.path())).unwrap();
    let (unlocked, prompt) = setup
        .server
        .set_locked(false, std::slice::from_ref(&item_path))
        .await?;
    assert!(prompt.is_empty(), "Unlocking should not require a prompt");
    assert_eq!(unlocked, vec![item_path]);
    assert!(!nopass_collection.is_locked().await);

    Ok(())
}

#[tokio::test]
async fn keep_empty_keyring_locked_without_secret() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;

    // An empty keyring could have been stored with a secret, it is
    // not treated as unencrypted
    UnlockedKeyring::open_at(temp_dir.path(), "empty", Some(Secret::text("password")))
        .await?
        .write()
        .await?;

    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let empty_collection = setup
        .server
        .collection_by_label("Empty")
        .await
        .expect("empty collection should be discovered");
    assert!(
        empty_collection.is_locked().await,
        "An empty keyring should stay locked without a secret"
    );

    Ok(())
}

#[tokio::test]
async fn discover_keyring_encrypted_with_empty_secret() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopw", Some(Secret::text(""))).await?;

    // A keyring encrypted with the empty secret is discovered
    // unlocked, like one stored without a secret
    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let nopw_collection = setup
        .server
        .collection_by_label("Nopw")
        .await
        .expect("nopw collection should be discovered");
    assert!(
        !nopw_collection.is_locked().await,
        "Should be discovered unlocked"
    );

    Ok(())
}

#[tokio::test]
async fn unlock_empty_secret_keyring_without_prompt() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;
    tokio::fs::create_dir_all(temp_dir.path().join("keyrings/v1")).await?;
    create_keyring(temp_dir.path(), "nopw", Some(Secret::text(""))).await?;

    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    let nopw_collection = setup
        .server
        .collection_by_label("Nopw")
        .await
        .expect("nopw collection should be discovered");

    // Unlocking it again never prompts, including through the service
    let path: OwnedObjectPath = nopw_collection.path().to_owned().into();
    for _ in 0..2 {
        nopw_collection.set_locked(true, None).await?;

        let (unlocked_objects, prompt) = setup
            .server
            .set_locked(false, std::slice::from_ref(&path))
            .await?;
        assert!(prompt.is_empty(), "Unlocking should not require a prompt");
        assert_eq!(unlocked_objects, vec![path.clone()]);
        assert!(!nopw_collection.is_locked().await);
    }

    Ok(())
}

#[tokio::test]
async fn complete_collection_creation_unencrypted() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = tempfile::tempdir()?;

    let v1_dir = temp_dir.path().join("keyrings/v1");
    tokio::fs::create_dir_all(&v1_dir).await?;

    let setup =
        TestServiceSetup::with_disk_keyrings(temp_dir.path().to_path_buf(), None, None).await?;

    // Register a pending collection creation
    let prompt_path = ObjectPath::try_from("/org/freedesktop/secrets/prompt/p_unenc_test").unwrap();
    setup.server.pending_collections.lock().await.insert(
        prompt_path.to_owned().into(),
        ("Unenc".into(), "unenc".into()),
    );

    // Complete with None secret
    let collection_path = setup
        .server
        .complete_collection_creation(&prompt_path, None)
        .await?;

    // Verify the collection exists and is unlocked
    let collection = setup
        .server
        .collection_from_path(&ObjectPath::try_from(collection_path.as_str()).unwrap())
        .await
        .expect("collection should exist");

    assert!(
        !collection.is_locked().await,
        "Newly created unencrypted collection should be unlocked"
    );

    // Add an item and verify it works
    let keyring_guard = collection.keyring.read().await;
    let unlocked = keyring_guard.as_ref().unwrap().as_unlocked();
    unlocked
        .create_item(
            "Test Item",
            &[("created", "unenc-test")],
            Secret::text("test-value"),
            false,
        )
        .await?;

    let items = unlocked.search_items(&[("created", "unenc-test")]).await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].secret(), Secret::text("test-value"));

    Ok(())
}
