use oo7::Secret;

use crate::{
    service::{PrompterType, Service},
    tests::TestServiceSetup,
};

#[test]
fn prompter_choice_prefers_plasma_then_gnome_then_neutral() {
    // Plasma keeps priority, so existing Plasma sessions do not change
    for (gnome, neutral) in [(false, false), (false, true), (true, false), (true, true)] {
        assert!(Service::pick_graphical_prompter(true, gnome, neutral) == PrompterType::Plasma);
    }
    // A GNOME session keeps gcr even with a neutral prompter installed
    assert!(Service::pick_graphical_prompter(false, true, true) == PrompterType::GNOME);
    assert!(Service::pick_graphical_prompter(false, true, false) == PrompterType::GNOME);
    // Any other desktop: the neutral prompter replaces the gcr fallback
    assert!(Service::pick_graphical_prompter(false, false, true) == PrompterType::Neutral);
    // Nothing installed: GNOME's prompter, as before
    assert!(Service::pick_graphical_prompter(false, false, false) == PrompterType::GNOME);
}

#[test]
fn gnome_desktop_detection() {
    assert!(Service::desktop_is_gnome(Some("GNOME")));
    assert!(Service::desktop_is_gnome(Some("gnome")));
    assert!(Service::desktop_is_gnome(Some("GNOME-Classic:GNOME")));
    assert!(Service::desktop_is_gnome(Some("GNOME-Flashback:GNOME")));
    // Budgie 10 lists GNOME second for compatibility; it is not a GNOME session
    assert!(!Service::desktop_is_gnome(Some("Budgie:GNOME")));
    assert!(!Service::desktop_is_gnome(Some("Budgie")));
    assert!(!Service::desktop_is_gnome(Some("LXQt")));
    assert!(!Service::desktop_is_gnome(Some("KDE")));
    assert!(!Service::desktop_is_gnome(Some("sway")));
    assert!(!Service::desktop_is_gnome(Some("GNOMEish")));
    assert!(!Service::desktop_is_gnome(Some("")));
    assert!(!Service::desktop_is_gnome(None));
}

#[tokio::test]
async fn neutral_prompter_is_not_available_without_a_bus() -> Result<(), Box<dyn std::error::Error>>
{
    // The p2p test connection has no message bus to list names on
    let (_server, client) = crate::tests::create_p2p_connection().await?;
    assert!(!crate::neutral::prompter::neutral_prompter_available(&client).await);
    Ok(())
}

/// The protocol allows a pipe or a socket; the Plasma prompter's socket must
/// keep working next to the pipe the other tests use.
#[tokio::test]
async fn secret_is_read_from_a_socket_too() -> Result<(), Box<dyn std::error::Error>> {
    let setup = TestServiceSetup::plain_session(true).await?;
    setup.server.set_prompter_type(PrompterType::Neutral).await;
    setup.mock_prompter_neutral.set_use_socket(true);

    setup.lock_collection(&setup.collections[0]).await?;
    setup
        .service_api
        .unlock(&[setup.collections[0].inner().path()], None)
        .await?;
    assert!(!setup.collections[0].is_locked().await?);
    Ok(())
}

#[tokio::test]
async fn secret_is_read_from_a_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let setup = TestServiceSetup::plain_session(true).await?;
    setup.server.set_prompter_type(PrompterType::Neutral).await;
    setup.mock_prompter_neutral.set_use_socket(false);

    setup.lock_collection(&setup.collections[0]).await?;
    setup
        .service_api
        .unlock(&[setup.collections[0].inner().path()], None)
        .await?;
    assert!(!setup.collections[0].is_locked().await?);
    Ok(())
}

#[tokio::test]
async fn unlock_tells_the_prompter_which_collection() -> Result<(), Box<dyn std::error::Error>> {
    let setup = TestServiceSetup::plain_session(true).await?;
    setup.server.set_prompter_type(PrompterType::Neutral).await;

    setup.lock_collection(&setup.collections[0]).await?;
    setup
        .service_api
        .unlock(&[setup.collections[0].inner().path()], None)
        .await?;

    let calls = setup.mock_prompter_neutral.calls.lock().await.clone();
    assert_eq!(calls.len(), 1, "exactly one prompt: {calls:?}");
    assert_eq!(calls[0].0, "unlock");
    assert!(!calls[0].1.is_empty(), "the collection name is passed on");
    Ok(())
}

#[tokio::test]
async fn create_collection_uses_the_create_prompt() -> Result<(), Box<dyn std::error::Error>> {
    let setup = TestServiceSetup::plain_session(true).await?;
    setup.server.set_prompter_type(PrompterType::Neutral).await;

    setup
        .service_api
        .create_collection("MyNewKeyring", None, None)
        .await?;

    let calls = setup.mock_prompter_neutral.calls.lock().await.clone();
    assert_eq!(calls.len(), 1, "exactly one prompt: {calls:?}");
    assert_eq!(calls[0].0, "create");
    assert_eq!(calls[0].1, "MyNewKeyring");
    Ok(())
}

/// A prompter sending something that is not UTF-8 must dismiss the prompt, not
/// crash the daemon (the Plasma reader `expect`s here).
#[tokio::test]
async fn unreadable_secret_dismisses_the_prompt() -> Result<(), Box<dyn std::error::Error>> {
    let setup = TestServiceSetup::plain_session(true).await?;
    setup.server.set_prompter_type(PrompterType::Neutral).await;
    setup
        .set_password_queue(vec![Secret::blob([0xff, 0xfe, 0xfd])])
        .await;

    setup.lock_collection(&setup.collections[0]).await?;
    let result = setup
        .service_api
        .unlock(&[setup.collections[0].inner().path()], None)
        .await;

    assert!(
        matches!(result, Err(oo7::dbus::Error::Dismissed)),
        "got {result:?}"
    );
    assert!(setup.collections[0].is_locked().await?);
    Ok(())
}
