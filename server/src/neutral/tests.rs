use crate::service::{PrompterType, Service};

#[test]
fn prompter_choice_prefers_plasma_then_neutral_then_gnome() {
    // Plasma keeps priority, so existing Plasma sessions do not change
    assert!(Service::pick_graphical_prompter(true, true) == PrompterType::Plasma);
    assert!(Service::pick_graphical_prompter(true, false) == PrompterType::Plasma);
    // A neutral prompter replaces the gcr fallback
    assert!(Service::pick_graphical_prompter(false, true) == PrompterType::Neutral);
    // Nothing installed: GNOME's prompter, as before
    assert!(Service::pick_graphical_prompter(false, false) == PrompterType::GNOME);
}

#[tokio::test]
async fn neutral_prompter_is_not_available_without_a_bus() -> Result<(), Box<dyn std::error::Error>>
{
    // The p2p test connection has no message bus to list names on
    let (_server, client) = crate::tests::create_p2p_connection().await?;
    assert!(!crate::neutral::prompter::neutral_prompter_available(&client).await);
    Ok(())
}
