// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2025 Harald Sitter <sitter@kde.org>
//
// Neutral (toolkit independent) prompter backend. Derived from the Plasma
// backend (plasma/prompter.rs); the protocol has the same shape, under oo7's
// own name and with an extensible `options` dictionary.
// Protocol definition: protocol/org.oo7.Prompter.xml in the
// moneypenny repository.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use ashpd::WindowIdentifierType;
use gettextrs::gettext;
use oo7::{Secret, dbus::ServiceError};
use serde::Serialize;
use zbus::{
    object_server::SignalEmitter,
    wire::{self, ObjectPath, OwnedFd, OwnedObjectPath, OwnedVariant, Type},
};

use crate::{
    prompt::{MAX_UNLOCK_ATTEMPTS, Prompt, PromptRole},
    service::Service,
};

#[repr(i32)]
#[derive(Type, Serialize)]
pub enum CallbackAction {
    Dismiss = 0,
    Keep = 1,
}

/// Whether a neutral prompter is installed (D-Bus activatable) or running.
///
/// Deliberately not cached, and not tied to `XDG_CURRENT_DESKTOP`: any desktop
/// can ship a prompter that speaks this protocol.
#[must_use]
pub async fn neutral_prompter_available(connection: &zbus::Connection) -> bool {
    // Detection must never be able to hold up a prompt, so a bus that does not
    // answer counts as "not available".
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let proxy = zbus::fdo::DBusProxy::new(connection).await.ok()?;
        let name = NEUTRAL_PROMPTER_NAME;
        if let Ok(running) = proxy.list_names().await
            && running.iter().any(|n| n.as_str() == name)
        {
            return Some(true);
        }
        let activatable = proxy.list_activatable_names().await.ok()?;
        Some(activatable.iter().any(|n| n.as_str() == name))
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

pub const NEUTRAL_PROMPTER_NAME: &str = "org.oo7.Prompter";

#[zbus::proxy(
    default_service = "org.oo7.Prompter",
    interface = "org.oo7.Prompter",
    default_path = "/org/oo7/Prompter"
)]
pub trait NeutralPrompter {
    fn unlock_collection_prompt(
        &self,
        request: &ObjectPath<'_>,
        window_id: &str,
        activation_token: &str,
        collection_name: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> Result<(), ServiceError>;
    fn create_collection_prompt(
        &self,
        request: &ObjectPath<'_>,
        window_id: &str,
        activation_token: &str,
        collection_name: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> Result<(), ServiceError>;
}

/// Read the secret the prompter sent: UTF-8 text until EOF.
///
/// The fd may be a pipe or a socket, blocking or not, so it is not assumed to
/// be a Unix socket. It is put in blocking mode and drained on a blocking
/// thread, which keeps this free of `unsafe` and of tokio's fd registration
/// rules.
async fn read_secret(fd: OwnedFd) -> std::io::Result<Option<Secret>> {
    use std::io::Read;

    let owned: std::os::fd::OwnedFd = fd.into();
    rustix::fs::fcntl_setfl(&owned, rustix::fs::OFlags::empty())?;

    let text = tokio::task::spawn_blocking(move || {
        let mut text = String::new();
        std::fs::File::from(owned).read_to_string(&mut text)?;
        Ok::<_, std::io::Error>(text)
    })
    .await
    .map_err(std::io::Error::other)??;

    tracing::debug!("Read secret from fd, length {}", text.len());
    Ok(if text.is_empty() {
        None
    } else {
        Some(Secret::from(text))
    })
}

#[derive(Clone)]
pub struct NeutralPrompterCallback {
    service: Service,
    prompt_path: OwnedObjectPath,
    path: OwnedObjectPath,
    failed_attempts: Arc<AtomicU32>,
}

#[zbus::interface(name = "org.oo7.Prompter.Request")]
impl NeutralPrompterCallback {
    pub async fn accepted(&self, result_fd: OwnedFd) -> Result<CallbackAction, ServiceError> {
        let prompt_path = &self.prompt_path;
        let Some(prompt) = self.service.prompt(prompt_path).await else {
            return Err(ServiceError::NoSuchObject(format!(
                "Prompt '{prompt_path}' does not exist."
            )));
        };

        tracing::debug!("User accepted the prompt.");

        let secret = match read_secret(result_fd).await {
            Ok(secret) => secret,
            Err(err) => {
                tracing::error!("Failed to read the secret from the prompter: {err}");
                self.prompter_dismissed(self.prompt_path.clone()).await?;
                return Ok(CallbackAction::Dismiss);
            }
        };

        self.on_reply(&prompt, secret).await
    }

    pub async fn rejected(&self) -> Result<CallbackAction, ServiceError> {
        tracing::debug!("User rejected the prompt.");
        self.prompter_dismissed(self.prompt_path.clone()).await?;
        Ok(CallbackAction::Dismiss) // simply dismiss without further action
    }

    pub async fn dismissed(&self) -> Result<(), ServiceError> {
        // This is only does check if the prompt is tracked on Service
        let path = &self.prompt_path;
        if let Some(_prompt) = self.service.prompt(path).await {
            self.service
                .object_server()
                .remove::<Prompt, _>(path)
                .await?;
            self.service.remove_prompt(path).await;
        }
        self.service
            .object_server()
            .remove::<Self, _>(&self.path)
            .await?;

        Ok(())
    }

    #[zbus(signal)]
    pub async fn retry(signal_emitter: &SignalEmitter<'_>, reason: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn dismiss(signal_emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

impl NeutralPrompterCallback {
    pub async fn new(service: Service, prompt_path: OwnedObjectPath) -> Self {
        let index = service.prompt_index();
        Self {
            path: OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/prompter/p{index}"))
                .unwrap(),
            service,
            prompt_path,
            failed_attempts: Arc::new(AtomicU32::new(0)),
        }
    }

    pub fn path(&self) -> &ObjectPath<'_> {
        &self.path
    }

    pub async fn start(
        &self,
        role: &PromptRole,
        window_id: Option<WindowIdentifierType>,
        collection_name: &str,
    ) -> Result<(), ServiceError> {
        let path = self.path.clone();
        let prompter = NeutralPrompterProxy::new(&self.service.connection()).await?;
        let window_id = match window_id {
            Some(id) => id.to_string(),
            None => String::new(),
        };
        let collection_name = collection_name.to_string();

        match role {
            PromptRole::Unlock => {
                tokio::spawn(async move {
                    prompter
                        .unlock_collection_prompt(
                            &path,
                            &window_id,
                            "",
                            collection_name.as_str(),
                            HashMap::new(),
                        )
                        .await
                });
            }
            PromptRole::CreateCollection => {
                tokio::spawn(async move {
                    prompter
                        .create_collection_prompt(
                            &path,
                            &window_id,
                            "",
                            collection_name.as_str(),
                            HashMap::new(),
                        )
                        .await
                });
            }
            PromptRole::ChangePassword => {
                tokio::spawn(async move {
                    prompter
                        .unlock_collection_prompt(
                            &path,
                            &window_id,
                            "",
                            collection_name.as_str(),
                            HashMap::new(),
                        )
                        .await
                });
            }
        }

        Ok(())
    }

    async fn on_reply(
        &self,
        prompt: &Prompt,
        secret: Option<Secret>,
    ) -> Result<CallbackAction, ServiceError> {
        // Handle each role differently based on what validation/preparation is
        // needed
        match prompt.role() {
            PromptRole::Unlock => {
                if prompt.on_unlock_collection(secret).await? {
                    Ok(CallbackAction::Dismiss)
                } else {
                    let attempts = self.failed_attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    if attempts >= MAX_UNLOCK_ATTEMPTS {
                        tracing::warn!(
                            "Maximum unlock attempts ({MAX_UNLOCK_ATTEMPTS}) reached, \
                             dismissing prompt."
                        );
                        self.prompter_dismissed(self.prompt_path.clone()).await?;
                        Ok(CallbackAction::Dismiss)
                    } else {
                        tracing::debug!("Unlock failed, sending retry signal.");
                        let emitter = SignalEmitter::from_parts(
                            self.service.connection().clone(),
                            self.path().clone(),
                        );
                        NeutralPrompterCallback::retry(
                            &emitter,
                            &gettext("The unlock password was incorrect"),
                        )
                        .await?;

                        Ok(CallbackAction::Keep)
                    }
                }
            }
            PromptRole::CreateCollection => {
                prompt.on_create_collection(secret).await?;
                Ok(CallbackAction::Dismiss)
            }
            PromptRole::ChangePassword => {
                prompt.on_change_password(secret).await?;
                Ok(CallbackAction::Dismiss)
            }
        }
    }

    async fn prompter_dismissed(&self, prompt_path: OwnedObjectPath) -> Result<(), ServiceError> {
        self.service.remove_pending_unlocks(&prompt_path).await;
        let signal_emitter = self.service.signal_emitter(prompt_path)?;
        let result = wire::Variant::new::<Vec<OwnedObjectPath>>(vec![])
            .try_into_owned()
            .unwrap();

        tokio::spawn(async move { Prompt::completed(&signal_emitter, true, result).await });
        Ok(())
    }
}
