use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

use formatx::formatx;
use gettextrs::gettext;
use oo7::{Key, ashpd::WindowIdentifierType, dbus::ServiceError};
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use zbus::wire::{self, ObjectPath, Optional, OwnedObjectPath, Type, Variant, as_variant};

use super::secret_exchange;
use crate::{
    error::custom_service_error,
    prompt::{MAX_UNLOCK_ATTEMPTS, Prompt, PromptRole},
    service::Service,
};

/// Custom serde module to handle GCR's double-Variant wrapping bug
///
/// See: https://gitlab.gnome.org/GNOME/gcr/-/merge_requests/169
mod double_value_optional {
    use super::*;

    fn unwrap_double_value<'de>(outer_value: Variant<'de>) -> Result<Variant<'de>, String> {
        match outer_value.downcast_ref::<Variant>() {
            Ok(_) => outer_value
                .downcast::<Variant>()
                .map_err(|e| format!("Failed to unwrap double-wrapped Variant: {e}")),
            Err(_) => Ok(outer_value),
        }
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: TryFrom<Variant<'de>> + wire::Type,
        T::Error: std::fmt::Display,
    {
        let outer_value = Variant::deserialize(deserializer)?;
        let value_to_deserialize =
            unwrap_double_value(outer_value).map_err(serde::de::Error::custom)?;

        match T::try_from(value_to_deserialize) {
            Ok(val) => Ok(Some(val)),
            Err(_) => Ok(None),
        }
    }

    pub fn deserialize_window_id<'de, D>(
        deserializer: D,
    ) -> Result<Option<WindowIdentifierType>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let outer_value = Variant::deserialize(deserializer)?;
        let value = unwrap_double_value(outer_value).map_err(serde::de::Error::custom)?;

        match String::try_from(value) {
            Ok(s) if !s.is_empty() => Ok(std::str::FromStr::from_str(&s).ok()),
            _ => Ok(None),
        }
    }
}

#[derive(Serialize, Deserialize, Type, Default)]
#[zbus(signature = "dict")]
#[serde(rename_all = "kebab-case")]
// GcrPrompt properties <https://gitlab.gnome.org/GNOME/gcr/-/blob/main/gcr/gcr-prompt.c#L95>
pub struct Properties {
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    title: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    message: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    description: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    warning: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    password_new: Option<bool>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    password_strength: Option<i32>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    choice_label: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    choice_chosen: Option<bool>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize_window_id",
        skip_serializing_if = "Option::is_none",
        default
    )]
    caller_window: Option<WindowIdentifierType>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    continue_label: Option<String>,
    #[serde(
        serialize_with = "as_variant::optional::serialize",
        deserialize_with = "double_value_optional::deserialize",
        skip_serializing_if = "Option::is_none",
        default
    )]
    cancel_label: Option<String>,
}

impl Properties {
    fn for_change_password_old(
        keyring: &str,
        warning: Option<&str>,
        window_id: Option<&WindowIdentifierType>,
    ) -> Self {
        Self {
            title: Some(gettext("Change Keyring Password")),
            message: Some(
                formatx!(gettext("Enter the old password for the “{}” keyring"), keyring)
                    .expect("Wrong format in translatable string"),
            ),
            description: Some(
                formatx!(
                    gettext("An application wants to change the password for the “{}” keyring. Enter the old password for it."),
                    keyring,
                )
                .expect("Wrong format in translatable string"),
            ),
            warning: warning.map(ToOwned::to_owned),
            password_new: None,
            password_strength: None,
            choice_label: None,
            choice_chosen: None,
            caller_window: window_id.map(ToOwned::to_owned),
            continue_label: Some(gettext("Continue")),
            cancel_label: Some(gettext("Cancel")),
        }
    }

    fn for_change_password_new(keyring: &str, window_id: Option<&WindowIdentifierType>) -> Self {
        Self {
            title: Some(gettext("Change Keyring Password")),
            message: Some(
                formatx!(gettext("Choose a new password for the “{}” keyring"), keyring)
                    .expect("Wrong format in translatable string"),
            ),
            description: Some(
                formatx!(
                    gettext("An application wants to change the password for the “{}” keyring. Choose the new password you want to use for it."),
                    keyring,
                )
                .expect("Wrong format in translatable string"),
            ),
            warning: Some(gettext("This operation cannot be reverted")),
            password_new: Some(true),
            password_strength: None,
            choice_label: None,
            choice_chosen: None,
            caller_window: window_id.map(ToOwned::to_owned),
            continue_label: Some(gettext("Continue")),
            cancel_label: Some(gettext("Cancel")),
        }
    }

    fn for_unlock(
        keyring: &str,
        warning: Option<&str>,
        window_id: Option<&WindowIdentifierType>,
    ) -> Self {
        Self {
            title: Some(gettext("Unlock Keyring")),
            message: Some(gettext("Authentication required")),
            description: Some(
                formatx!(
                    gettext("An application wants access to the keyring “{}”, but it is locked",),
                    keyring,
                )
                .expect("Wrong format in translatable string"),
            ),
            warning: warning.map(ToOwned::to_owned),
            password_new: None,
            password_strength: None,
            choice_label: None,
            choice_chosen: None,
            caller_window: window_id.map(ToOwned::to_owned),
            continue_label: Some(gettext("Unlock")),
            cancel_label: Some(gettext("Cancel")),
        }
    }

    fn for_create_collection(label: &str, window_id: Option<&WindowIdentifierType>) -> Self {
        Self {
            title: Some(gettext("New Keyring Password")),
            message: Some(gettext("Choose password for new keyring")),
            description: Some(
                formatx!(
                    gettext("An application wants to create a new keyring called “{}”. Choose the password you want to use for it."),
                    label
                )
                .expect("Wrong format in translatable string")
            ),
            warning: None,
            password_new: Some(true),
            password_strength: None,
            choice_label: None,
            choice_chosen: None,
            caller_window: window_id.map(ToOwned::to_owned),
            continue_label: Some(gettext("Create")),
            cancel_label: Some(gettext("Cancel")),
        }
    }
}

#[derive(Deserialize, Serialize, Debug, Type)]
#[serde(rename_all = "lowercase")]
#[zbus(signature = "s")]
pub enum Reply {
    No,
    Yes,
}

impl wire::NoneValue for Reply {
    type NoneType = String;

    fn null_value() -> Self::NoneType {
        String::new()
    }
}

impl TryFrom<String> for Reply {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "no" => Ok(Reply::No),
            "yes" => Ok(Reply::Yes),
            _ => Err("Invalid value".to_string()),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Type, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[zbus(signature = "s")]
pub enum PromptType {
    Confirm,
    Password,
}

#[zbus::proxy(
    default_service = "org.gnome.keyring.SystemPrompter",
    interface = "org.gnome.keyring.internal.Prompter",
    default_path = "/org/gnome/keyring/Prompter"
)]
pub trait GNOMEPrompter {
    fn begin_prompting(&self, callback: &ObjectPath<'_>) -> Result<(), ServiceError>;

    fn perform_prompt(
        &self,
        callback: &ObjectPath<'_>,
        type_: PromptType,
        properties: Properties,
        exchange: &str,
    ) -> Result<(), ServiceError>;

    fn stop_prompting(&self, callback: &ObjectPath<'_>) -> Result<(), ServiceError>;
}

#[derive(Clone)]
pub struct GNOMEPrompterCallback {
    window_id: Option<WindowIdentifierType>,
    private_key: Arc<Key>,
    public_key: Arc<Key>,
    exchange: OnceCell<String>,
    service: Service,
    prompt_path: OwnedObjectPath,
    path: OwnedObjectPath,
    failed_attempts: Arc<AtomicU32>,
    change_password_unlocked: Arc<AtomicBool>,
}

#[zbus::interface(name = "org.gnome.keyring.internal.Prompter.Callback")]
impl GNOMEPrompterCallback {
    pub async fn prompt_ready(
        &self,
        reply: Optional<Reply>,
        _properties: Properties,
        exchange: &str,
    ) -> Result<(), ServiceError> {
        let prompt_path = &self.prompt_path;
        let Some(prompt) = self.service.prompt(prompt_path).await else {
            return Err(ServiceError::NoSuchObject(format!(
                "Prompt '{prompt_path}' does not exist."
            )));
        };

        match *reply {
            // First PromptReady call
            None => {
                self.prompter_init(&prompt).await?;
            }
            // Second PromptReady call with final exchange
            Some(Reply::Yes) => {
                self.prompter_done(&prompt, exchange).await?;
            }
            // Dismissed prompt
            Some(Reply::No) => {
                self.prompter_dismissed(prompt.path().clone().into())
                    .await?;
            }
        };
        Ok(())
    }

    async fn prompt_done(&self) -> Result<(), ServiceError> {
        // This is only does check if the prompt is tracked on Service
        let path = &self.prompt_path;
        if self.service.prompt(path).await.is_some() {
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
}

impl GNOMEPrompterCallback {
    pub async fn new(
        window_id: Option<WindowIdentifierType>,
        service: Service,
        prompt_path: OwnedObjectPath,
    ) -> Result<Self, oo7::crypto::Error> {
        let index = service.prompt_index();
        let private_key = Arc::new(Key::generate_private_key()?);
        let public_key = Arc::new(crate::gnome::crypto::generate_public_key(&private_key)?);
        Ok(Self {
            window_id,
            public_key,
            private_key,
            exchange: Default::default(),
            path: OwnedObjectPath::try_from(format!("/org/gnome/keyring/Prompt/p{index}")).unwrap(),
            service,
            prompt_path,
            failed_attempts: Arc::new(AtomicU32::new(0)),
            change_password_unlocked: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn path(&self) -> &ObjectPath<'_> {
        &self.path
    }

    async fn prompter_init(&self, prompt: &Prompt) -> Result<(), ServiceError> {
        let connection = self.service.connection();
        let exchange = secret_exchange::begin(&self.public_key);
        self.exchange.set(exchange).unwrap();

        let label = prompt.label();
        let (properties, prompt_type) = match prompt.role() {
            PromptRole::Unlock => (
                Properties::for_unlock(label, None, self.window_id.as_ref()),
                PromptType::Password,
            ),
            PromptRole::CreateCollection => (
                Properties::for_create_collection(label, self.window_id.as_ref()),
                PromptType::Password,
            ),
            PromptRole::ChangePassword => {
                let is_locked = if let Some(collection) = prompt.collection() {
                    collection.is_locked().await
                } else {
                    false
                };
                if is_locked {
                    (
                        Properties::for_change_password_old(label, None, self.window_id.as_ref()),
                        PromptType::Password,
                    )
                } else {
                    self.change_password_unlocked.store(true, Ordering::Relaxed);
                    (
                        Properties::for_change_password_new(label, self.window_id.as_ref()),
                        PromptType::Password,
                    )
                }
            }
        };

        let prompter = GNOMEPrompterProxy::new(&connection).await?;
        let path = self.path.clone();
        let exchange = self.exchange.get().unwrap().clone();
        tokio::spawn(async move {
            prompter
                .perform_prompt(&path, prompt_type, properties, &exchange)
                .await
        });
        Ok(())
    }

    async fn prompter_done(&self, prompt: &Prompt, exchange: &str) -> Result<(), ServiceError> {
        let prompter = GNOMEPrompterProxy::new(&self.service.connection()).await?;
        let aes_key = secret_exchange::handshake(&self.private_key, exchange).map_err(|err| {
            custom_service_error(&format!(
                "Failed to generate AES key for SecretExchange {err}."
            ))
        })?;

        let Some(raw_secret) = secret_exchange::retrieve(exchange, &aes_key) else {
            return Err(custom_service_error(
                "Failed to retrieve keyring secret from SecretExchange.",
            ));
        };

        let secret = if raw_secret.as_bytes().is_empty() {
            None
        } else {
            Some(raw_secret)
        };

        // Handle each role differently based on what validation/preparation is
        // needed
        match prompt.role() {
            PromptRole::Unlock => {
                if prompt.on_unlock_collection(secret).await? {
                    let path = self.path.clone();
                    tokio::spawn(async move { prompter.stop_prompting(&path).await });
                } else {
                    let attempts = self.failed_attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    if attempts >= MAX_UNLOCK_ATTEMPTS {
                        tracing::warn!(
                            "Maximum unlock attempts ({MAX_UNLOCK_ATTEMPTS}) reached, \
                             dismissing prompt."
                        );
                        self.prompter_dismissed(prompt.path().clone().into())
                            .await?;
                        let path = self.path.clone();
                        tokio::spawn(async move { prompter.stop_prompting(&path).await });
                    } else {
                        let properties = Properties::for_unlock(
                            prompt.label(),
                            Some("The unlock password was incorrect"),
                            self.window_id.as_ref(),
                        );
                        let server_exchange = self
                            .exchange
                            .get()
                            .expect("Exchange cannot be empty at this stage")
                            .clone();
                        let path = self.path.clone();

                        tokio::spawn(async move {
                            prompter
                                .perform_prompt(
                                    &path,
                                    PromptType::Password,
                                    properties,
                                    &server_exchange,
                                )
                                .await
                        });
                    }
                }
            }
            PromptRole::CreateCollection => {
                prompt.on_create_collection(secret).await?;

                let path = self.path.clone();
                tokio::spawn(async move { prompter.stop_prompting(&path).await });
            }
            PromptRole::ChangePassword => {
                if self.change_password_unlocked.load(Ordering::Relaxed) {
                    prompt.on_change_password(secret).await?;

                    let path = self.path.clone();
                    tokio::spawn(async move { prompter.stop_prompting(&path).await });
                } else {
                    let collection = prompt
                        .collection()
                        .expect("ChangePassword requires a collection");
                    let properties = match self.service.unlock_collection(collection, secret).await
                    {
                        Ok(()) => {
                            self.change_password_unlocked.store(true, Ordering::Relaxed);
                            Properties::for_change_password_new(
                                prompt.label(),
                                self.window_id.as_ref(),
                            )
                        }
                        Err(_) => Properties::for_change_password_old(
                            prompt.label(),
                            Some(&gettext("The original password was incorrect")),
                            self.window_id.as_ref(),
                        ),
                    };
                    let server_exchange = self
                        .exchange
                        .get()
                        .expect("Exchange cannot be empty at this stage")
                        .clone();
                    let path = self.path.clone();
                    tokio::spawn(async move {
                        prompter
                            .perform_prompt(
                                &path,
                                PromptType::Password,
                                properties,
                                &server_exchange,
                            )
                            .await
                    });
                }
            }
        }
        Ok(())
    }

    async fn prompter_dismissed(&self, prompt_path: OwnedObjectPath) -> Result<(), ServiceError> {
        let path = self.path.clone();
        let prompter = GNOMEPrompterProxy::new(&self.service.connection()).await?;

        tokio::spawn(async move { prompter.stop_prompting(&path).await });
        self.service.remove_pending_unlocks(&prompt_path).await;
        let signal_emitter = self.service.signal_emitter(prompt_path)?;
        let result = wire::Variant::new::<Vec<OwnedObjectPath>>(vec![])
            .try_into_owned()
            .unwrap();

        tokio::spawn(async move { Prompt::completed(&signal_emitter, true, result).await });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use wire::{serialized::Context, to_bytes};

    use super::*;

    #[test]
    fn properties_serialization_roundtrip() {
        let props = Properties {
            title: Some("Test Title".to_string()),
            message: Some("Test Message".to_string()),
            ..Default::default()
        };

        // Serialize to bytes
        let ctxt = Context::new(wire::LE, 0);
        let encoded = to_bytes(ctxt, &props).expect("Failed to serialize");

        // Deserialize back to verify roundtrip works
        let decoded: Properties = encoded.deserialize().unwrap().0;

        assert_eq!(decoded.title, Some("Test Title".to_string()));
        assert_eq!(decoded.message, Some("Test Message".to_string()));
    }

    #[test]
    fn deserialize_properties() {
        let mut map: HashMap<String, Variant> = HashMap::new();

        // Double-wrap: Variant<Variant<String>>
        map.insert(
            "title".to_string(),
            Variant::new(Variant::new("Unlock Keyring")),
        );

        map.insert(
            "message".to_string(),
            Variant::new(Variant::new("Authentication required")),
        );

        // Serialize the HashMap
        let ctxt = Context::new(wire::LE, 0);
        let encoded = to_bytes(ctxt, &map).expect("Failed to serialize test data");

        // Deserialize as Properties
        let props: Properties = encoded.deserialize().unwrap().0;

        assert_eq!(props.title, Some("Unlock Keyring".to_string()));
        assert_eq!(props.message, Some("Authentication required".to_string()));

        let mut map: HashMap<String, Variant> = HashMap::new();

        // Single-wrap: Variant<String> (the correct format)
        map.insert("title".to_string(), Variant::new("Unlock Keyring"));
        map.insert(
            "message".to_string(),
            Variant::new("Authentication required"),
        );

        // Serialize the HashMap
        let ctxt = Context::new(wire::LE, 0);
        let encoded = to_bytes(ctxt, &map).expect("Failed to serialize test data");

        // Deserialize as Properties - should also work
        let props: Properties = encoded.deserialize().unwrap().0;

        assert_eq!(props.title, Some("Unlock Keyring".to_string()));
        assert_eq!(props.message, Some("Authentication required".to_string()));

        let props = Properties {
            title: None,
            message: Some("Test".to_string()),
            ..Default::default()
        };

        let ctxt = Context::new(wire::LE, 0);
        let encoded = to_bytes(ctxt, &props).expect("Failed to serialize");
        let decoded: Properties = encoded.deserialize().unwrap().0;

        assert_eq!(decoded.title, None);
        assert_eq!(decoded.message, Some("Test".to_string()));

        let props = Properties {
            password_new: Some(true),
            password_strength: Some(42),
            choice_chosen: Some(false),
            ..Default::default()
        };

        let ctxt = Context::new(wire::LE, 0);
        let encoded = to_bytes(ctxt, &props).expect("Failed to serialize");
        let decoded: Properties = encoded.deserialize().unwrap().0;

        assert_eq!(decoded.password_new, Some(true));
        assert_eq!(decoded.password_strength, Some(42));
        assert_eq!(decoded.choice_chosen, Some(false));
    }
}
