use std::{
    collections::HashMap,
    io::Write,
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use oo7::Secret;
use tokio_stream::StreamExt;
use zbus::wire::{Fd, ObjectPath, OwnedVariant};

/// Mock implementation of org.oo7.Prompter
///
/// This simulates a neutral prompter (any desktop) for testing without
/// requiring the actual service to be running.
#[derive(Clone)]
pub(crate) struct MockPrompterServiceNeutral {
    /// The password to use for unlock prompts (simulates user input)
    unlock_password: Arc<tokio::sync::Mutex<Option<Secret>>>,
    /// Whether to accept (true) or dismiss (false) prompts
    should_accept: Arc<tokio::sync::Mutex<bool>>,
    /// Queue of passwords to use for for testing retry logic
    password_queue: Arc<tokio::sync::Mutex<Vec<Secret>>>,
    /// Send the secret over a socket instead of a pipe
    use_socket: Arc<AtomicBool>,
    /// (kind, collection name, window id) of every prompt the prompter saw
    pub(crate) calls: Arc<tokio::sync::Mutex<Vec<(String, String, String)>>>,
}

#[allow(unused)]
impl MockPrompterServiceNeutral {
    pub fn new() -> Self {
        Self {
            unlock_password: Arc::new(tokio::sync::Mutex::new(Some(Secret::from(
                "test-password-long-enough",
            )))),
            should_accept: Arc::new(tokio::sync::Mutex::new(true)),
            password_queue: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            use_socket: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        }
    }

    /// Set whether prompts should be accepted or dismissed
    pub async fn set_accept(&self, accept: bool) {
        *self.should_accept.lock().await = accept;
    }

    /// Hand the secret over on a socket (like the Plasma prompter) instead of
    /// the default pipe, so both kinds of fd are covered
    pub fn set_use_socket(&self, socket: bool) {
        self.use_socket.store(socket, Ordering::Relaxed);
    }

    pub async fn set_password_queue(&self, passwords: Vec<Secret>) {
        *self.password_queue.lock().await = passwords;
    }

    pub async fn send_secret(
        connection: &zbus::Connection,
        callback_path: &ObjectPath<'_>,
        secret: &Secret,
        use_socket: bool,
    ) -> zbus::fdo::Result<()> {
        let callback_path = callback_path.to_owned();
        let connection = connection.clone();
        let secret = secret.clone();

        // Accepted case
        tokio::spawn(async move {
            tracing::debug!(
                "MockPrompterServiceNeutral: calling Accepted on {}",
                callback_path
            );

            // The protocol allows a pipe or a socket, blocking or not.
            let read_end: OwnedFd = if use_socket {
                let (read_end, mut write_end) =
                    UnixStream::pair().expect("Failed to create socketpair");
                read_end.set_nonblocking(true).unwrap();
                write_end.set_nonblocking(true).unwrap();
                write_end.write_all(secret.as_bytes()).unwrap();
                read_end.into()
            } else {
                let (read_end, mut write_end) = std::io::pipe().expect("Failed to create pipe");
                write_end.write_all(secret.as_bytes()).unwrap();
                read_end.into()
            };

            connection
                .call_method(
                    None::<()>, // No destination in p2p
                    &callback_path,
                    Some("org.oo7.Prompter.Request"),
                    "Accepted",
                    &(Fd::Owned(read_end)),
                )
                .await?;

            tracing::debug!(
                "MockPrompterServiceNeutral: Accepted completed for {}",
                callback_path
            );
            Ok::<_, zbus::Error>(())
        });

        Ok(())
    }
}

#[allow(unused)]
#[zbus::interface(name = "org.oo7.Prompter")]
impl MockPrompterServiceNeutral {
    async fn unlock_collection_prompt(
        &self,
        request: ObjectPath<'_>,
        window_id: &str,
        _activation_token: &str,
        collection_name: &str,
        _options: HashMap<String, OwnedVariant>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        tracing::debug!(
            "MockPrompterServiceNeutral: unlock_collection_prompt called for {}",
            request
        );
        self.calls.lock().await.push((
            "unlock".to_owned(),
            collection_name.to_owned(),
            window_id.to_owned(),
        ));

        let callback_path = request.to_owned();
        let connection = connection.clone();

        // Reject case
        if !*self.should_accept.lock().await {
            tokio::spawn(async move {
                tracing::debug!(
                    "MockPrompterServiceNeutral: dismissing prompt for {}",
                    callback_path
                );

                connection
                    .call_method(
                        None::<()>, // No destination in p2p
                        &callback_path,
                        Some("org.oo7.Prompter.Request"),
                        "Rejected",
                        &(),
                    )
                    .await
                    .unwrap();

                tracing::debug!(
                    "MockPrompterServiceNeutral: Dismissed completed for {}",
                    callback_path
                );
            });
            return Ok(());
        }

        let use_socket = self.use_socket.load(Ordering::Relaxed);
        let mut queue = self.password_queue.lock().await.clone();
        self.password_queue.lock().await.clear();
        if !queue.is_empty() {
            tokio::spawn(async move {
                let proxy: zbus::proxy::Proxy<'_> = zbus::proxy::Builder::new(&connection)
                    .destination("org.freedesktop.secrets.client") // unused, but still required for p2p
                    .path(callback_path.clone())
                    .interface("org.oo7.Prompter.Request")
                    .build()
                    .await
                    .unwrap();
                let mut signal_stream = proxy.receive_signal("Retry").await.unwrap();

                loop {
                    let secret = queue.remove(0);
                    MockPrompterServiceNeutral::send_secret(
                        &connection,
                        &callback_path,
                        &secret,
                        use_socket,
                    )
                    .await
                    .unwrap();

                    if queue.is_empty() {
                        break;
                    }

                    // Wait for Retry signal before sending next secret from the
                    // queue
                    signal_stream.next().await;
                }
            });
        } else {
            let pwd = self.unlock_password.lock().await.clone().unwrap();
            tracing::debug!(
                "MockPrompterServiceNeutral: using default password (length: {})",
                pwd.as_str().unwrap_or("<binary>")
            );
            MockPrompterServiceNeutral::send_secret(&connection, &callback_path, &pwd, use_socket)
                .await?;
        };

        Ok(())
    }

    async fn create_collection_prompt(
        &self,
        request: ObjectPath<'_>,
        window_id: &str,
        activation_token: &str,
        collection_name: &str,
        options: HashMap<String, OwnedVariant>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        tracing::debug!(
            "MockPrompterServiceNeutral: create_collection_prompt called for {}",
            request
        );
        // Behavior is identical for both prompts. Visualization would be
        // different.
        self.unlock_collection_prompt(
            request,
            window_id,
            activation_token,
            collection_name,
            options,
            connection,
        )
        .await?;
        // The shared path recorded this as an unlock; fix the kind.
        if let Some(last) = self.calls.lock().await.last_mut() {
            last.0 = "create".to_owned();
        }
        Ok(())
    }
}
