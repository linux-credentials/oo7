use oo7::file;

use super::{Change, UpdateError, record::Record};

pub(crate) trait Keyring {
    type Record: Record;

    async fn replace(&self, old: &Self::Record, new: &Self::Record) -> Result<(), UpdateError>;

    /// Publish the new value to the cache only after the backend accepts it.
    async fn update(
        &self,
        current: &mut Self::Record,
        change: Change<'_>,
    ) -> Result<(), UpdateError> {
        let next = current.updated(change)?;
        self.replace(current, &next).await?;
        *current = next;
        Ok(())
    }
}

impl Keyring for file::Keyring {
    type Record = file::Item;

    async fn replace(&self, old: &file::Item, new: &file::Item) -> Result<(), UpdateError> {
        let (Self::Unlocked(keyring), file::Item::Unlocked(old), file::Item::Unlocked(new)) =
            (self, old, new)
        else {
            return Err(UpdateError::Locked);
        };

        // Attributes alone can match other items. The caller holds the keyring
        // write lock so the index stays valid until replacement.
        let index = keyring
            .all_items()
            .await
            .map_err(|err| UpdateError::Read(err.into()))?
            .iter()
            .position(|item| item.as_ref().is_ok_and(|item| item == old))
            .ok_or(UpdateError::Missing)?;
        keyring
            .replace_item_index(index, new)
            .await
            .map_err(|err| UpdateError::Write(err.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_item_keeps_cached_label() -> Result<(), crate::error::Error> {
        let source = file::UnlockedKeyring::temporary_unencrypted().await?;
        let mut cached = file::Item::Unlocked(
            source
                .create_item("old", &[("app", "test")], "secret", false)
                .await?,
        );
        let empty = file::Keyring::Unlocked(file::UnlockedKeyring::temporary_unencrypted().await?);

        assert!(matches!(
            empty.update(&mut cached, Change::Label("new")).await,
            Err(UpdateError::Missing)
        ));
        assert_eq!(cached.as_unlocked().label(), "old");
        Ok(())
    }
}
