use std::collections::HashMap;

use oo7::{Secret, file};

use super::UpdateError;

pub(crate) enum Change<'a> {
    Label(&'a str),
    Attributes(HashMap<String, String>),
    Secret(Secret, &'a str),
}

pub(crate) trait Record: Sized {
    fn updated(&self, change: Change<'_>) -> Result<Self, UpdateError>;
}

impl Record for file::Item {
    fn updated(&self, change: Change<'_>) -> Result<Self, UpdateError> {
        let Self::Unlocked(item) = self else {
            return Err(UpdateError::Locked);
        };
        let mut next = item.clone();
        match change {
            Change::Label(label) => next.set_label(label),
            Change::Attributes(attributes) => next.set_attributes(&attributes),
            Change::Secret(secret, content_type) => {
                next.set_secret(secret);
                let mut attributes = item.attributes().clone();
                attributes.insert(oo7::CONTENT_TYPE_ATTRIBUTE.into(), content_type.into());
                next.set_attributes(&attributes);
            }
        }
        Ok(Self::Unlocked(next))
    }
}
