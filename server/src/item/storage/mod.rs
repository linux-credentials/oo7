mod keyring;
mod record;

pub(super) use keyring::Keyring;
pub(super) use record::Change;

#[derive(Debug)]
pub(crate) enum UpdateError {
    Locked,
    Missing,
    Read(crate::error::Error),
    Write(crate::error::Error),
}
