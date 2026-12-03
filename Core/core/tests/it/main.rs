//! The integration tests in one binary, one module per area: `cargo test -p pass-core --test it vault::`.

mod account_vaults;
mod items;
mod merge_safety;
mod no_plaintext;
mod old_key_attacks;
mod pairing;
mod passkey;
mod passkey_prf;
mod password_change;
#[cfg(feature = "webdav")]
mod pinning;
mod recovery;
mod server_auth;
mod shared_vaults;
mod teams;
mod url_rules;
mod usage;
mod vault;
#[cfg(feature = "webdav")]
mod webdav;
