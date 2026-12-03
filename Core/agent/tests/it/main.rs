//! The integration tests in one binary, one module per area: `cargo test -p pass-agent --test it protocol::`.
//! `tests/timing_log.rs` has a binary of its own (the timing log path is read from the environment once).

#[cfg(feature = "native")]
mod account_vault;
#[cfg(feature = "native")]
mod ai;
#[cfg(feature = "native")]
mod ai_linked;
#[cfg(feature = "native")]
mod file_races;
#[cfg(feature = "native")]
mod harden;
mod hosted;
#[cfg(feature = "native")]
mod linked;
#[cfg(feature = "native")]
mod platform_passkey;
#[cfg(feature = "native")]
mod protocol;
#[cfg(feature = "native")]
mod read_only;

/// Held by the tests that move the IPC socket through the environment (`USERNAME`,
/// `XDG_RUNTIME_DIR`), so no two of them run at once in this one process.
#[allow(dead_code)]
fn ipc_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
