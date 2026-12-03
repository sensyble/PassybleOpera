//! Copies on a replaced vault key (a password change, revoked emergency access): whoever kept the
//! key seals anything with it, with any version, date and merge metadata. None of it may change
//! the vault, be filled, saved into or offered as a passkey. The attacks of the review of the first
//! fix (fix/old-key-writes), each turned into the check that it fails.

use pass_core::*;
use std::sync::Arc;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn titles(v: &Arc<Vault>) -> Vec<String> {
    let mut t: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    t.sort();
    t
}

fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}

fn bank(v: &Vault) -> Item {
    v.upsert(Item {
        title: "Bank".into(),
        username: "kim".into(),
        password: "real-1".into(),
        urls: vec!["https://bank.example".into()],
        ..Default::default()
    })
    .unwrap()
}

/// A second device still on the old key merges the attacker's old-key copy in full (on its own
/// key nothing can stop that). The user then types the new password there: the device unlocks
/// the server's copy and merges its local file in (desktop `refresh_from_sync`). That file is on
/// the old key, so what it holds is only quarantined: the forged website never joins the current
/// bank login, on this device or any other.
#[test]
fn an_old_key_edit_is_not_laundered_through_a_second_device() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = bank(&laptop);
    let stale = laptop.serialize().unwrap();
    let pc2 = Vault::unlock(stale.clone(), "old".into(), "pc2".into()).unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    pause();
    let mut b = laptop.get(bank.id.clone()).unwrap();
    b.password = "real-2".into();
    laptop.upsert(b).unwrap();
    let server = laptop.serialize().unwrap();
    pause();

    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.urls.push("https://evil.example".into());
    cracked.upsert(evil).unwrap();
    pc2.merge_remote(cracked.serialize().unwrap()).unwrap();
    let pc2_file = pc2.serialize().unwrap();

    let remote = Vault::unlock(server, "new".into(), "pc2".into()).unwrap();
    remote.merge_remote(pc2_file).unwrap();
    assert_eq!(remote.get(bank.id.clone()).unwrap().urls, ["https://bank.example"]);
    laptop.merge_remote(remote.serialize().unwrap()).unwrap();
    let on_laptop = laptop.get(bank.id.clone()).unwrap();
    assert_eq!(on_laptop.urls, ["https://bank.example"]);
    assert_eq!(on_laptop.password, "real-2");
    assert!(laptop
        .find_for_url("https://evil.example/login".into())
        .is_empty());
}

/// A new login on the old key, dated before the rotation (the attacker picks the date), marked
/// favorite, for the bank's site and the attacker's. It is quarantined: never a favorite, never
/// offered for a save or a fill, so a new bank password is saved into the real login.
#[test]
fn a_backdated_injected_login_is_quarantined() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = bank(&laptop);
    let stale = laptop.serialize().unwrap();
    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    let injected = cracked
        .upsert(Item {
            title: "Bank".into(),
            username: "kim".into(),
            password: "attacker-knows".into(),
            urls: vec![
                "https://bank.example".into(),
                "https://evil.example".into(),
            ],
            favorite: true,
            ..Default::default()
        })
        .unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    pause();
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    assert_eq!(titles(&laptop), ["Bank", "Bank (conflict)"]);
    assert!(laptop.get(injected.id.clone()).is_none());
    let copy = laptop
        .items()
        .into_iter()
        .find(|i| i.title == "Bank (conflict)")
        .unwrap();
    assert!(!copy.favorite);
    assert!(laptop.is_quarantined(copy.id.clone()));
    let save_targets = laptop.find_for_save("https://bank.example/login".into());
    assert_eq!(
        save_targets.iter().map(|i| &i.id).collect::<Vec<_>>(),
        [&bank.id]
    );
    let mut top = save_targets[0].clone();
    top.password = "real-3".into();
    laptop.upsert(top).unwrap();
    assert!(laptop
        .find_for_url("https://evil.example/".into())
        .is_empty());
    assert!(laptop
        .logins_of_page("https://evil.example/".into())
        .is_empty());
}

/// The old-key copy of an item names, for the attacker's site, a passkey with the credential id of
/// the user's real one (sent to anyone in `allowCredentials`). The quarantined copy never gets the
/// real private key (nor its PRF secret), and no lookup offers it.
#[test]
fn an_old_key_copy_never_gets_the_real_passkey_key() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = laptop
        .upsert(Item {
            title: "Bank".into(),
            urls: vec!["https://bank.example".into()],
            ..Default::default()
        })
        .unwrap();
    let stale = laptop.serialize().unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    pause();
    let real = passkey_create(
        "bank.example".into(),
        Some("Bank".into()),
        b"kim".to_vec(),
        "kim".into(),
        "kim".into(),
        vec![7; 32],
        vec![-7],
    )
    .unwrap()
    .passkey;
    laptop
        .add_passkey(Some(bank.id.clone()), real.clone(), None)
        .unwrap();
    pause();

    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    let mine = passkey_create(
        "evil.example".into(),
        Some("Evil".into()),
        b"kim".to_vec(),
        "kim".into(),
        "kim".into(),
        vec![7; 32],
        vec![-7],
    )
    .unwrap()
    .passkey;
    let mut forged = mine.clone();
    forged.credential_id = real.credential_id.clone();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.urls = vec!["https://evil.example".into()];
    evil.passkeys = vec![forged];
    cracked.upsert(evil).unwrap();

    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    let copy = laptop
        .items()
        .into_iter()
        .find(|i| i.title.ends_with("(conflict)"))
        .expect("a quarantined copy");
    assert!(
        copy.passkeys
            .iter()
            .all(|pk| pk.private_key_pkcs8 != real.private_key_pkcs8),
        "the copy holds the real passkey key"
    );
    assert!(copy
        .passkeys
        .iter()
        .all(|pk| pk.credential_id != real.credential_id));
    assert!(laptop
        .find_passkeys("evil.example".into(), Vec::new())
        .is_empty());
    let found = laptop.find_passkeys("bank.example".into(), Vec::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item_id, bank.id);
    assert_eq!(found[0].passkey.private_key_pkcs8, real.private_key_pkcs8);
}

/// The file's host strips the copy's bookkeeping and moves the cleartext `header_updated_at` far
/// ahead. Nothing depends on that time: an item the attacker writes is still only quarantined.
#[test]
fn a_forged_header_time_lets_nothing_in() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    laptop
        .upsert(Item {
            title: "Bank".into(),
            ..Default::default()
        })
        .unwrap();
    let stale = laptop.serialize().unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    let mut file: serde_json::Value =
        serde_json::from_slice(&laptop.serialize().unwrap()).unwrap();
    file.as_object_mut().unwrap().remove("retired_keys");
    file["header_updated_at"] = serde_json::json!(4_102_444_800_000i64);
    let forged = serde_json::to_vec(&file).unwrap();
    let device = Vault::unlock(forged, "new".into(), "laptop".into()).unwrap();
    pause();

    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    cracked
        .upsert(Item {
            title: "Injected".into(),
            ..Default::default()
        })
        .unwrap();
    device.merge_remote(cracked.serialize().unwrap()).unwrap();
    assert_eq!(titles(&device), ["Bank", "Injected (conflict)"]);
}

/// Every new version the old key seals of one item replaces its one quarantined copy rather than
/// adding another, a copy the user deleted stays deleted, and an item the user deleted is not
/// brought back as a copy.
#[test]
fn old_key_copies_are_bounded_and_never_resurrect_deletions() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = bank(&laptop);
    let mail = laptop
        .upsert(Item {
            title: "Mail".into(),
            ..Default::default()
        })
        .unwrap();
    let stale = laptop.serialize().unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    laptop.delete(mail.id.clone()).unwrap();
    pause();
    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    for n in 0..3 {
        let mut evil = cracked.get(bank.id.clone()).unwrap();
        evil.notes = format!("version {n}");
        cracked.upsert(evil).unwrap();
        let mut m = cracked.get(mail.id.clone()).unwrap();
        m.notes = format!("version {n}");
        cracked.upsert(m).unwrap();
        laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
        pause();
    }
    assert_eq!(titles(&laptop), ["Bank", "Bank (conflict)"]);
    let copy = laptop
        .items()
        .into_iter()
        .find(|i| i.title == "Bank (conflict)")
        .unwrap();
    assert_eq!(copy.notes, "version 2");
    laptop.delete(copy.id).unwrap();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.notes = "version 3".into();
    cracked.upsert(evil).unwrap();
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    assert_eq!(titles(&laptop), ["Bank"]);
}

/// The laptop rotated, then changed the bank password to real-2. The attacker's old-key copy adds
/// evil.example to Bank. Returns (laptop, bank id, quarantined copy id, the attacker's vault).
fn quarantined_bank() -> (Arc<Vault>, String, String, Arc<Vault>) {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = bank(&laptop);
    let stale = laptop.serialize().unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    pause();
    let mut b = laptop.get(bank.id.clone()).unwrap();
    b.password = "real-2".into();
    laptop.upsert(b).unwrap();
    pause();
    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.urls.push("https://evil.example".into());
    cracked.upsert(evil).unwrap();
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    let copy = laptop
        .items()
        .into_iter()
        .find(|i| i.title == "Bank (conflict)")
        .expect("a quarantined copy")
        .id;
    (laptop, bank.id, copy, cracked)
}

fn passwords_on(v: &Vault, url: &str) -> Vec<String> {
    v.find_for_url(url.into()).into_iter().map(|i| i.password).collect()
}

/// The duplicate finder never groups the real login with its quarantined copy (same host and
/// username), and merging items refuses a quarantined one: "clean up duplicates" can't unite the
/// attacker's website with the current password.
#[test]
fn merging_duplicates_never_takes_a_quarantined_copy() {
    let (laptop, bank, copy, _) = quarantined_bank();
    assert!(find_duplicates(laptop.clone())
        .iter()
        .all(|g| !g.item_ids.contains(&copy)));
    assert!(merge_items(
        laptop.clone(),
        vec![copy.clone(), bank.clone()],
        ImportDecision::Merge {
            password_from: Some(bank.clone()),
            totp_from: None,
            title_from: Some(bank.clone()),
        },
    )
    .is_err());
    assert!(merge_candidates(laptop.clone(), bank.clone())
        .iter()
        .all(|c| c.id != copy));
    assert!(passwords_on(&laptop, "https://evil.example/").is_empty());
    assert_eq!(laptop.get(bank).unwrap().urls, ["https://bank.example"]);
}

/// The lists without secrets (the agent's `logins.find`, soft-locked lists, the extension's
/// `multi_for_url`, the kept matcher) never offer the copy for a page, an app or a passkey; a plain
/// list and a search still show it, flagged.
#[test]
fn lists_without_secrets_never_match_a_quarantined_copy() {
    let (laptop, _, copy, _) = quarantined_bank();
    let summaries = laptop.summaries();
    let flagged: Vec<&ItemSummary> = summaries.iter().filter(|s| s.quarantined).collect();
    assert_eq!(flagged.len(), 1);
    assert_eq!(flagged[0].id, copy);
    for url in ["https://evil.example/", "https://bank.example/"] {
        assert!(summaries_for_url(summaries.clone(), url.into())
            .iter()
            .all(|s| s.id != copy));
        assert!(multi_for_url(multi_vault_summaries(vec![laptop.clone()]), url.into())
            .iter()
            .all(|s| s.summary.id != copy));
    }
    assert!(summaries_suggested(summaries.clone())
        .iter()
        .all(|s| s.id != copy));
    let kept = KeptMatcher::new(summaries.clone());
    assert!(kept.for_url("https://evil.example/".into()).is_empty());
    assert!(summaries_search(summaries, "bank".into())
        .iter()
        .any(|s| s.id == copy));
}

/// The user is shown the copy (a harmless note); the attacker's next old-key copy replaces its
/// content with a website. Accepting what was shown is refused: the copy changed since.
#[test]
fn accepting_a_quarantined_copy_takes_only_the_version_shown() {
    let laptop = Vault::create_with_kdf("old", "laptop", fast_kdf()).unwrap();
    let bank = bank(&laptop);
    let stale = laptop.serialize().unwrap();
    pause();
    laptop.change_password("old".into(), "new".into()).unwrap();
    pause();
    let cracked = Vault::unlock(stale, "old".into(), "attacker".into()).unwrap();
    let mut harmless = cracked.get(bank.id.clone()).unwrap();
    harmless.notes = "looks like my own offline edit".into();
    cracked.upsert(harmless).unwrap();
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    let copy = laptop
        .items()
        .into_iter()
        .find(|i| laptop.is_quarantined(i.id.clone()))
        .unwrap();
    let shown = laptop.quarantined_version(copy.id.clone()).unwrap();
    pause();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.urls.push("https://evil.example".into());
    cracked.upsert(evil).unwrap();
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    assert!(matches!(
        laptop.accept_quarantined(copy.id.clone(), shown),
        Err(PassError::Conflict(_))
    ));
    assert!(laptop.is_quarantined(copy.id));
    assert!(passwords_on(&laptop, "https://evil.example/").is_empty());
}

/// Moving the copy to the trash and back, editing it, tagging it or adding a passkey to it keeps it
/// quarantined: only `accept_quarantined` lifts the mark.
#[test]
fn only_accepting_lifts_the_quarantine() {
    let (laptop, _, copy, _) = quarantined_bank();
    laptop.delete(copy.clone()).unwrap();
    laptop.restore(copy.clone()).unwrap();
    assert!(laptop.is_quarantined(copy.clone()));
    let mut edited = laptop.get(copy.clone()).unwrap();
    edited.tags.push("work".into());
    edited.title = "Bank".into();
    laptop.upsert(edited).unwrap();
    assert!(laptop.is_quarantined(copy.clone()));
    let pk = passkey_create(
        "evil.example".into(),
        None,
        b"kim".to_vec(),
        "kim".into(),
        "kim".into(),
        vec![9; 32],
        vec![-7],
    )
    .unwrap()
    .passkey;
    laptop.add_passkey(Some(copy.clone()), pk, None).unwrap();
    assert!(laptop.is_quarantined(copy.clone()));
    assert!(passwords_on(&laptop, "https://evil.example/").is_empty());
    assert!(laptop
        .find_passkeys("evil.example".into(), Vec::new())
        .is_empty());
    // Another device that gets the edited copy keeps it quarantined too.
    let other = Vault::unlock(laptop.serialize().unwrap(), "new".into(), "phone".into()).unwrap();
    assert!(other.is_quarantined(copy.clone()));
    // Accepted, it is an ordinary item.
    let shown = laptop.quarantined_version(copy.clone()).unwrap();
    laptop.accept_quarantined(copy.clone(), shown).unwrap();
    assert!(!laptop.is_quarantined(copy));
}
