use super::*;

#[test]
fn remote_timestamps_stay_near_reception() {
    let now = 1_000_000_000_000;
    assert_eq!(remote_timestamp(now - 60_000, now), now - 60_000);
    assert_eq!(remote_timestamp(now + 60_000, now), now + 60_000);
    assert_eq!(remote_timestamp(now + 365 * 86_400_000, now), now);
    assert_eq!(remote_timestamp(0, now), now);
}

#[test]
fn auto_accept_never_covers_large_files() {
    let manifest = |filename: &str, size: u64| AttachmentManifest {
        attachment_id: [0; 32],
        filename: filename.into(),
        mime: "application/octet-stream".into(),
        size,
        chunk_size: 1,
        chunks: Vec::new(),
    };
    let all = HashSet::from(["*".to_owned()]);
    let images = HashSet::from(["jpg".to_owned()]);
    assert!(offer_auto_accepted(&manifest("foto.JPG", 1024), &images));
    assert!(!offer_auto_accepted(&manifest("doc.pdf", 1024), &images));
    assert!(offer_auto_accepted(&manifest("doc.pdf", 1024), &all));
    assert!(!offer_auto_accepted(
        &manifest("big.iso", AUTO_ACCEPT_MAX_BYTES + 1),
        &all
    ));
    assert!(!offer_auto_accepted(
        &manifest("foto.jpg", 5 * 1024 * 1024 * 1024),
        &images
    ));
}

#[track_caller]
fn receive_until<'a>(
    events: &'a mut mpsc::UnboundedReceiver<ClientEvent>,
    predicate: impl Fn(&ClientEvent) -> bool + 'a,
) -> impl std::future::Future<Output = ClientEvent> + 'a {
    receive_until_within(events, Duration::from_secs(15), predicate)
}

/// `#[track_caller]` su una fn che restituisce il future: in caso di
/// timeout il panic indica il passo del test che aspettava, non questa
/// funzione.
#[track_caller]
fn receive_until_within<'a>(
    events: &'a mut mpsc::UnboundedReceiver<ClientEvent>,
    limit: Duration,
    predicate: impl Fn(&ClientEvent) -> bool + 'a,
) -> impl std::future::Future<Output = ClientEvent> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        match tokio::time::timeout(limit, async {
            loop {
                let event = events.recv().await.expect("canale eventi chiuso");
                if predicate(&event) {
                    return event;
                }
            }
        })
        .await
        {
            Ok(event) => event,
            Err(_) => panic!("evento client non ricevuto in tempo (atteso a {caller})"),
        }
    }
}

fn available_udp_port() -> u16 {
    std::net::UdpSocket::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Un sync che non porta niente non ne fa partire un altro: con buchi in
/// fondo al log (righe compattate) i cursori non raggiungono mai
/// `latest_sync_seq` e i dispositivi si rimandavano il sync all'infinito.
#[test]
fn sync_stops_when_nothing_is_left_to_exchange() {
    let path = std::env::temp_dir().join(format!(
        "msnnext-sync-unfinished-{}-{}.sqlite3",
        std::process::id(),
        now_ms()
    ));
    fs::remove_file(&path).ok();
    let history = History::open(&path, [6; 32]).unwrap();
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    history.set_profile_name("prima").unwrap();
    history.set_profile_name("dopo").unwrap();
    let latest = history.latest_sync_seq().unwrap();

    // Record nostri non ancora confermati: serve un altro giro.
    assert!(sync_unfinished(&history, peer, &[], 0).unwrap());
    history
        .update_sync_cursors(&peer.to_string(), 0, latest)
        .unwrap();
    // L'altro dice di essere più avanti ma non manda niente: le righe
    // mancanti sono state compattate, non c'è altro da chiedere.
    assert!(!sync_unfinished(&history, peer, &[], latest + 5).unwrap());
    // Ha mandato una parte dei suoi record: si continua.
    let mut partial = history.sync_records_since(0, 1).unwrap();
    partial[0].seq = 3;
    assert!(sync_unfinished(&history, peer, &partial, 7).unwrap());
    assert!(!sync_unfinished(&history, peer, &partial, 3).unwrap());
    drop(history);
    fs::remove_file(&path).ok();
}

#[test]
fn rejects_tampered_emoticon() {
    let bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01".to_vec();
    let mut offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&bytes).as_bytes(),
            mime: Mime::Png,
            width: 1,
            height: 1,
            animated: false,
            suggested_triggers: vec![":x:".into()],
            name: "x".into(),
        },
        bytes,
    };
    assert!(validate_offer(&offer).is_ok());
    offer.bytes.push(1);
    assert!(validate_offer(&offer).is_err());
}

#[test]
fn desktop_message_preserves_emoticon_spans() {
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let asset_id = [7; 32];
    let event = ChatEvent::Text(TextMessage {
        text: "ciao :x:".into(),
        emoticons: vec![msnnext_protocol::EmoticonSpan {
            start: 5,
            end: 8,
            asset_id,
        }],
        id: [0; 16],
        timestamp_ms: 0,
        reply_to: None,
        edited_at_ms: 0,
    });

    let ClientEvent::Message { message } =
        client_event_from_chat(peer, &event, "in", true, None).unwrap()
    else {
        panic!("evento messaggio atteso");
    };

    assert_eq!(message.emoticons.len(), 1);
    assert_eq!(message.emoticons[0].asset_id, hex_asset_id(&asset_id));
}

#[test]
fn saved_emoticon_can_be_reloaded_for_sharing() {
    let store = std::env::temp_dir().join(format!("msnnext-emoticon-{}", std::process::id()));
    fs::remove_dir_all(&store).ok();
    let bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01".to_vec();
    let offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&bytes).as_bytes(),
            mime: Mime::Png,
            width: 1,
            height: 1,
            animated: false,
            suggested_triggers: vec![":x:".into()],
            name: "x".into(),
        },
        bytes,
    };
    let mut triggers = Vec::new();
    save_offer(&store, &offer, &mut triggers).unwrap();

    let reloaded = load_emoticon_offer(&store, &triggers[0]).unwrap();

    assert_eq!(reloaded.metadata.asset_id, offer.metadata.asset_id);
    assert_eq!(reloaded.bytes, offer.bytes);
    fs::remove_dir_all(store).ok();
}

/// Un'emoticon ricevuta viene salvata con i byte ricodificati e un id
/// nuovo (così si può ricondividere e verificare), mentre l'id originale
/// resta come alias per i messaggi di chi l'ha mandata.
#[test]
fn saved_received_emoticon_uses_reencoded_bytes() {
    let store = std::env::temp_dir().join(format!("msnnext-saved-emote-{}", now_ms()));
    let mut original = test_png(8, 8, [0, 160, 0, 255]);
    original.extend_from_slice(b"dati accodati");
    let origin = *blake3::hash(&original).as_bytes();
    let metadata = Emoticon {
        asset_id: origin,
        mime: Mime::Png,
        width: 8,
        height: 8,
        animated: false,
        suggested_triggers: vec![":v:".into()],
        name: "verde".into(),
    };
    let reencoded = images::reencode_emoticon(&original, Mime::Png, false, 512).unwrap();
    let cache_key = images::CacheKey::new([7; 32]);
    images::store_received_emoticon(&store, &cache_key, &origin, &reencoded).unwrap();
    let mut triggers = Vec::new();
    let saved = save_received_emoticon(&store, &cache_key, origin, &metadata, ":v:", &mut triggers)
        .unwrap();
    assert_ne!(saved.metadata.asset_id, origin);
    assert_ne!(saved.bytes, original);
    assert_eq!(
        saved_emoticon_for_origin(&store, &origin),
        Some(saved.metadata.asset_id)
    );
    let reloaded = load_emoticon_offer(&store, &triggers[0]).unwrap();
    validate_offer(&reloaded).unwrap();
    let client = client_emoticon(&store, &reloaded, ":v:");
    assert_eq!(client.aliases, vec![hex_asset_id(&origin)]);
    delete_emoticon(&store, saved.metadata.asset_id, &mut triggers).unwrap();
    assert_eq!(saved_emoticon_for_origin(&store, &origin), None);
    fs::remove_dir_all(store).ok();
}

#[test]
fn emoticon_trigger_conflicts_are_rejected() {
    let store =
        std::env::temp_dir().join(format!("msnnext-emoticon-conflict-{}", std::process::id()));
    fs::remove_dir_all(&store).ok();
    let bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01".to_vec();
    let offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&bytes).as_bytes(),
            mime: Mime::Png,
            width: 1,
            height: 1,
            animated: false,
            suggested_triggers: vec![":x:".into()],
            name: "x".into(),
        },
        bytes,
    };
    let mut triggers = vec![Trigger {
        text: ":x:".into(),
        asset_id: [9; 32],
        case_sensitive: true,
    }];

    assert!(save_offer(&store, &offer, &mut triggers).is_err());
    fs::remove_dir_all(store).ok();
}

#[test]
fn envelope_is_bound_to_sender_and_conversation() {
    let alice = PeerId::from(Keypair::generate_ed25519().public());
    let bob = PeerId::from(Keypair::generate_ed25519().public());
    let mut envelope = Envelope {
        protocol_version: PROTOCOL_VERSION,
        conversation_id: conversation_id(alice, bob),
        sender_device_id: device_id(bob),
        message_number: 1,
        previous_message_number: 0,
        event: ChatEvent::Text(TextMessage {
            text: "ciao".into(),
            emoticons: vec![],
            id: [0; 16],
            timestamp_ms: 0,
            reply_to: None,
            edited_at_ms: 0,
        }),
    };
    assert_eq!(validate_envelope(bob, alice, &envelope), Ok(()));
    envelope.conversation_id[0] ^= 1;
    assert_eq!(
        validate_envelope(bob, alice, &envelope),
        Err("conversazione non valida")
    );
}

#[test]
fn group_definition_requires_an_owner_and_unique_members() {
    let owner = PeerId::from(Keypair::generate_ed25519().public()).to_string();
    let alice = PeerId::from(Keypair::generate_ed25519().public()).to_string();
    let bob = PeerId::from(Keypair::generate_ed25519().public()).to_string();
    let mut group = GroupDefinition {
        group_id: [1; 16],
        name: "Amici".into(),
        owner_peer: owner.clone(),
        members: vec![owner, alice, bob],
        admins: Vec::new(),
        silenced: Vec::new(),
        bans: Vec::new(),
        revision: 1,
        member_names: Vec::new(),
        departed: Vec::new(),
    };
    assert_eq!(validate_group_definition(&group), Ok(()));
    group.member_names = vec![(group.members[1].clone(), "Alice".into())];
    assert_eq!(validate_group_definition(&group), Ok(()));
    group.departed = vec![group.members[1].clone()];
    assert!(validate_group_definition(&group).is_err());
    group.departed.clear();
    group.members[2] = group.members[1].clone();
    assert_eq!(
        validate_group_definition(&group),
        Err("partecipanti del gruppo non validi")
    );
}

#[test]
fn group_moderation_enforces_hierarchy_and_expiry() {
    let owner = PeerId::from(Keypair::generate_ed25519().public());
    let admin = PeerId::from(Keypair::generate_ed25519().public());
    let member = PeerId::from(Keypair::generate_ed25519().public());
    let mut group = GroupChatEntry {
        id: hex_group_id(&[1; 16]),
        name: "Amici".into(),
        owner_peer: owner.to_string(),
        members: vec![owner.to_string(), admin.to_string(), member.to_string()],
        admins: vec![admin.to_string()],
        revision: 1,
        ..GroupChatEntry::default()
    };
    let before_admin_update = group.clone();

    apply_group_moderation(
        &mut group,
        &admin.to_string(),
        member,
        GroupModeration::SetSilenced(true),
        1_000,
    )
    .unwrap();
    let definition = group_definition(&group).unwrap();
    assert!(admin_group_update_allowed(
        &before_admin_update,
        &definition,
        &admin.to_string()
    ));
    let mut privilege_escalation = definition;
    privilege_escalation.admins.clear();
    assert!(!admin_group_update_allowed(
        &before_admin_update,
        &privilege_escalation,
        &admin.to_string()
    ));
    assert!(!group_member_can_send(&group, &member.to_string(), 1_000));
    assert!(apply_group_moderation(
        &mut group,
        &admin.to_string(),
        member,
        GroupModeration::SetAdmin(true),
        1_000,
    )
    .is_err());

    apply_group_moderation(
        &mut group,
        &owner.to_string(),
        member,
        GroupModeration::Ban(Some(60_000)),
        1_000,
    )
    .unwrap();
    assert!(!group_member_can_send(&group, &member.to_string(), 60_999));
    assert!(group_member_can_send(&group, &member.to_string(), 61_000));
}

#[test]
fn group_file_is_not_shown_before_membership_validation() {
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let event = ChatEvent::GroupAttachmentOffer(GroupAttachmentOffer {
        group_id: [1; 16],
        manifest: AttachmentManifest {
            attachment_id: *blake3::hash(&[]).as_bytes(),
            filename: "foto.png".into(),
            mime: "image/png".into(),
            size: 0,
            chunk_size: attachments::CHUNK_SIZE as u32,
            chunks: Vec::new(),
        },
    });
    assert!(client_event_from_chat(peer, &event, "in", true, None).is_none());
}

#[test]
fn incoming_file_offer_is_validated_before_user_consent() {
    let path = std::env::temp_dir().join(format!(
        "msnnext-offer-validation-{}-{}.sqlite3",
        std::process::id(),
        now_ms()
    ));
    fs::remove_file(&path).ok();
    let history = History::open(&path, [5; 32]).unwrap();
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut manifest = AttachmentManifest {
        attachment_id: *blake3::hash(&[]).as_bytes(),
        filename: "foto.png".into(),
        mime: "image/png".into(),
        size: 0,
        chunk_size: attachments::CHUNK_SIZE as u32,
        chunks: Vec::new(),
    };

    assert!(incoming_offer_details(
        peer,
        local,
        &ChatEvent::AttachmentOffer(manifest.clone()),
        &history
    )
    .unwrap()
    .is_some());

    manifest.filename = "../foto.png".into();
    assert!(
        incoming_offer_details(peer, local, &ChatEvent::AttachmentOffer(manifest), &history)
            .is_err()
    );
    drop(history);
    fs::remove_file(path).ok();
}

fn test_peer() -> PeerId {
    PeerId::from(Keypair::generate_ed25519().public())
}

fn test_account(seed: u8) -> RootIdentity {
    RootIdentity::from_seed(&[seed; 32])
}

/// Presence di `device`, certificato da `account` al tempo `issued_at_ms`,
/// con la lista di revoche data.
fn listed_presence(
    account: &RootIdentity,
    device: PeerId,
    issued_at_ms: u64,
    revocations: RevocationList,
) -> PresenceUpdate {
    let (classic_public_key, ml_dsa_public_key) = account.public_keys();
    presence_update(
        "Phillip",
        "online",
        true,
        &Some(AccountProof {
            classic_public_key,
            ml_dsa_public_key,
            chain: vec![account.certify(device, b"pk", issued_at_ms).unwrap()],
            revocations,
        }),
        &None,
    )
}

fn signed_presence(account: &RootIdentity, device: PeerId) -> PresenceUpdate {
    listed_presence(
        account,
        device,
        100,
        account.revocations(1, Vec::new(), 0).unwrap(),
    )
}

fn card(peer: PeerId, link: &str) -> ContactEntry {
    ContactEntry {
        peer: peer.to_string(),
        name: "Phillip".into(),
        link: link.into(),
        account_id: String::new(),
    }
}

#[test]
fn presence_stays_compatible_with_clients_without_account_proof() {
    #[derive(Serialize)]
    struct LegacyPresence {
        display_name: String,
        online: bool,
        status: String,
    }
    #[derive(serde::Deserialize)]
    struct LegacyView {
        display_name: String,
        online: bool,
    }

    // Presence di un client vecchio: nessuna prova, nessun errore.
    let legacy = cbor4ii::serde::to_vec(
        Vec::new(),
        &LegacyPresence {
            display_name: "Alice".into(),
            online: true,
            status: "online".into(),
        },
    )
    .unwrap();
    let parsed: PresenceUpdate = cbor4ii::serde::from_slice(&legacy).unwrap();
    assert_eq!(parsed.display_name, "Alice");
    assert!(parsed.account.is_none());

    // La nostra presence firmata resta leggibile da un client vecchio.
    let current = signed_presence(&test_account(13), test_peer());
    assert!(current.account.is_some());
    let bytes = cbor4ii::serde::to_vec(Vec::new(), &current).unwrap();
    let view: LegacyView = cbor4ii::serde::from_slice(&bytes).unwrap();
    assert_eq!(view.display_name, "Phillip");
    assert!(view.online);
}

#[test]
fn a_linked_device_of_a_known_contact_needs_no_approval() {
    let account = test_account(9);
    let contact = test_peer();
    let phone = test_peer();
    let stranger = test_peer();
    let known = HashSet::from([contact]);
    let contacts = vec![card(contact, "msnnext://add/abc")];
    let mut devices = ContactDevices::default();

    // Il contatto presenta la prova: il legame con l'account va salvato.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        contact,
        &signed_presence(&account, contact),
    );
    assert_eq!(source.contact, Some(contact));
    assert!(source.bind.is_some());
    assert!(source.merge.is_none());

    // Un suo dispositivo nuovo: riconosciuto, nessuna richiesta di contatto.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        phone,
        &signed_presence(&account, phone),
    );
    assert_eq!(source.contact, Some(contact));
    assert!(source.bind.is_none());
    assert_eq!(devices.canonical(phone), contact);
    assert!(devices.is_device(phone));

    // Prova rubata e rigiocata da un altro peer: resta uno sconosciuto.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        stranger,
        &signed_presence(&account, phone),
    );
    assert_eq!(source.contact, None);

    // Sconosciuto senza prova: approvazione richiesta come prima.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        stranger,
        &presence_update("Mallory", "online", true, &None, &None),
    );
    assert_eq!(source.contact, None);
    assert!(source.account.is_none());

    // Un altro account non eredita nulla del contatto.
    let other = test_account(10);
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        stranger,
        &signed_presence(&other, stranger),
    );
    assert_eq!(source.contact, None);
    assert!(source.account.is_some());
}

/// Le revoche le firma solo la chiave principale: si applicano da sole,
/// anche quando tolgono di mezzo il peer che avevamo in rubrica.
#[test]
fn root_signed_revocations_block_devices_and_move_the_contact() {
    let account = test_account(21);
    let contact = test_peer();
    let phone = test_peer();
    let stolen = test_peer();
    let known = HashSet::from([contact]);
    let contacts = vec![card(contact, "msnnext://add/abc")];
    let mut devices = ContactDevices::default();
    for device in [contact, phone, stolen] {
        let source = recognize_presence(
            &mut devices,
            &known,
            &contacts,
            device,
            &signed_presence(&account, device),
        );
        assert_eq!(source.contact, Some(contact));
    }

    // Il telefono porta la lista che revoca il dispositivo rubato.
    let second = account.revocations(2, vec![stolen.to_string()], 0).unwrap();
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        phone,
        &listed_presence(&account, phone, 100, second.clone()),
    );
    assert_eq!(source.contact, Some(contact));
    assert_eq!(source.revoked, vec![stolen]);
    assert_eq!(source.revocations, Some((account.id(), second)));
    assert!(!devices.is_device(stolen));

    // Il dispositivo rubato rigioca la lista vecchia: vale quella nuova.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        stolen,
        &signed_presence(&account, stolen),
    );
    assert_eq!(source.contact, None);
    assert_eq!(source.account, None);
    assert!(source.revocations.is_none());

    // Revocato anche il peer in rubrica: il contatto passa al telefono.
    let third = account
        .revocations(3, vec![stolen.to_string(), contact.to_string()], 0)
        .unwrap();
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        phone,
        &listed_presence(&account, phone, 100, third),
    );
    assert_eq!(source.rekey, Some((contact, phone)));
    assert_eq!(source.contact, Some(phone));
    assert_eq!(devices.contacts.get(&account.id()), Some(&phone));
    assert!(!devices.is_device(phone));

    // Il vecchio peer in rubrica, anche senza prova, non viene più seguito.
    let known = HashSet::from([contact, phone]);
    devices.bind(contact, account.id());
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        contact,
        &presence_update("Phillip", "online", true, &None, &None),
    );
    assert_eq!(source.suspended, Some(contact));
    assert_eq!(source.contact, None);
}

/// Recupero con il codice: i certificati precedenti decadono in blocco.
#[test]
fn account_recovery_replaces_every_earlier_device() {
    let account = test_account(22);
    let contact = test_peer();
    let old_phone = test_peer();
    let recovered = test_peer();
    let known = HashSet::from([contact]);
    let contacts = vec![card(contact, "msnnext://add/abc")];
    let mut devices = ContactDevices::default();
    for device in [contact, old_phone] {
        recognize_presence(
            &mut devices,
            &known,
            &contacts,
            device,
            &signed_presence(&account, device),
        );
    }
    let reset = account.revocations(5000, Vec::new(), 5000).unwrap();
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        recovered,
        &listed_presence(&account, recovered, 5000, reset),
    );
    assert_eq!(source.rekey, Some((contact, recovered)));
    assert_eq!(source.revoked, vec![old_phone]);

    // I dispositivi di prima non rientrano con i vecchi certificati.
    let known = HashSet::from([recovered]);
    for device in [contact, old_phone] {
        let source = recognize_presence(
            &mut devices,
            &known,
            &contacts,
            device,
            &signed_presence(&account, device),
        );
        assert_eq!(source.contact, None);
        assert_eq!(source.account, None);
    }
}

/// Chi non ha la chiave principale non revoca nessuno e non porta via il
/// contatto, nemmeno creandosi un account suo.
#[test]
fn only_the_root_key_changes_what_a_contact_trusts() {
    let account = test_account(23);
    let thief = test_account(24);
    let contact = test_peer();
    let phone = test_peer();
    let known = HashSet::from([contact]);
    let contacts = vec![card(contact, "msnnext://add/abc")];
    let mut devices = ContactDevices::default();
    for device in [contact, phone] {
        recognize_presence(
            &mut devices,
            &known,
            &contacts,
            device,
            &signed_presence(&account, device),
        );
    }

    // Lista firmata da un'altra chiave dentro la prova dell'account vero.
    let forged = thief.revocations(9, vec![contact.to_string()], 0).unwrap();
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        phone,
        &listed_presence(&account, phone, 100, forged),
    );
    assert!(source.rekey.is_none() && source.revoked.is_empty());
    assert!(source.revocations.is_none());
    assert_eq!(source.contact, None);
    assert_eq!(devices.contacts.get(&account.id()), Some(&contact));

    // Il peer in rubrica si presenta con un account nuovo: non lo si segue.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        contact,
        &signed_presence(&thief, contact),
    );
    assert_eq!(source.suspended, Some(contact));
    assert!(source.bind.is_none());
    assert_eq!(devices.accounts.get(&contact), Some(&account.id()));
}

#[test]
fn duplicate_contacts_of_the_same_person_are_merged() {
    let account = test_account(11);
    let contact = test_peer();
    let duplicate = test_peer();
    let known = HashSet::from([contact, duplicate]);
    let contacts = vec![card(contact, "msnnext://add/abc"), card(duplicate, "")];
    let mut devices = ContactDevices::default();

    // Il duplicato (accettato per errore) lega per primo l'account.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        duplicate,
        &signed_presence(&account, duplicate),
    );
    assert_eq!(source.contact, Some(duplicate));

    // Poi arriva il contatto vero: stessa persona, i due vanno fusi nel
    // contatto importato da contact card.
    let source = recognize_presence(
        &mut devices,
        &known,
        &contacts,
        contact,
        &signed_presence(&account, contact),
    );
    assert_eq!(source.merge, Some((duplicate, contact)));
    assert_eq!(source.contact, Some(contact));
    assert_eq!(devices.canonical(duplicate), contact);
}

#[test]
fn merge_keeps_the_linked_contact_and_is_deterministic() {
    let first = test_peer();
    let second = test_peer();
    let contacts = vec![card(first, ""), card(second, "msnnext://add/abc")];
    assert_eq!(merge_target(&contacts, first, second), (second, first));
    assert_eq!(merge_target(&contacts, second, first), (second, first));

    // Nessun link da nessuna parte: ordine stabile su tutti i dispositivi.
    let contacts = vec![card(first, ""), card(second, "")];
    assert_eq!(
        merge_target(&contacts, first, second),
        merge_target(&contacts, second, first)
    );
}

#[test]
fn messages_reach_the_contact_device_that_has_a_session() {
    let local = test_peer();
    let contact = test_peer();
    let phone = test_peer();
    let mut devices = ContactDevices::default();
    devices.bind(contact, "account".into());
    devices.attach(phone, "account");

    let mut sessions = HashMap::new();
    // Nessuna sessione: si continua a puntare al contatto (il messaggio
    // resta in coda finché non c'è un canale).
    assert_eq!(devices.route(contact, &sessions), contact);
    assert!(!devices.secure(contact, &sessions));

    // Solo il telefono è raggiungibile: il messaggio va lì.
    let (initiator, hello) = HybridInitiator::start(
        local,
        phone,
        &crypto::MlDsaIdentity::from_seed(&[1; 32]).unwrap(),
        false,
    )
    .unwrap();
    let (response, phone_key) = respond_hybrid(
        &hello,
        local,
        phone,
        &crypto::MlDsaIdentity::from_seed(&[2; 32]).unwrap(),
    )
    .unwrap();
    let local_key = initiator.finish(&response).unwrap().key;
    drop(phone_key);
    sessions.insert(phone, RatchetSession::new(local_key, local, phone));
    assert_eq!(devices.route(contact, &sessions), phone);
    assert!(devices.secure(contact, &sessions));

    // Cancellare la persona scollega tutti i suoi dispositivi.
    assert_eq!(devices.forget(contact), vec![phone]);
    assert_eq!(devices.canonical(phone), phone);
}

#[test]
fn envelope_round_trips_through_the_session_ratchet() {
    let alice = PeerId::from(Keypair::generate_ed25519().public());
    let bob = PeerId::from(Keypair::generate_ed25519().public());
    let (initiator, hello) = HybridInitiator::start(
        alice,
        bob,
        &crypto::MlDsaIdentity::from_seed(&[1; 32]).unwrap(),
        false,
    )
    .unwrap();
    let (response, bob_key) = respond_hybrid(
        &hello,
        alice,
        bob,
        &crypto::MlDsaIdentity::from_seed(&[2; 32]).unwrap(),
    )
    .unwrap();
    let alice_key = initiator.finish(&response).unwrap().key;
    let mut alice_session = RatchetSession::new(alice_key, alice, bob);
    let mut bob_session = RatchetSession::new(bob_key.key, bob, alice);
    let envelope = Envelope {
        protocol_version: PROTOCOL_VERSION,
        conversation_id: conversation_id(alice, bob),
        sender_device_id: device_id(alice),
        message_number: 1,
        previous_message_number: 0,
        event: ChatEvent::Text(TextMessage {
            text: "segreto".into(),
            emoticons: vec![],
            id: [0; 16],
            timestamp_ms: 0,
            reply_to: None,
            edited_at_ms: 0,
        }),
    };

    let encrypted = encrypt_envelope(&mut alice_session, alice, bob, &envelope).unwrap();
    let decrypted = decrypt_envelope(&mut bob_session, alice, bob, &encrypted).unwrap();

    assert_eq!(decrypted, envelope);
}

#[test]
fn valid_presence_classifies_an_unknown_application_peer() {
    assert!(should_classify_application_peer(true, false, false));
    assert!(!should_classify_application_peer(true, true, false));
    assert!(!should_classify_application_peer(false, false, false));
    assert!(!should_classify_application_peer(true, false, true));
}

#[test]
fn handshake_requires_an_authorized_application_peer() {
    assert!(!handshake_peer_authorized(false, false, false));
    assert!(handshake_peer_authorized(true, false, false));
    assert!(handshake_peer_authorized(false, true, false));
    // Sola connessione non autorizza più: serve consenso (contatto noto).
    assert!(!handshake_peer_authorized(false, false, true));
}

#[test]
fn failed_secure_requests_have_bounded_retries() {
    assert_eq!(next_request_retry(0), Some(1));
    assert_eq!(next_request_retry(1), Some(2));
    assert_eq!(next_request_retry(2), None);
}

#[test]
fn missing_chunk_requests_are_unique_and_in_bounds() {
    assert_eq!(
        validate_missing_chunks(vec![2, 0, 1], 3).unwrap(),
        VecDeque::from([2, 0, 1])
    );
    assert!(validate_missing_chunks(vec![0, 0], 2).is_err());
    assert!(validate_missing_chunks(vec![2], 2).is_err());
    assert!(validate_missing_chunks(vec![0, 1, 2], 2).is_err());
}

#[test]
fn text_history_preserves_custom_emoticon_spans() {
    let message = TextMessage {
        text: "ciao :x:".into(),
        emoticons: vec![msnnext_protocol::EmoticonSpan {
            start: 5,
            end: 8,
            asset_id: [4; 32],
        }],
        id: [0; 16],
        timestamp_ms: 0,
        reply_to: None,
        edited_at_ms: 0,
    };

    assert_eq!(
        decode_text_history(&encode_text_history(&message).unwrap()),
        message
    );
    assert_eq!(
        decode_text_history("messaggio precedente").text,
        "messaggio precedente"
    );
}

#[test]
fn desktop_commands_target_exactly_one_conversation() {
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let command = ClientCommand::SendText {
        peer,
        text: "ciao".into(),
        reply_to: None,
    };

    assert_eq!(command.peer(), Some(peer));
}

#[test]
fn parses_connectivity_options() {
    let bootstrap_peer = PeerId::from(Keypair::generate_ed25519().public());
    let relay_peer = PeerId::from(Keypair::generate_ed25519().public());
    let bootstrap = format!("/ip4/127.0.0.1/tcp/4001/p2p/{bootstrap_peer}");
    let relay = format!("/ip4/127.0.0.1/tcp/4002/p2p/{relay_peer}");

    let args = ClientConfig::parse_from(vec![
        "--listen-tcp".to_owned(),
        "/ip4/127.0.0.1/tcp/4000".to_owned(),
        "--bootstrap".to_owned(),
        bootstrap,
        "--relay".to_owned(),
        relay,
        "--relay-server".to_owned(),
    ])
    .unwrap();

    assert_eq!(args.bootstrap.len(), 1);
    assert_eq!(args.relays.len(), 1);
    assert!(args.relay_server);
    assert_eq!(args.listen_tcp, "/ip4/127.0.0.1/tcp/4000".parse().unwrap());
}

#[tokio::test]
async fn builds_connectivity_swarm() {
    let identity = Keypair::generate_ed25519();
    let expected_peer = PeerId::from(identity.public());

    let swarm = build_swarm(
        identity,
        SwarmOptions {
            relay_server: false,
            lan_discovery: true,
            only_dial: None,
        },
    )
    .unwrap();

    assert_eq!(*swarm.local_peer_id(), expected_peer);
}

/// Nodo di test su loopback: niente relay né bootstrap pubblici, così i
/// test end-to-end non dipendono dalla rete esterna.
fn loopback_config(name: &str, dir: &Path, listen: Option<Multiaddr>) -> ClientConfig {
    let mut config = ClientConfig::desktop(name.into(), dir.to_path_buf(), None, None).unwrap();
    config.listen = listen.unwrap_or_else(|| "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap());
    config.listen_tcp = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    config.relays.clear();
    config.bootstrap.clear();
    config.notifications = false;
    config.lan_discovery = false;
    config
}

struct TestNode {
    commands: mpsc::UnboundedSender<ClientCommand>,
    events: mpsc::UnboundedReceiver<ClientEvent>,
    task: tokio::task::JoinHandle<Result<(), String>>,
    peer: PeerId,
}

impl TestNode {
    /// Va chiamato dentro un `LocalSet`: `run` non è `Send`.
    async fn start(config: ClientConfig) -> Self {
        Self::try_start(config)
            .await
            .expect("il nodo non è partito")
    }

    async fn try_start(config: ClientConfig) -> Result<Self, String> {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, mut events) = mpsc::unbounded_channel();
        let mut task = tokio::task::spawn_local(async move {
            run(config, command_rx, event_tx)
                .await
                .map_err(|error| format!("{error:?}"))
        });
        let peer_id = loop {
            match events.recv().await {
                Some(ClientEvent::Started { peer_id, .. }) => break peer_id,
                Some(_) => {}
                None => return Err(format!("{:?}", (&mut task).await)),
            }
        };
        Ok(Self {
            commands,
            events,
            task,
            peer: peer_id.parse().unwrap(),
        })
    }

    /// Riavvio sulla stessa porta: l'endpoint QUIC del nodo precedente può
    /// liberare la porta UDP con qualche istante di ritardo.
    async fn restart(make_config: impl Fn() -> ClientConfig) -> Self {
        let mut last_error = String::new();
        for _ in 0..40 {
            match Self::try_start(make_config()).await {
                Ok(node) => return node,
                Err(error) => last_error = error,
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("il nodo non è ripartito: {last_error}");
    }

    fn send(&self, command: ClientCommand) {
        self.commands.send(command).unwrap();
    }

    #[track_caller]
    fn until<'a>(
        &'a mut self,
        predicate: impl Fn(&ClientEvent) -> bool + 'a,
    ) -> impl std::future::Future<Output = ClientEvent> + 'a {
        receive_until(&mut self.events, predicate)
    }

    async fn until_secure(&mut self) {
        self.until(|event| {
            matches!(
                event,
                ClientEvent::ContactUpdated {
                    contact: ClientContact { secure: true, .. }
                }
            )
        })
        .await;
    }

    async fn until_text(&mut self, text: &str) -> ClientMessage {
        let ClientEvent::Message { message } = self
                .until(|event| {
                    matches!(
                        event,
                        ClientEvent::Message { message } if message.direction == "in" && message.body == text
                    )
                })
                .await
            else {
                unreachable!()
            };
        message
    }

    async fn shutdown(self) {
        self.commands.send(ClientCommand::Shutdown).ok();
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("il nodo non si è arrestato")
            .unwrap()
            .unwrap();
    }
}

/// Bob importa il link di Alice e aspetta che il canale cifrato sia pronto
/// da entrambe le parti.
async fn connect_pair(alice: &mut TestNode, bob: &mut TestNode) {
    alice.send(ClientCommand::RequestContactLink);
    let ClientEvent::ContactLink { link, .. } = alice
        .until(|event| matches!(event, ClientEvent::ContactLink { .. }))
        .await
    else {
        unreachable!()
    };
    bob.send(ClientCommand::ImportContactLink { link });
    // Alice vede Bob come richiesta di contatto: finché non la accetta il
    // canale cifrato non parte.
    alice
        .until(|event| matches!(event, ClientEvent::ContactRequest { .. }))
        .await;
    alice.send(ClientCommand::AcceptContactRequest { peer: bob.peer });
    alice.until_secure().await;
    bob.until_secure().await;
}

fn test_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "msnnext-{label}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    fs::remove_dir_all(&root).ok();
    root
}

/// Bob inserisce il codice di Alice: la DHT del mininodo li fa
/// incontrare e SPAKE2 li aggiunge a vicenda, senza richiesta da accettare.
async fn join_invite(bob: &mut TestNode, code: &str) -> ClientEvent {
    // L'invito arriva nella DHT poco dopo la creazione: finché non c'è
    // il codice risulta "non trovato".
    for _ in 0..30 {
        bob.send(ClientCommand::JoinInvite { code: code.into() });
        let event = bob
            .until(|event| {
                matches!(
                    event,
                    ClientEvent::InviteCompleted { .. } | ClientEvent::InviteFailed { .. }
                )
            })
            .await;
        match &event {
            ClientEvent::InviteFailed { message, .. } if message.contains("non trovato") => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            _ => return event,
        }
    }
    panic!("invito mai trovato nella DHT");
}

#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn bot_nodes_announce_themselves_and_chat_like_contacts() {
    let root = test_root("bot");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut user = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bot_config = loopback_config("Meteo", &root.join("bot"), None);
                bot_config.bot = true;
                let mut bot = TestNode::start(bot_config).await;
                connect_pair(&mut bot, &mut user).await;
                // La prima presence può arrivare durante l'handshake: la
                // rimandiamo cambiando stato.
                bot.send(ClientCommand::SetPresenceStatus { status: "busy".into() });
                user.send(ClientCommand::SetPresenceStatus { status: "away".into() });
                let bot_peer = bot.peer.to_string();
                user.until(|event| {
                    matches!(event, ClientEvent::ContactKind { peer_id, bot: true } if *peer_id == bot_peer)
                })
                .await;
                let user_peer = user.peer.to_string();
                bot.until(|event| {
                    matches!(event, ClientEvent::ContactKind { peer_id, bot: false } if *peer_id == user_peer)
                })
                .await;
                user.send(ClientCommand::SendText {
                    peer: bot.peer,
                    text: "meteo".into(),
                    reply_to: None,
                });
                bot.until_text("meteo").await;
                bot.send(ClientCommand::SendText {
                    peer: user.peer,
                    text: "sole".into(),
                    reply_to: None,
                });
                user.until_text("sole").await;
                bot.shutdown().await;
                user.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn invite_code_adds_both_contacts_through_the_dht() {
    let root = test_root("invite");
    let relay_port = available_udp_port();
    let relay_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{relay_port}/quic-v1")
        .parse()
        .unwrap();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut relay_config =
                loopback_config("Mininodo", &root.join("relay"), Some(relay_listen.clone()));
            relay_config.relay_server = true;
            let relay = TestNode::start(relay_config).await;
            let bootstrap = relay_listen.clone().with(Protocol::P2p(relay.peer));
            let client = |name: &str| {
                let mut config = loopback_config(name, &root.join(name), None);
                config.bootstrap = vec![bootstrap.clone()];
                config
            };
            let mut alice = TestNode::start(client("alice")).await;
            let mut bob = TestNode::start(client("bob")).await;

            alice.send(ClientCommand::CreateInvite);
            let ClientEvent::Invite { code, .. } = alice
                .until(|event| matches!(event, ClientEvent::Invite { .. }))
                .await
            else {
                unreachable!()
            };

            // Parola sbagliata: nessuna scheda passa, il contatto non c'è.
            let mut parts = code.split('-').map(str::to_owned).collect::<Vec<_>>();
            parts[3] = if parts[3] == "abaco" {
                "zuppa"
            } else {
                "abaco"
            }
            .into();
            let wrong = parts.join("-");
            let ClientEvent::InviteFailed { inviter, message } =
                join_invite(&mut bob, &wrong).await
            else {
                panic!("un codice sbagliato non deve aggiungere contatti");
            };
            assert!(!inviter);
            assert_eq!(message, invite::INVITE_WRONG_CODE);

            let ClientEvent::InviteCompleted {
                peer_id,
                name,
                inviter,
            } = join_invite(&mut bob, &code).await
            else {
                panic!("il codice giusto deve funzionare");
            };
            assert_eq!(peer_id, alice.peer.to_string());
            assert_eq!(name, "alice");
            assert!(!inviter);

            // Chi ha creato il codice deve comunque approvare: il codice
            // potrebbe essere stato rubato.
            let ClientEvent::ContactRequest {
                peer_id,
                fingerprint,
                via_invite,
                ..
            } = alice
                .until(|event| matches!(event, ClientEvent::ContactRequest { .. }))
                .await
            else {
                unreachable!()
            };
            assert_eq!(peer_id, bob.peer.to_string());
            assert_eq!(fingerprint, peer_fingerprint(bob.peer));
            assert!(via_invite);
            assert!(
                tokio::time::timeout(Duration::from_millis(1500), bob.until_secure())
                    .await
                    .is_err(),
                "nessun canale cifrato prima dell'approvazione"
            );
            alice.send(ClientCommand::AcceptContactRequest { peer: bob.peer });

            // La chiave ML-DSA fissata dalla scheda coincide con quella
            // dell'handshake.
            alice.until_secure().await;
            bob.until_secure().await;
            bob.send(ClientCommand::SendText {
                peer: alice.peer,
                text: "ciao dal codice".into(),
                reply_to: None,
            });
            alice.until_text("ciao dal codice").await;

            // Il codice è monouso.
            let ClientEvent::InviteFailed { .. } = join_invite(&mut bob, &code).await else {
                panic!("un codice già usato non deve funzionare di nuovo");
            };

            alice.shutdown().await;
            bob.shutdown().await;
            relay.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

async fn until_group_text(node: &mut TestNode, text: &str) -> ClientGroupMessage {
    let ClientEvent::GroupMessage { message } = node
        .until(|event| {
            matches!(
                event,
                ClientEvent::GroupMessage { message }
                    if message.direction == "in" && message.body == text
            )
        })
        .await
    else {
        unreachable!()
    };
    message
}

async fn until_group(
    node: &mut TestNode,
    predicate: impl Fn(&ClientGroupChat) -> bool,
) -> ClientGroupChat {
    let ClientEvent::GroupChatsUpdated { groups } = node
        .until(|event| {
            matches!(
                event,
                ClientEvent::GroupChatsUpdated { groups } if groups.iter().any(&predicate)
            )
        })
        .await
    else {
        unreachable!()
    };
    groups.into_iter().find(|group| predicate(group)).unwrap()
}

/// Un gruppo in cui Bob e Carla non sono contatti tra loro: i messaggi
/// passano dal proprietario, arrivano anche a chi era offline, e
/// rinomina e uscita raggiungono tutti.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn group_messages_reach_non_contacts_and_offline_members() {
    let root = test_root("group");
    let carla_dir = root.join("carla");
    let carla_port = available_udp_port();
    let carla_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{carla_port}/quic-v1")
        .parse()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice =
                    TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                let mut carla = TestNode::start(loopback_config(
                    "Carla",
                    &carla_dir,
                    Some(carla_listen.clone()),
                ))
                .await;
                connect_pair(&mut alice, &mut bob).await;
                connect_pair(&mut alice, &mut carla).await;

                alice.send(ClientCommand::CreateChatGroup {
                    name: "Pizza".into(),
                    members: vec![bob.peer, carla.peer],
                });
                let carla_id = carla.peer.to_string();
                let group = until_group(&mut bob, |group| group.name == "Pizza").await;
                assert_eq!(group.member_names.get(&carla_id).map(String::as_str), Some("Carla"));
                until_group(&mut carla, |group| group.name == "Pizza").await;
                let group_id = group.id.clone();

                // Bob non conosce Carla: le arriva tramite Alice.
                bob.send(ClientCommand::SendGroupText {
                    group_id: group_id.clone(),
                    text: "ciao a tutti".into(),
                    reply_to: None,
                });
                until_group_text(&mut alice, "ciao a tutti").await;
                let relayed = until_group_text(&mut carla, "ciao a tutti").await;
                assert_eq!(relayed.sender_peer_id, bob.peer.to_string());

                // Bob cancella per tutti: vale anche per Carla, via Alice.
                let deleted_id = relayed.event_id.clone().unwrap();
                bob.send(ClientCommand::DeleteGroupMessageForEveryone {
                    group_id: group_id.clone(),
                    event_id: deleted_id.clone(),
                });
                for node in [&mut alice, &mut carla] {
                    node.until(|event| {
                        matches!(event, ClientEvent::MessageDeleted { event_id, .. } if *event_id == deleted_id)
                    })
                    .await;
                }
                // Carla non può cancellare un messaggio di Bob spacciandosi
                // per lui: Alice (proprietaria) rifiuta.
                bob.send(ClientCommand::SendGroupText {
                    group_id: group_id.clone(),
                    text: "questo resta".into(),
                    reply_to: None,
                });
                let kept = until_group_text(&mut carla, "questo resta").await;
                carla.send(ClientCommand::DeleteGroupMessageForEveryone {
                    group_id: group_id.clone(),
                    event_id: kept.event_id.clone().unwrap(),
                });
                until_error(&mut carla).await;

                // Reazione e modifica di Bob arrivano a Carla tramite Alice.
                let kept_id = kept.event_id.clone().unwrap();
                bob.send(ClientCommand::React {
                    target: Conversation::Group(group_id.clone()),
                    event_id: kept_id.clone(),
                    emoji: "🎉".into(),
                });
                let bob_id = bob.peer.to_string();
                carla
                    .until(|event| {
                        matches!(event, ClientEvent::MessageReactions { event_id, reactions, .. }
                            if *event_id == kept_id
                                && reactions.iter().any(|r| r.sender == bob_id && r.emoji == "🎉"))
                    })
                    .await;
                bob.send(ClientCommand::EditMessage {
                    target: Conversation::Group(group_id.clone()),
                    event_id: kept_id.clone(),
                    text: "questo resta, corretto".into(),
                });
                for node in [&mut alice, &mut carla] {
                    node.until(|event| {
                        matches!(event, ClientEvent::MessageEdited { event_id, body, .. }
                            if *event_id == kept_id && body == "questo resta, corretto")
                    })
                    .await;
                }
                // Carla non può modificare il messaggio di Bob.
                carla.send(ClientCommand::EditMessage {
                    target: Conversation::Group(group_id.clone()),
                    event_id: kept_id.clone(),
                    text: "manomesso".into(),
                });
                until_error(&mut carla).await;

                // Carla offline: il messaggio la aspetta nella coda di Alice.
                let carla_peer = carla.peer;
                carla.shutdown().await;
                alice
                    .until(|event| {
                        matches!(
                            event,
                            ClientEvent::ContactUpdated {
                                contact: ClientContact { online: false, .. }
                            }
                        )
                    })
                    .await;
                bob.send(ClientCommand::SendGroupText {
                    group_id: group_id.clone(),
                    text: "mentre eri via".into(),
                    reply_to: None,
                });
                until_group_text(&mut alice, "mentre eri via").await;
                // Anche un file di gruppo aspetta chi è offline.
                let shared = root.join("menu.txt");
                fs::write(&shared, b"margherita").unwrap();
                alice.send(ClientCommand::SendGroupFile {
                    group_id: group_id.clone(),
                    path: shared,
                });
                let is_group_file = |event: &ClientEvent| {
                    matches!(
                        event,
                        ClientEvent::IncomingAttachmentOffered { filename, group_id, .. }
                            if filename == "menu.txt" && group_id.is_some()
                    )
                };
                bob.until(is_group_file).await;
                let mut carla = TestNode::restart(|| {
                    loopback_config("Carla", &carla_dir, Some(carla_listen.clone()))
                })
                .await;
                assert_eq!(carla.peer, carla_peer);
                until_group_text(&mut carla, "mentre eri via").await;
                carla.until(is_group_file).await;

                alice.send(ClientCommand::UpdateGroup {
                    group_id: group_id.clone(),
                    name: Some("Pizza sabato".into()),
                    add: Vec::new(),
                    remove: Vec::new(),
                });
                bob.until(|event| {
                    matches!(
                        event,
                        ClientEvent::GroupMessage { message }
                            if message.kind == "notice" && message.body == "renamed:Pizza sabato"
                    )
                })
                .await;

                carla.send(ClientCommand::LeaveGroup {
                    group_id: group_id.clone(),
                });
                let left = until_group(&mut bob, |group| {
                    group.id == group_id && !group.members.contains(&carla_id)
                })
                .await;
                assert_eq!(left.members.len(), 2);
                bob.until(|event| {
                    matches!(
                        event,
                        ClientEvent::GroupMessage { message }
                            if message.kind == "notice" && message.body == format!("left:{carla_id}:Carla")
                    )
                })
                .await;

                alice.shutdown().await;
                bob.shutdown().await;
                carla.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Un gruppo creato da un dispositivo collegato: Bob e Carla conoscono
/// l'account col peer id del PC, ma il gruppo arriva dal laptop. Prima lo
/// rifiutavano come "invito al gruppo non autorizzato".
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn group_created_on_a_linked_device_reaches_contacts() {
    let root = test_root("group-linked");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
            let mut laptop = TestNode::start(device_config("Laptop", &root.join("laptop"))).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            let mut carla =
                TestNode::start(loopback_config("Carla", &root.join("carla"), None)).await;
            connect_pair(&mut pc, &mut bob).await;
            connect_pair(&mut pc, &mut carla).await;
            recovery_code(&mut pc).await;
            link_devices(&mut pc, &mut laptop).await;
            let (bob_id, carla_id) = (bob.peer.to_string(), carla.peer.to_string());
            for id in [&bob_id, &carla_id] {
                laptop
                    .until(|event| {
                        matches!(event, ClientEvent::ContactUpdated { contact }
                                if contact.peer_id == *id && contact.secure)
                    })
                    .await;
            }

            laptop.send(ClientCommand::CreateChatGroup {
                name: "Dal laptop".into(),
                members: vec![bob.peer, carla.peer],
            });
            let pc_id = pc.peer.to_string();
            let group = until_group(&mut bob, |group| group.name == "Dal laptop").await;
            assert_eq!(group.owner_peer_id, pc_id);
            until_group(&mut carla, |group| group.name == "Dal laptop").await;
            until_group(&mut pc, |group| group.name == "Dal laptop").await;

            bob.send(ClientCommand::SendGroupText {
                group_id: group.id.clone(),
                text: "ciao laptop".into(),
                reply_to: None,
            });
            let relayed = until_group_text(&mut carla, "ciao laptop").await;
            assert_eq!(relayed.sender_peer_id, bob_id);

            pc.shutdown().await;
            laptop.shutdown().await;
            bob.shutdown().await;
            carla.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn two_clients_exchange_messages_and_reconnect_after_restart() {
    let root = test_root("pair");
    let alice_dir = root.join("alice");
    let bob_dir = root.join("bob");
    let alice_port = available_udp_port();
    let alice_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{alice_port}/quic-v1")
        .parse()
        .unwrap();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice = TestNode::start(loopback_config(
                "Alice",
                &alice_dir,
                Some(alice_listen.clone()),
            ))
            .await;
            let mut bob = TestNode::start(loopback_config("Bob", &bob_dir, None)).await;
            connect_pair(&mut alice, &mut bob).await;

            bob.send(ClientCommand::SendText {
                peer: alice.peer,
                text: "prima".into(),
                reply_to: None,
            });
            alice.until_text("prima").await;

            let alice_peer = alice.peer;
            alice.shutdown().await;
            tokio::select! {
                _ = receive_until(&mut bob.events, |event| {
                    matches!(
                        event,
                        ClientEvent::ContactUpdated {
                            contact: ClientContact { online: false, .. }
                        }
                    )
                }) => {}
                result = &mut bob.task => {
                    panic!("Bob terminato durante la disconnessione: {result:?}");
                }
            }

            let mut alice = TestNode::restart(|| {
                loopback_config("Alice", &alice_dir, Some(alice_listen.clone()))
            })
            .await;
            assert_eq!(alice.peer, alice_peer);
            bob.until_secure().await;
            alice.until_secure().await;

            alice.send(ClientCommand::SendText {
                peer: bob.peer,
                text: "dopo il riavvio".into(),
                reply_to: None,
            });
            bob.until_text("dopo il riavvio").await;

            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #18: le sessioni si rinnovano con un handshake nuovo mentre la
/// conversazione continua, senza perdere messaggi in nessuna direzione.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn sessions_rekey_periodically_without_losing_messages() {
    let root = test_root("rekey");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let fast = Duration::from_millis(500);
            let mut alice = TestNode::start(
                loopback_config("Alice", &root.join("alice"), None)
                    .with_session_rekey_interval(fast),
            )
            .await;
            let mut bob = TestNode::start(
                loopback_config("Bob", &root.join("bob"), None).with_session_rekey_interval(fast),
            )
            .await;
            connect_pair(&mut alice, &mut bob).await;
            let before = SESSION_REKEYS.load(std::sync::atomic::Ordering::Relaxed);

            for round in 0..8 {
                alice.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: format!("da Alice {round}"),
                    reply_to: None,
                });
                bob.until_text(&format!("da Alice {round}")).await;
                bob.send(ClientCommand::SendText {
                    peer: alice.peer,
                    text: format!("da Bob {round}"),
                    reply_to: None,
                });
                alice.until_text(&format!("da Bob {round}")).await;
                tokio::time::sleep(Duration::from_millis(900)).await;
            }

            // Ogni rinnovo conta due volte: iniziatore e responder.
            let rekeys = SESSION_REKEYS.load(std::sync::atomic::Ordering::Relaxed) - before;
            assert!(rekeys >= 4, "sessione rinnovata solo {rekeys} volte");
            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

#[test]
fn pq_identity_is_pinned_and_enforced() {
    let root = test_root("pq-pin");
    fs::create_dir_all(&root).unwrap();
    let history = History::open(&root.join("history.db"), [4; 32]).unwrap();
    let peer = test_peer();
    let first = crypto::MlDsaIdentity::from_seed(&[1; 32]).unwrap();
    let other = crypto::MlDsaIdentity::from_seed(&[2; 32]).unwrap();

    // Senza firma non si accetta nessuno, nemmeno al primo contatto.
    assert!(pin_pq_identity(&history, peer, None).is_err());
    // Primo handshake firmato: la chiave si fissa.
    assert!(pin_pq_identity(&history, peer, Some(first.public_key())).is_ok());
    assert!(pin_pq_identity(&history, peer, Some(first.public_key())).is_ok());
    // Chiave diversa o firma sparita (downgrade): rifiutati.
    assert!(pin_pq_identity(&history, peer, Some(other.public_key())).is_err());
    assert!(pin_pq_identity(&history, peer, None).is_err());
    // Rimuovere il contatto azzera la chiave fissata.
    history.delete_contact(&peer.to_string()).unwrap();
    assert!(pin_pq_identity(&history, peer, Some(other.public_key())).is_ok());
    drop(history);
    fs::remove_dir_all(root).ok();
}

/// Audit #1: un testo oltre 16 KB spegneva il nodo. Ora il mittente
/// riceve un errore e la conversazione continua.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn oversized_text_reports_error_and_node_keeps_running() {
    let root = test_root("long-text");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice =
                TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            connect_pair(&mut alice, &mut bob).await;

            bob.send(ClientCommand::SendText {
                peer: alice.peer,
                text: "x".repeat(20 * 1024),
                reply_to: None,
            });
            let ClientEvent::Error { message } = bob
                .until(|event| matches!(event, ClientEvent::Error { .. }))
                .await
            else {
                unreachable!()
            };
            assert!(message.contains("troppo lungo"), "{message}");

            bob.send(ClientCommand::SendText {
                peer: alice.peer,
                text: "ancora vivo".into(),
                reply_to: None,
            });
            alice.until_text("ancora vivo").await;
            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Collega `joining` all'account di `inviter` e aspetta il primo sync.
async fn link_devices(inviter: &mut TestNode, joining: &mut TestNode) {
    inviter.send(ClientCommand::RequestDeviceLink);
    let ClientEvent::DeviceLink { link, .. } = inviter
        .until(|event| matches!(event, ClientEvent::DeviceLink { .. }))
        .await
    else {
        unreachable!()
    };
    joining.send(ClientCommand::ImportDeviceLink { link });
    joining
        .until(|event| matches!(event, ClientEvent::DeviceSynchronized { paired: true, .. }))
        .await;
}

async fn recovery_code(node: &mut TestNode) -> String {
    node.send(ClientCommand::CreateRecoveryCode);
    let ClientEvent::RecoveryCodeCreated { code } = node
        .until(|event| matches!(event, ClientEvent::RecoveryCodeCreated { .. }))
        .await
    else {
        unreachable!()
    };
    code
}

async fn until_error(node: &mut TestNode) -> String {
    let ClientEvent::Error { message } = node
        .until(|event| matches!(event, ClientEvent::Error { .. }))
        .await
    else {
        unreachable!()
    };
    message
}

fn history_key_for(dir: &Path) -> [u8; 32] {
    let bytes = fs::read(dir.join("identity.key")).unwrap();
    blake3::derive_key("msnnext local history v1", &bytes)
}

fn device_config(name: &str, dir: &Path) -> ClientConfig {
    loopback_config(name, dir, None).with_account_key(generate_secret(), |_| Ok(()))
}

/// "Usa codice" da un account già in uso univa le chat dei due account
/// e cambiava utente. Ora il codice di un contatto e un dispositivo con
/// dati propri vengono rifiutati, e l'account che invita resta intatto.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn pairing_never_mixes_two_accounts() {
    let root = test_root("pair-isolation");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice = TestNode::start(device_config("Alice", &root.join("alice"))).await;
            let mut bob = TestNode::start(device_config("Bob", &root.join("bob"))).await;
            let mut carol = TestNode::start(device_config("Carol", &root.join("carol"))).await;
            let mut dave = TestNode::start(device_config("Dave", &root.join("dave"))).await;
            connect_pair(&mut alice, &mut bob).await;
            connect_pair(&mut carol, &mut dave).await;
            dave.send(ClientCommand::SendText {
                peer: carol.peer,
                text: "solo per carol".into(),
                reply_to: None,
            });
            carol.until_text("solo per carol").await;

            recovery_code(&mut alice).await;
            alice.send(ClientCommand::RequestDeviceLink);
            let ClientEvent::DeviceLink { link, .. } = alice
                .until(|event| matches!(event, ClientEvent::DeviceLink { .. }))
                .await
            else {
                unreachable!()
            };
            assert!(preview_device_link(&link)
                .unwrap()
                .name
                .starts_with("Alice ("));

            // Bob è un contatto di Alice: è un'altra persona.
            bob.send(ClientCommand::ImportDeviceLink { link: link.clone() });
            let ClientEvent::Error { message } = bob
                .until(|event| matches!(event, ClientEvent::Error { .. }))
                .await
            else {
                unreachable!()
            };
            assert_eq!(message, PAIRING_WITH_CONTACT);

            // Carol ha già un suo account con chat: non le porta ad Alice.
            carol.send(ClientCommand::ImportDeviceLink { link: link.clone() });
            let ClientEvent::Error { message } = carol
                .until(|event| matches!(event, ClientEvent::Error { .. }))
                .await
            else {
                unreachable!()
            };
            assert_eq!(message, PAIRING_WITH_LOCAL_DATA);

            // Il codice resta valido per un dispositivo nuovo, che riceve
            // le chat di Alice e nessuna di Carol.
            let mut laptop = TestNode::start(device_config("Laptop", &root.join("laptop"))).await;
            laptop.send(ClientCommand::ImportDeviceLink { link });
            laptop
                .until(|event| {
                    matches!(event, ClientEvent::DeviceSynchronized { paired: true, .. })
                })
                .await;

            let (carol_peer, dave_peer) = (carol.peer, dave.peer);
            for node in [alice, bob, carol, dave, laptop] {
                node.shutdown().await;
            }
            let alice_history = History::open(
                &root.join("alice").join("history.db"),
                history_key_for(&root.join("alice")),
            )
            .unwrap();
            let foreign = [carol_peer.to_string(), dave_peer.to_string()];
            let leaked = alice_history
                .contacts()
                .unwrap()
                .into_iter()
                .filter(|contact| foreign.contains(&contact.peer))
                .count();
            assert_eq!(leaked, 0, "i contatti di Carol sono finiti da Alice");
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Un telefono collegato all'account restava "Amico", senza immagine né
/// emoticon: il profilo non era nel sync. Ora arriva al collegamento e
/// ogni modifica, da qualunque dispositivo, raggiunge gli altri.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn profile_emoticons_and_mutes_follow_the_account() {
    let root = test_root("profile-sync");
    fs::create_dir_all(root.join("pc")).unwrap();
    fs::write(
        root.join("pc").join("profile-avatar.png"),
        test_png(8, 8, [10, 120, 255, 255]),
    )
    .unwrap();
    let emoticon = root.join("gatto.png");
    fs::write(&emoticon, test_png(2, 2, [255, 200, 0, 255])).unwrap();
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut pc = TestNode::start(device_config("Manuel", &root.join("pc"))).await;
                pc.send(ClientCommand::CreateEmoticon {
                    path: emoticon.clone(),
                    trigger: ":gatto:".into(),
                });
                pc.until(|event| matches!(event, ClientEvent::EmoticonCatalog { emoticons } if !emoticons.is_empty()))
                    .await;
                recovery_code(&mut pc).await;
                let mut phone =
                    TestNode::start(device_config(PLACEHOLDER_NAME, &root.join("phone"))).await;
                link_devices(&mut pc, &mut phone).await;
                phone
                    .until(|event| matches!(event, ClientEvent::OwnProfileChanged { display_name, avatar_changed: true } if display_name == "Manuel"))
                    .await;
                let ClientEvent::EmoticonsSynced { emoticons, .. } = phone
                    .until(|event| matches!(event, ClientEvent::EmoticonsSynced { emoticons, .. } if emoticons.iter().any(|item| item.trigger == ":gatto:")))
                    .await
                else {
                    unreachable!()
                };
                let synced_emoticon = emoticons[0].asset_id.clone();
                assert!(root.join("phone").join("profile-avatar.png").is_file());

                // Una modifica sul telefono arriva al PC.
                phone.send(ClientCommand::UpdateDisplayName {
                    name: "Manu".into(),
                });
                pc.until(|event| matches!(event, ClientEvent::OwnProfileChanged { display_name, .. } if display_name == "Manu"))
                    .await;

                // Chat silenziata sul PC: silenziata anche sul telefono.
                pc.send(ClientCommand::SetNotificationMute {
                    conversation: "group:prova".into(),
                    muted: true,
                    until_ms: None,
                });
                phone
                    .until(|event| matches!(event, ClientEvent::NotificationMutes { mutes } if mutes.get("group:prova") == Some(&None)))
                    .await;

                // Emoticon eliminata sul telefono: sparisce anche dal PC.
                phone.send(ClientCommand::DeleteEmoticon {
                    asset_id: synced_emoticon,
                });
                pc.until(|event| matches!(event, ClientEvent::EmoticonsSynced { removed, .. } if removed.len() == 1))
                    .await;
                pc.shutdown().await;
                phone.shutdown().await;

                // Al riavvio il telefono parte con il nome dell'account anche
                // se l'app gli passa ancora quello provvisorio.
                let phone_history = History::open(
                    &root.join("phone").join("history.db"),
                    history_key_for(&root.join("phone")),
                )
                .unwrap();
                assert_eq!(
                    reconcile_profile_name(&phone_history, PLACEHOLDER_NAME),
                    "Manu"
                );
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #19: un dispositivo perso restava autorizzato per sempre. Ora si
/// revoca con il codice di recupero: la revoca è firmata dalla chiave
/// principale e gli altri dispositivi la applicano da soli.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn revoked_device_is_excluded_and_the_account_key_rotates() {
    let root = test_root("revoke");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
                let mut laptop = TestNode::start(device_config("Laptop", &root.join("laptop"))).await;
                let mut phone = TestNode::start(device_config("Telefono", &root.join("phone"))).await;

                // Senza codice di recupero non si collega nessuno.
                pc.send(ClientCommand::RequestDeviceLink);
                assert_eq!(until_error(&mut pc).await, PAIRING_WITHOUT_RECOVERY_CODE);
                let code = recovery_code(&mut pc).await;
                link_devices(&mut pc, &mut laptop).await;
                link_devices(&mut pc, &mut phone).await;
                // Il laptop conosce il telefono solo dopo il primo sync fra i
                // due: se la revoca arriva prima, non ha nessun dispositivo da
                // togliere (la revoca firmata resta comunque nell'account).
                let phone_id = phone.peer.to_string();
                laptop
                    .until(|event| {
                        matches!(event, ClientEvent::DevicesUpdated { devices }
                            if devices.iter().any(|device| device.peer_id == phone_id))
                    })
                    .await;

                pc.send(ClientCommand::RevokeDevice {
                    peer: phone.peer,
                    recovery_code: code,
                });
                pc.until(|event| matches!(event, ClientEvent::DeviceRevoked { peer_id } if *peer_id == phone_id))
                    .await;

                // Il laptop adotta la revoca senza chiedere nulla.
                laptop
                    .until(|event| matches!(event, ClientEvent::DeviceRevoked { peer_id } if *peer_id == phone_id))
                    .await;
                // Il sync con il PC riesce: hanno di nuovo la stessa chiave.
                let pc_id = pc.peer.to_string();
                laptop
                    .until(|event| matches!(event, ClientEvent::DeviceSynchronized { peer_id, paired: false, .. } if *peer_id == pc_id))
                    .await;
                // Finito il sync non ne parte un altro a vuoto: prima i due
                // dispositivi se lo rimandavano all'infinito, centinaia di
                // volte al secondo.
                let mut syncs = 0;
                let quiet = tokio::time::sleep(Duration::from_secs(2));
                tokio::pin!(quiet);
                loop {
                    tokio::select! {
                        _ = &mut quiet => break,
                        Some(event) = laptop.events.recv() => {
                            if matches!(event, ClientEvent::DeviceSynchronized { .. }) {
                                syncs += 1;
                            }
                        }
                    }
                }
                assert!(syncs <= 3, "sync ripetuto {syncs} volte in 2 secondi");

                pc.shutdown().await;
                laptop.shutdown().await;
                phone.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Un dispositivo spento durante la revoca riceve la nuova chiave al
/// primo sync, che arriva sigillato con la chiave ritirata.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn offline_device_learns_the_rotation_at_its_next_sync() {
    let root = test_root("rotate-offline");
    let laptop_dir = root.join("laptop");
    let laptop_key = Arc::new(std::sync::Mutex::new(generate_secret()));
    let laptop_config = || {
        let store = laptop_key.clone();
        let key = *laptop_key.lock().unwrap();
        loopback_config("Laptop", &laptop_dir, None).with_account_key(key, move |key| {
            *store.lock().unwrap() = key;
            Ok(())
        })
    };
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
                let mut laptop = TestNode::start(laptop_config()).await;
                let mut phone = TestNode::start(device_config("Telefono", &root.join("phone"))).await;
                let code = recovery_code(&mut pc).await;
                link_devices(&mut pc, &mut laptop).await;
                link_devices(&mut pc, &mut phone).await;
                laptop.shutdown().await;

                pc.send(ClientCommand::RevokeDevice {
                    peer: phone.peer,
                    recovery_code: code,
                });
                let phone_id = phone.peer.to_string();
                pc.until(|event| matches!(event, ClientEvent::DeviceRevoked { peer_id } if *peer_id == phone_id))
                    .await;

                // Il laptop adotta la nuova chiave da solo e torna a
                // sincronizzarsi con il PC.
                let mut laptop = TestNode::restart(laptop_config).await;
                let pc_id = pc.peer.to_string();
                laptop
                    .until(|event| matches!(event, ClientEvent::DeviceSynchronized { peer_id, paired: false, .. } if *peer_id == pc_id))
                    .await;

                pc.shutdown().await;
                laptop.shutdown().await;
                phone.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Chi ha in mano un dispositivo collegato ma non il codice di recupero
/// non può revocare gli altri.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn a_linked_device_cannot_revoke_without_the_recovery_code() {
    let root = test_root("revoke-no-code");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
            let mut phone = TestNode::start(device_config("Telefono", &root.join("phone"))).await;
            recovery_code(&mut pc).await;
            link_devices(&mut pc, &mut phone).await;

            phone.send(ClientCommand::RevokeDevice {
                peer: pc.peer,
                recovery_code: "parole a caso".into(),
            });
            assert!(until_error(&mut phone).await.contains("non valido"));
            // Un codice ben formato, ma di un'altra chiave principale.
            phone.send(ClientCommand::RevokeDevice {
                peer: pc.peer,
                recovery_code: root::generate_code().to_string(),
            });
            assert!(until_error(&mut phone)
                .await
                .contains("non è di questo account"));

            pc.shutdown().await;
            phone.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Audit A5: la revoca del dispositivo che un contatto ha in rubrica
/// arriva al contatto, che passa da solo a un dispositivo valido.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn contacts_follow_the_account_when_their_address_book_device_is_revoked() {
    let root = test_root("revoke-contact");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
                let mut laptop = TestNode::start(device_config("Laptop", &root.join("laptop"))).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut bob, &mut pc).await;
                let code = recovery_code(&mut pc).await;
                link_devices(&mut pc, &mut laptop).await;

                // Il PC viene rubato: il laptop lo revoca con il codice.
                laptop.send(ClientCommand::RevokeDevice {
                    peer: pc.peer,
                    recovery_code: code,
                });
                let (pc_id, laptop_id) = (pc.peer.to_string(), laptop.peer.to_string());
                bob.until(|event| {
                    matches!(event, ClientEvent::ContactRemoved { peer_id, reason }
                        if *peer_id == pc_id && reason == "merged")
                })
                .await;
                bob.until(|event| {
                    matches!(event, ClientEvent::ContactUpdated { contact }
                        if contact.peer_id == laptop_id)
                })
                .await;

                // Il PC revocato non raggiunge più Bob.
                pc.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: "sono ancora io".into(),
                    reply_to: None,
                });
                laptop.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: "dal laptop".into(),
                    reply_to: None,
                });
                let message = bob
                    .until(|event| {
                        matches!(event, ClientEvent::Message { message } if message.direction == "in")
                    })
                    .await;
                let ClientEvent::Message { message } = message else {
                    unreachable!()
                };
                assert_eq!(message.body, "dal laptop");
                assert_eq!(message.peer_id, laptop_id);

                pc.shutdown().await;
                laptop.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #1: anche un errore interno a metà gestione di un evento non deve
/// fermare il loop.
#[tokio::test(flavor = "current_thread")]
async fn internal_error_in_event_is_reported_and_loop_continues() {
    let root = test_root("loop-error");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut node = TestNode::start(loopback_config("Solo", &root, None)).await;
            // Link di pairing valido ma con un Peer ID non valido: prima il
            // `?` sul parse terminava `run()`.
            let link = devices::create_pairing_link(
                DeviceDescriptor {
                    peer_id: "non-un-peer".into(),
                    name: "x".into(),
                    addresses: Vec::new(),
                },
                now_ms(),
            )
            .unwrap()
            .0;
            node.send(ClientCommand::ImportDeviceLink { link });
            node.until(|event| matches!(event, ClientEvent::Error { .. }))
                .await;
            node.send(ClientCommand::RequestContactLink);
            node.until(|event| matches!(event, ClientEvent::ContactLink { .. }))
                .await;
            node.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #3: un messaggio rifiutato perché il destinatario non ha più la
/// sessione veniva trattato come consegnato e spariva. Ora il mittente
/// rifà l'handshake e lo reinvia.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn message_rejected_for_stale_session_is_redelivered() {
    let root = test_root("rejected");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                alice.send(ClientCommand::ForgetSession { peer: bob.peer });
                alice
                    .until(|event| matches!(event, ClientEvent::ContactStatus { status, .. } if status == "session-forgotten"))
                    .await;
                bob.send(ClientCommand::SendText {
                    peer: alice.peer,
                    text: "dopo la sessione persa".into(),
                    reply_to: None,
                });
                alice.until_text("dopo la sessione persa").await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// "Nascondi il mio IP": due client che non ascoltano e non chiamano
/// nessuno direttamente si parlano lo stesso, attraverso il relay.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn hidden_ip_clients_talk_through_the_relay() {
    let root = test_root("hidden-ip");
    let relay_port = available_udp_port();
    let relay_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{relay_port}/quic-v1")
        .parse()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut relay_config =
                loopback_config("Mininodo", &root.join("relay"), Some(relay_listen.clone()));
            relay_config.relay_server = true;
            let relay = TestNode::start(relay_config).await;
            let relay_address = relay_listen.clone().with(Protocol::P2p(relay.peer));
            let client = |name: &str| {
                let mut config = loopback_config(name, &root.join(name), None);
                config.bootstrap = vec![relay_address.clone()];
                config.relays = vec![relay_address.clone()];
                config.with_hide_ip(true)
            };
            let mut alice = TestNode::start(client("alice")).await;
            let mut bob = TestNode::start(client("bob")).await;
            connect_pair(&mut alice, &mut bob).await;
            alice.send(ClientCommand::SendText {
                peer: bob.peer,
                text: "passo dal relay".into(),
                reply_to: None,
            });
            bob.until_text("passo dal relay").await;
            alice.shutdown().await;
            bob.shutdown().await;
            relay.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Risposta con citazione, modifica, reazione e "sta scrivendo" in una
/// chat a due; la cronologia riletta li conserva.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn reply_edit_reaction_and_typing_reach_the_contact() {
    let root = test_root("extras");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice =
                    TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                alice.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: "pizza stasera?".into(),
                    reply_to: None,
                });
                let first = bob.until_text("pizza stasera?").await;
                let first_id = first.event_id.clone().unwrap();
                assert!(first.extras.reply.is_none() && !first.extras.edited);

                // Bob risponde citando il messaggio di Alice.
                bob.send(ClientCommand::SendText {
                    peer: alice.peer,
                    text: "sì".into(),
                    reply_to: Some(first_id.clone()),
                });
                let answer = alice.until_text("sì").await;
                let reply = answer.extras.reply.expect("la risposta porta la citazione");
                assert_eq!(reply.event_id, first_id);
                assert_eq!(reply.excerpt, "pizza stasera?");

                // Alice corregge il suo messaggio: Bob vede il testo nuovo.
                alice.send(ClientCommand::EditMessage {
                    target: Conversation::Peer(bob.peer),
                    event_id: first_id.clone(),
                    text: "pizza domani?".into(),
                });
                bob.until(|event| {
                    matches!(event, ClientEvent::MessageEdited { event_id, body, .. }
                        if *event_id == first_id && body == "pizza domani?")
                })
                .await;
                // Bob non può modificare un messaggio di Alice.
                bob.send(ClientCommand::EditMessage {
                    target: Conversation::Peer(alice.peer),
                    event_id: first_id.clone(),
                    text: "manomesso".into(),
                });
                until_error(&mut bob).await;

                // Bob reagisce, poi cambia reazione: ne resta una sola.
                for emoji in ["👍", "❤️"] {
                    bob.send(ClientCommand::React {
                        target: Conversation::Peer(alice.peer),
                        event_id: first_id.clone(),
                        emoji: emoji.into(),
                    });
                    let ClientEvent::MessageReactions { reactions, .. } = alice
                        .until(|event| {
                            matches!(event, ClientEvent::MessageReactions { event_id, reactions, .. }
                                if *event_id == first_id && reactions.iter().any(|r| r.emoji == emoji))
                        })
                        .await
                    else {
                        unreachable!()
                    };
                    assert_eq!(reactions.len(), 1);
                    assert_eq!(reactions[0].sender, bob.peer.to_string());
                }

                bob.send(ClientCommand::SetTyping {
                    peer: alice.peer,
                    active: true,
                });
                alice
                    .until(|event| {
                        matches!(event, ClientEvent::ContactTyping { peer_id, active: true }
                            if *peer_id == bob.peer.to_string())
                    })
                    .await;

                // Al riavvio Bob rilegge testo modificato, citazione e reazione.
                let alice_peer = alice.peer;
                bob.shutdown().await;
                alice.shutdown().await;
                let history = History::open(
                    &root.join("bob").join("history.db"),
                    history_key_for(&root.join("bob")),
                )
                .unwrap();
                let messages = conversation_messages(&history, &alice_peer.to_string()).unwrap();
                let edited = messages
                    .iter()
                    .find(|message| message.event_id.as_deref() == Some(first_id.as_str()))
                    .unwrap();
                assert_eq!(edited.body, "pizza domani?");
                assert!(edited.extras.edited);
                assert_eq!(edited.extras.reactions.len(), 1);
                assert_eq!(edited.extras.reactions[0].sender, extras::SELF);
                assert_eq!(edited.extras.reactions[0].emoji, "❤️");
                let answer = messages.iter().find(|message| message.body == "sì").unwrap();
                assert_eq!(answer.extras.reply.as_ref().unwrap().event_id, first_id);
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Casella offline: Bob è spento quando Alice scrive, e Alice è spenta
/// quando Bob torna. Il messaggio aspetta, cifrato, sul relay.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn offline_message_waits_on_the_relay() {
    let root = test_root("mailbox");
    let relay_port = available_udp_port();
    let relay_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{relay_port}/quic-v1")
        .parse()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut relay_config =
                loopback_config("Mininodo", &root.join("relay"), Some(relay_listen.clone()));
            relay_config.relay_server = true;
            let relay = TestNode::start(relay_config).await;
            let relay_address = relay_listen.clone().with(Protocol::P2p(relay.peer));
            let client = |name: &str| {
                let mut config = loopback_config(name, &root.join(name), None);
                config.bootstrap = vec![relay_address.clone()];
                config.relays = vec![relay_address.clone()];
                config
            };
            let mut alice = TestNode::start(client("alice")).await;
            let mut bob = TestNode::start(client("bob")).await;
            connect_pair(&mut alice, &mut bob).await;
            // La chiave di casella di Bob arriva con la presence cifrata.
            alice.send(ClientCommand::SendText {
                peer: bob.peer,
                text: "ci sei?".into(),
                reply_to: None,
            });
            bob.until_text("ci sei?").await;
            // Uno scambio completo: quando la risposta arriva, anche la
            // presence cifrata di Bob (partita prima) è arrivata.
            bob.send(ClientCommand::SendText {
                peer: alice.peer,
                text: "eccomi".into(),
                reply_to: None,
            });
            alice.until_text("eccomi").await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let bob_peer = bob.peer;
            bob.shutdown().await;

            alice.send(ClientCommand::SendText {
                peer: bob_peer,
                text: "letto dopo".into(),
                reply_to: None,
            });
            // Tempo per accorgersi che Bob è offline e depositare.
            tokio::time::sleep(Duration::from_secs(8)).await;
            alice.shutdown().await;

            let mut bob = TestNode::start(client("bob")).await;
            assert_eq!(bob.peer, bob_peer);
            let received = bob.until_text("letto dopo").await;
            assert_eq!(received.direction, "in");
            bob.shutdown().await;
            relay.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Un contatto bloccato resta in rubrica con la cronologia ma non
/// raggiunge più chi l'ha bloccato; sbloccato, torna a scrivere.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn blocked_contact_is_cut_off_until_unblocked() {
    let root = test_root("blocked");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;
                bob.send(ClientCommand::SendText {
                    peer: alice.peer,
                    text: "prima".into(),
                    reply_to: None,
                });
                alice.until_text("prima").await;

                let bob_id = bob.peer.to_string();
                alice.send(ClientCommand::SetContactBlocked {
                    peer: bob.peer,
                    blocked: true,
                });
                alice
                    .until(|event| matches!(event, ClientEvent::BlockedContacts { peers } if peers == std::slice::from_ref(&bob_id)))
                    .await;
                bob.send(ClientCommand::SendText {
                    peer: alice.peer,
                    text: "bloccato".into(),
                    reply_to: None,
                });
                let leaked = tokio::time::timeout(
                    Duration::from_secs(6),
                    alice.until_text("bloccato"),
                )
                .await;
                assert!(leaked.is_err(), "un contatto bloccato ha consegnato un messaggio");

                alice.send(ClientCommand::SetContactBlocked {
                    peer: bob.peer,
                    blocked: false,
                });
                alice
                    .until(|event| matches!(event, ClientEvent::BlockedContacts { peers } if peers.is_empty()))
                    .await;
                // Il messaggio rimasto in coda da Bob arriva dopo lo sblocco.
                receive_until_within(&mut alice.events, Duration::from_secs(40), |event| {
                    matches!(event, ClientEvent::Message { message } if message.direction == "in" && message.body == "bloccato")
                })
                .await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Un testo inviato nasce "in attesa" e diventa consegnato con la
/// conferma che il destinatario manda già; chi riceve vede l'ora di invio.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn sent_text_is_pending_until_the_recipient_confirms() {
    let root = test_root("delivered");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                let before = now_ms();
                alice.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: "arrivato?".into(),
                    reply_to: None,
                });
                let ClientEvent::Message { message: sent } = alice
                    .until(|event| matches!(event, ClientEvent::Message { message } if message.direction == "out"))
                    .await
                else {
                    unreachable!()
                };
                assert!(sent.pending);
                let received = bob.until_text("arrivato?").await;
                assert!(!received.pending);
                assert!(received.timestamp_ms >= before && received.timestamp_ms <= sent.timestamp_ms + 1);
                alice
                    .until(|event| {
                        matches!(event, ClientEvent::MessageDelivered { event_id, .. } if Some(event_id) == sent.event_id.as_ref())
                    })
                    .await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #4: con le chiavi del ratchet fuori sincronia ogni messaggio in
/// arrivo veniva rifiutato fino alla riconnessione. Ora la sessione si
/// rinegozia e i messaggi arrivano.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn desynchronized_session_recovers_without_reconnecting() {
    let root = test_root("scrambled");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                alice.send(ClientCommand::ScrambleSession { peer: bob.peer });
                alice
                    .until(|event| matches!(event, ClientEvent::ContactStatus { status, .. } if status == "session-scrambled"))
                    .await;
                for index in 0..3 {
                    bob.send(ClientCommand::SendText {
                        peer: alice.peer,
                        text: format!("messaggio {index}"),
                        reply_to: None,
                    });
                }
                for index in 0..3 {
                    alice.until_text(&format!("messaggio {index}")).await;
                }
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #5: l'hash del file veniva calcolato nel thread del loop, che per
/// tutto quel tempo non gestiva messaggi né ping. Ora un messaggio arriva
/// mentre un file grande è ancora in preparazione.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn hashing_a_large_file_does_not_block_messages() {
    let root = test_root("big-file");
    fs::create_dir_all(&root).unwrap();
    let source = root.join("grande.bin");
    // File sparso: non occupa disco ma va letto e hashato per intero.
    fs::File::create(&source)
        .unwrap()
        .set_len(256 * 1024 * 1024)
        .unwrap();
    // La preparazione resta ferma finché il testo non è arrivato: prima
    // il test contava su un hash da 2 GB più lento della rete, e sotto
    // carico ogni tanto perdeva la gara.
    let preparing = prepare_gate::hold(&source);
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                bob.send(ClientCommand::SendFile {
                    peer: alice.peer,
                    path: source.clone(),
                });
                alice.send(ClientCommand::SendText {
                    peer: bob.peer,
                    text: "mentre prepari il file".into(),
                    reply_to: None,
                });
                // Il testo deve arrivare a Bob prima che il suo file sia pronto.
                let first = receive_until_within(&mut bob.events, Duration::from_secs(120), |event| {
                    matches!(event, ClientEvent::Message { message } if message.direction == "out" && message.kind == "file")
                        || matches!(event, ClientEvent::Message { message } if message.direction == "in" && message.body == "mentre prepari il file")
                })
                .await;
                assert!(
                    matches!(&first, ClientEvent::Message { message } if message.direction == "in"),
                    "il loop era bloccato dall'hash del file: {first:?}"
                );
                drop(preparing);

                let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = receive_until_within(
                    &mut alice.events,
                    Duration::from_secs(120),
                    |event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }),
                )
                .await
                else {
                    unreachable!()
                };
                alice.send(ClientCommand::RejectAttachment { offer_id });
                bob.until(|event| matches!(event, ClientEvent::AttachmentFailed { reason, .. } if reason.contains("rifiutato")))
                    .await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #10: un messaggio senza conferma veniva ritentato solo dopo il
/// timeout di 5 minuti delle offerte di file. Ora si reinvia dopo pochi
/// secondi e il destinatario non lo mostra due volte.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn unacknowledged_message_is_resent_quickly_without_duplicates() {
    let root = test_root("ack-timeout");
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                bob.send(ClientCommand::WithholdAcks { enabled: true });
                alice.send(ClientCommand::SendText { peer: bob.peer, text: "conferma persa".into(), reply_to: None });
                bob.until_text("conferma persa").await;
                bob.send(ClientCommand::WithholdAcks { enabled: false });
                // Il reinvio arriva ben prima dei 5 minuti ed è riconosciuto
                // come doppione; poi nessun altro messaggio uguale.
                let event = receive_until_within(&mut bob.events, Duration::from_secs(10), |event| {
                    matches!(event, ClientEvent::ContactStatus { status, .. } if status == "duplicate-ignored")
                        || matches!(event, ClientEvent::Message { message } if message.body == "conferma persa")
                })
                .await;
                assert!(
                    matches!(&event, ClientEvent::ContactStatus { .. }),
                    "messaggio mostrato due volte: {event:?}"
                );
                alice.send(ClientCommand::SendText { peer: bob.peer, text: "dopo".into(), reply_to: None });
                bob.until_text("dopo").await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

fn test_png(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
    let image = image::RgbaImage::from_pixel(width, height, image::Rgba(color));
    let mut out = std::io::Cursor::new(Vec::new());
    image.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

async fn until_avatar(node: &mut TestNode, peer: PeerId) -> Option<String> {
    let peer = peer.to_string();
    let ClientEvent::ContactAvatar { data_url, .. } = node
        .until(
            |event| matches!(event, ClientEvent::ContactAvatar { peer_id, .. } if *peer_id == peer),
        )
        .await
    else {
        unreachable!()
    };
    data_url
}

/// L'avatar non arrivava mai ai contatti. Ora è annunciato nella
/// presence, richiesto solo se non è già in cache, ricodificato da chi lo
/// riceve e aggiornato quando cambia o viene tolto.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn avatar_reaches_contacts_and_follows_changes() {
    let root = test_root("avatar-sync");
    let alice_dir = root.join("alice");
    fs::create_dir_all(&alice_dir).unwrap();
    let avatar_path = alice_dir.join("profile-avatar.png");
    fs::write(&avatar_path, test_png(300, 300, [200, 20, 20, 255])).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice = TestNode::start(loopback_config("Alice", &alice_dir, None)).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            connect_pair(&mut alice, &mut bob).await;

            let first = until_avatar(&mut bob, alice.peer)
                .await
                .expect("avatar ricevuto");
            let png = BASE64
                .decode(first.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap();
            let size = imagesize::blob_size(&png).unwrap();
            assert_eq!((size.width, size.height), (192, 192));
            // In cache: un solo file, cifrato e senza il peer nel nome.
            let cached: Vec<_> = fs::read_dir(root.join("bob/avatars"))
                .unwrap()
                .flatten()
                .collect();
            assert_eq!(cached.len(), 1);
            assert!(!cached[0]
                .file_name()
                .to_string_lossy()
                .contains(&alice.peer.to_string()));
            assert!(imagesize::blob_size(&fs::read(cached[0].path()).unwrap()).is_err());

            fs::write(&avatar_path, test_png(64, 64, [20, 20, 200, 255])).unwrap();
            alice.send(ClientCommand::RefreshAvatar);
            let second = until_avatar(&mut bob, alice.peer)
                .await
                .expect("avatar aggiornato");
            assert_ne!(first, second);

            fs::remove_file(&avatar_path).unwrap();
            alice.send(ClientCommand::RefreshAvatar);
            assert_eq!(until_avatar(&mut bob, alice.peer).await, None);
            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Ordina i due nodi per ruolo nell'handshake: il primo è quello che lo
/// avvia quando manca la sessione.
fn by_handshake_role<'a>(
    a: &'a mut TestNode,
    b: &'a mut TestNode,
) -> (&'a mut TestNode, &'a mut TestNode) {
    if should_initiate(a.peer, b.peer) {
        (a, b)
    } else {
        (b, a)
    }
}

async fn forget_session(node: &mut TestNode, peer: PeerId) {
    node.send(ClientCommand::ForgetSession { peer });
    node.until(|event| matches!(event, ClientEvent::ContactStatus { status, .. } if status == "session-forgotten"))
            .await;
}

/// Audit #7 e #9: trillo, emoticon personalizzata e "elimina per tutti"
/// partivano una volta sola e senza sessione andavano persi in silenzio.
/// Ora restano in coda e arrivano dopo il nuovo handshake.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn nudge_emoticon_and_delete_survive_a_lost_session() {
    let root = test_root("queued-events");
    fs::create_dir_all(&root).unwrap();
    let emoticon = root.join("gatto.png");
    // Un PNG vero: chi riceve lo decodifica e lo ricodifica.
    fs::write(&emoticon, test_png(1, 1, [255, 200, 0, 255])).unwrap();
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;
                // Chi invia avvia anche l'handshake: la coda si svuota da sola.
                let (sender, receiver) = by_handshake_role(&mut alice, &mut bob);

                forget_session(sender, receiver.peer).await;
                sender.send(ClientCommand::SendNudge { peer: receiver.peer });
                receiver
                    .until(|event| matches!(event, ClientEvent::Message { message } if message.direction == "in" && message.kind == "nudge"))
                    .await;

                sender.send(ClientCommand::CreateEmoticon { path: emoticon.clone(), trigger: ":gatto:".into() });
                sender.until(|event| matches!(event, ClientEvent::EmoticonCatalog { .. })).await;
                forget_session(sender, receiver.peer).await;
                sender.send(ClientCommand::SendText { peer: receiver.peer, text: "ciao :gatto:".into(), reply_to: None });
                // Offerta e testo viaggiano su richieste separate: l'ordine di
                // arrivo non è garantito.
                let mut offered = false;
                let mut received = None;
                while !offered || received.is_none() {
                    match receiver
                        .until(|event| {
                            matches!(event, ClientEvent::EmoticonOffered { .. })
                                || matches!(event, ClientEvent::Message { message } if message.direction == "in" && message.body == "ciao :gatto:")
                        })
                        .await
                    {
                        ClientEvent::EmoticonOffered { .. } => offered = true,
                        ClientEvent::Message { message } => received = Some(message),
                        _ => unreachable!(),
                    }
                }
                let message = received.unwrap();
                assert_eq!(message.emoticons.len(), 1);
                let event_id = message.event_id.expect("id del messaggio");

                forget_session(sender, receiver.peer).await;
                sender.send(ClientCommand::DeleteMessageForEveryone { peer: receiver.peer, event_id: event_id.clone() });
                receiver
                    .until(|event| matches!(event, ClientEvent::MessageDeleted { event_id: deleted, .. } if *deleted == event_id))
                    .await;
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #6: se la sessione cadeva durante un invio il chunk successivo
/// non partiva, senza errori, e la barra restava ferma per sempre.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn file_transfer_interrupted_by_lost_session_reports_failure() {
    let root = test_root("file-lost-session");
    fs::create_dir_all(&root).unwrap();
    let source = root.join("doc.bin");
    fs::write(&source, vec![7u8; 2 * attachments::CHUNK_SIZE]).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice =
                TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            connect_pair(&mut alice, &mut bob).await;
            // Chi invia non avvia l'handshake: la sessione resta assente
            // quando arriva la richiesta dei chunk.
            let (receiver, sender) = by_handshake_role(&mut alice, &mut bob);

            sender.send(ClientCommand::SendFile {
                peer: receiver.peer,
                path: source.clone(),
            });
            let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = receiver
                .until(|event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }))
                .await
            else {
                unreachable!()
            };
            forget_session(sender, receiver.peer).await;
            receiver.send(ClientCommand::AcceptAttachment { offer_id });
            let ClientEvent::AttachmentFailed { filename, reason } = sender
                .until(|event| matches!(event, ClientEvent::AttachmentFailed { .. }))
                .await
            else {
                unreachable!()
            };
            assert_eq!(filename, "doc.bin");
            assert!(reason.contains("sessione"), "{reason}");
            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #15 e #16: il rifiuto di una richiesta di contatto non
/// sopravviveva al riavvio, e la UI lo annunciava come "contatto eliminato".
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn rejected_contact_request_stays_rejected_after_restart() {
    let root = test_root("reject-request");
    let alice_dir = root.join("alice");
    let alice_port = available_udp_port();
    let alice_listen: Multiaddr = format!("/ip4/127.0.0.1/udp/{alice_port}/quic-v1")
        .parse()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &alice_dir, Some(alice_listen.clone()))).await;
                let bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                alice.send(ClientCommand::RequestContactLink);
                let ClientEvent::ContactLink { link, .. } = alice
                    .until(|event| matches!(event, ClientEvent::ContactLink { .. }))
                    .await
                else {
                    unreachable!()
                };
                bob.send(ClientCommand::ImportContactLink { link: link.clone() });
                alice.until(|event| matches!(event, ClientEvent::ContactRequest { .. })).await;
                alice.send(ClientCommand::RejectContactRequest { peer: bob.peer });
                alice
                    .until(|event| matches!(event, ClientEvent::ContactRemoved { reason, .. } if reason == "rejected"))
                    .await;
                alice.shutdown().await;

                let mut alice = TestNode::restart(|| {
                    loopback_config("Alice", &alice_dir, Some(alice_listen.clone()))
                })
                .await;
                bob.send(ClientCommand::ImportContactLink { link });
                let again = tokio::time::timeout(
                    Duration::from_secs(6),
                    alice.until(|event| matches!(event, ClientEvent::ContactRequest { .. })),
                )
                .await;
                assert!(again.is_err(), "la richiesta rifiutata è ricomparsa: {again:?}");
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Un allegato ricevuto su un dispositivo si apre anche dall'altro: il
/// file che lì manca viene chiesto al dispositivo che ce l'ha.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn attachment_is_fetched_from_the_other_own_device() {
    let root = test_root("pull-file");
    fs::create_dir_all(&root).unwrap();
    let source = root.join("foto.bin");
    let content = (0..attachments::CHUNK_SIZE * 2 + 77)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&source, &content).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut pc = TestNode::start(device_config("PC", &root.join("pc"))).await;
            let mut laptop = TestNode::start(device_config("Laptop", &root.join("laptop"))).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            recovery_code(&mut pc).await;
            link_devices(&mut pc, &mut laptop).await;
            connect_pair(&mut pc, &mut bob).await;

            bob.send(ClientCommand::SendFile {
                peer: pc.peer,
                path: source.clone(),
            });
            let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = pc
                .until(|event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }))
                .await
            else {
                unreachable!()
            };
            pc.send(ClientCommand::AcceptAttachment { offer_id });
            let ClientEvent::AttachmentReceived { id, .. } = pc
                .until(|event| matches!(event, ClientEvent::AttachmentReceived { .. }))
                .await
            else {
                unreachable!()
            };

            // Il portatile non ha mai ricevuto il file: lo esporta lo
            // stesso, prendendolo dal PC.
            let exported = root.join("esportato.bin");
            laptop.send(ClientCommand::ExportAttachment {
                id: id.clone(),
                path: exported.clone(),
            });
            laptop
                .until(|event| matches!(event, ClientEvent::AttachmentExported { .. }))
                .await;
            assert_eq!(fs::read(&exported).unwrap(), content);

            // Un file che nessun dispositivo ha resta un errore, non un'attesa.
            laptop.send(ClientCommand::ExportAttachment {
                id: "ab".repeat(32),
                path: root.join("mai.bin"),
            });
            until_error(&mut laptop).await;
            pc.shutdown().await;
            laptop.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #14: "Annulla" fermava gli invii di tutte le chat e il
/// destinatario restava con l'offerta aperta. Ora vale solo per la chat
/// indicata e il destinatario viene avvisato.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn cancel_is_scoped_and_reaches_the_recipient() {
    let root = test_root("cancel-file");
    fs::create_dir_all(&root).unwrap();
    let first = root.join("primo.bin");
    let second = root.join("secondo.bin");
    fs::write(&first, vec![1u8; attachments::CHUNK_SIZE + 10]).unwrap();
    fs::write(&second, vec![2u8; attachments::CHUNK_SIZE + 20]).unwrap();
    let local = tokio::task::LocalSet::new();
    local
            .run_until(async {
                let mut alice = TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
                let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
                connect_pair(&mut alice, &mut bob).await;

                // Annullare un'altra chat non tocca l'invio a Bob.
                alice.send(ClientCommand::SendFile { peer: bob.peer, path: first.clone() });
                let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = bob
                    .until(|event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }))
                    .await
                else {
                    unreachable!()
                };
                alice.send(ClientCommand::CancelFileTransfers { conversation: Some(format!("group:{}", "ab".repeat(16))) });
                alice.until(|event| matches!(event, ClientEvent::AttachmentTransfersCancelled)).await;
                bob.send(ClientCommand::AcceptAttachment { offer_id });
                bob.until(|event| matches!(event, ClientEvent::AttachmentReceived { filename, .. } if filename == "primo.bin"))
                    .await;

                // Annullare la chat con Bob chiude la sua offerta.
                alice.send(ClientCommand::SendFile { peer: bob.peer, path: second.clone() });
                let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = bob
                    .until(|event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }))
                    .await
                else {
                    unreachable!()
                };
                alice.send(ClientCommand::CancelFileTransfers { conversation: Some(bob.peer.to_string()) });
                let ClientEvent::IncomingAttachmentCancelled { offer_id: cancelled, .. } = bob
                    .until(|event| matches!(event, ClientEvent::IncomingAttachmentCancelled { .. }))
                    .await
                else {
                    unreachable!()
                };
                assert_eq!(cancelled, Some(offer_id));
                alice.shutdown().await;
                bob.shutdown().await;
            })
            .await;
    fs::remove_dir_all(root).ok();
}

/// Audit #12: l'anteprima in chat era il file intero in base64 (fino a
/// 50 MB). Ora è una miniatura di pochi KB.
#[test]
fn inline_preview_is_a_small_thumbnail() {
    let photo = image::RgbImage::from_fn(3000, 2000, |x, y| {
        image::Rgb([(x % 256) as u8, (y % 256) as u8, 90])
    });
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(photo)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let original = png.into_inner();

    let data_url = thumbnail_data_url(&original).unwrap();
    let encoded = data_url.strip_prefix("data:image/png;base64,").unwrap();
    let thumbnail = image::load_from_memory(&BASE64.decode(encoded).unwrap()).unwrap();
    assert_eq!((thumbnail.width(), thumbnail.height()), (640, 427));
    assert!(
        data_url.len() < original.len() / 4,
        "{} vs {}",
        data_url.len(),
        original.len()
    );
    assert!(thumbnail_data_url(b"non un'immagine").is_err());
}

/// Una foto verticale del telefono è salvata 16:9 con il tag EXIF
/// "ruota di 90°": l'anteprima deve uscire 9:16.
#[test]
fn inline_preview_follows_exif_orientation() {
    let stored = image::RgbImage::from_fn(1600, 900, |x, _| image::Rgb([(x % 256) as u8, 40, 90]));
    let mut jpeg = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(stored)
        .write_to(&mut jpeg, image::ImageFormat::Jpeg)
        .unwrap();
    let jpeg = jpeg.into_inner();
    // APP1 Exif, TIFF big-endian, un solo campo: Orientation (0x0112) = 6.
    let mut tiff = b"MM\x00\x2a\x00\x00\x00\x08\x00\x01".to_vec();
    tiff.extend_from_slice(&[0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0]);
    let mut app1 = b"Exif\x00\x00".to_vec();
    app1.extend_from_slice(&tiff);
    let mut photo = jpeg[..2].to_vec();
    photo.extend_from_slice(&[0xFF, 0xE1]);
    photo.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    photo.extend_from_slice(&app1);
    photo.extend_from_slice(&jpeg[2..]);

    let data_url = thumbnail_data_url(&photo).unwrap();
    let encoded = data_url.strip_prefix("data:image/png;base64,").unwrap();
    let thumbnail = image::load_from_memory(&BASE64.decode(encoded).unwrap()).unwrap();
    assert_eq!((thumbnail.width(), thumbnail.height()), (360, 640));
    let (_, viewed) = images::reencode_view(&photo).unwrap();
    let viewed = image::load_from_memory(&viewed).unwrap();
    assert_eq!((viewed.width(), viewed.height()), (900, 1600));
}

/// Audit M13: i messaggi in coda per un contatto offline sopravvivono al
/// riavvio; trilli e altri eventi effimeri no.
#[test]
fn queued_messages_survive_a_restart() {
    let root = test_root("outbox");
    let history = History::open(&root.join("history.db"), [3; 32]).unwrap();
    let peer = PeerId::random();
    let text = |body: &str, id: u8| {
        ChatEvent::Text(TextMessage {
            text: body.into(),
            emoticons: Vec::new(),
            id: [id; 16],
            timestamp_ms: 0,
            reply_to: None,
            edited_at_ms: 0,
        })
    };
    let mut outbox = Outbox::new();
    outbox.entry(peer).or_default().extend([
        (text("primo", 1), 0),
        (
            ChatEvent::Nudge(Nudge {
                id: [9; 16],
                intensity: 1,
                timestamp_ms: 1,
            }),
            0,
        ),
        (text("secondo", 2), 2),
    ]);
    let pending = HashMap::new();
    assert_eq!(outbox_mark(&outbox, &pending).0, 2);
    history
        .replace_outbox(&outbox_entries(&outbox, &pending))
        .unwrap();
    // Su disco non c'è il destinatario in chiaro.
    drop(history);
    let raw = fs::read(root.join("history.db")).unwrap();
    let needle = peer.to_string();
    assert!(!raw
        .windows(needle.len())
        .any(|part| part == needle.as_bytes()));

    let history = History::open(&root.join("history.db"), [3; 32]).unwrap();
    let (loaded, mark) = load_outbox(&history);
    assert_eq!(mark, outbox_mark(&outbox, &pending));
    let queue = loaded.get(&peer).unwrap();
    assert_eq!(
        queue
            .iter()
            .map(|(event, _)| event.clone())
            .collect::<Vec<_>>(),
        vec![text("primo", 1), text("secondo", 2)]
    );
    // Coda svuotata: al riavvio successivo non riparte nulla.
    history.replace_outbox(&[]).unwrap();
    assert!(load_outbox(&history).0.is_empty());
    fs::remove_dir_all(root).ok();
}

/// Audit M14: messaggi di gruppo e trilli reinviati dopo una conferma
/// persa si riconoscono dall'id.
#[test]
fn resent_group_texts_and_nudges_are_recognised() {
    let peer = PeerId::random();
    let nudge = ChatEvent::Nudge(Nudge {
        id: [4; 16],
        intensity: 1,
        timestamp_ms: 1,
    });
    let mut recent = RecentEvents::default();
    assert!(!recent.contains(peer, &nudge));
    recent.remember(peer, &nudge);
    assert!(recent.contains(peer, &nudge));
    // Stesso id da un altro contatto: non è un doppione.
    assert!(!recent.contains(PeerId::random(), &nudge));
    for index in 0..RecentEvents::CAPACITY as u32 {
        let mut id = [1; 16];
        id[..4].copy_from_slice(&index.to_be_bytes());
        recent.remember(
            peer,
            &ChatEvent::Nudge(Nudge {
                id,
                intensity: 1,
                timestamp_ms: 1,
            }),
        );
    }
    assert_eq!(recent.seen.len(), RecentEvents::CAPACITY);
    assert!(!recent.contains(peer, &nudge));
}

/// Audit B5: link e schede non portano gli indirizzi della rete locale
/// quando c'è un percorso pubblico o via relay.
#[test]
fn private_addresses_are_recognised() {
    let private = |address: &str| is_private_address(&address.parse().unwrap());
    assert!(private("/ip4/192.168.1.20/udp/4001/quic-v1"));
    assert!(private("/ip4/10.0.0.5/tcp/4001"));
    assert!(private("/ip4/127.0.0.1/tcp/4001"));
    assert!(private("/ip6/fe80::1/tcp/4001"));
    assert!(private("/ip6/fd12:3456::1/tcp/4001"));
    assert!(!private("/ip4/203.0.113.7/udp/4001/quic-v1"));
    assert!(!private("/dns4/relay.example.org/tcp/4001"));
    assert!(!private(&format!(
        "/ip4/10.0.0.5/tcp/4001/p2p/{}/p2p-circuit",
        test_peer()
    )));
}

/// Audit B3 e B7: le emoticon salvate dalle versioni precedenti si
/// ricodificano una volta, e un trigger rovinato non blocca più l'avvio.
#[test]
fn old_saved_emoticons_are_reencoded_and_bad_triggers_skipped() {
    let store = test_root("old-emoticons");
    fs::create_dir_all(&store).unwrap();
    let mut raw = test_png(8, 8, [10, 20, 30, 255]);
    raw.extend_from_slice(b"metadati del mittente");
    let old = hex_asset_id(blake3::hash(&raw).as_bytes());
    fs::write(store.join(format!("{old}.png")), &raw).unwrap();
    fs::write(store.join(format!("{old}.trigger")), ":vecchia:").unwrap();
    fs::write(store.join(format!("{old}.name")), "vecchia").unwrap();
    let broken = hex_asset_id(&[9; 32]);
    fs::write(store.join(format!("{broken}.trigger")), "con spazi dentro").unwrap();

    reencode_saved_emoticons(&store);
    let triggers = load_triggers(&store).unwrap();
    let saved = triggers
        .iter()
        .find(|trigger| trigger.text == ":vecchia:")
        .unwrap();
    assert_ne!(hex_asset_id(&saved.asset_id), old);
    assert!(!triggers.iter().any(|trigger| trigger.text.contains(' ')));
    let offer = load_emoticon_offer(&store, saved).unwrap();
    assert!(!offer.bytes.windows(8).any(|part| part == b"metadati"));
    assert!(!store.join(format!("{old}.png")).exists());
    assert_eq!(
        fs::read_to_string(store.join(format!("{}.origin", hex_asset_id(&saved.asset_id))))
            .unwrap(),
        old
    );
    // Seconda passata: nulla cambia.
    reencode_saved_emoticons(&store);
    assert_eq!(load_triggers(&store).unwrap().len(), triggers.len());
    fs::remove_dir_all(store).ok();
}

/// Un'emoticon creata da un file locale parte ricodificata: niente dati
/// accodati o metadati, e il nome del file resta sul dispositivo.
#[test]
fn created_emoticon_is_reencoded_and_drops_file_name() {
    let store = std::env::temp_dir().join(format!("msnnext-created-emote-{}", now_ms()));
    fs::create_dir_all(&store).unwrap();
    let mut source = test_png(8, 8, [0, 160, 0, 255]);
    source.extend_from_slice(b"posizione segreta");
    let path = store.join("foto-di-casa-mia.png");
    fs::write(&path, &source).unwrap();
    let mut triggers = Vec::new();
    let offer = create_emoticon(&path, ":casa:", &store, &mut triggers).unwrap();
    assert_ne!(offer.bytes, source);
    assert!(!offer.bytes.windows(7).any(|part| part == b"segreta"));
    assert_eq!(
        offer.metadata.asset_id,
        *blake3::hash(&offer.bytes).as_bytes()
    );
    assert_eq!(offer.metadata.name, "emoticon");
    fs::remove_dir_all(store).ok();
}

/// Audit #8: le emoticon viaggiano col relay, ma una richiesta resta
/// sotto il limite di libp2p.
#[test]
fn relay_carries_emoticons_within_budget() {
    let store =
        std::env::temp_dir().join(format!("msnnext-relay-emoticons-{}", std::process::id()));
    fs::create_dir_all(&store).unwrap();
    let mut triggers = Vec::new();
    let small = store.join("small.png");
    fs::write(&small, test_png(1, 1, [0, 0, 0, 255])).unwrap();
    create_emoticon(&small, ":piccola:", &store, &mut triggers).unwrap();
    // Rumore: non si comprime, il PNG resta sopra il budget del relay.
    let mut seed = 1_u32;
    let noise = image::RgbaImage::from_fn(256, 256, |_, _| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        image::Rgba(seed.to_be_bytes())
    });
    let mut big = std::io::Cursor::new(Vec::new());
    noise.write_to(&mut big, image::ImageFormat::Png).unwrap();
    let big = big.into_inner();
    assert!(big.len() > RELAY_EMOTICON_BUDGET && big.len() <= MAX_EMOTICON_BYTES);
    fs::write(store.join("big.png"), &big).unwrap();
    create_emoticon(&store.join("big.png"), ":grande:", &store, &mut triggers).unwrap();

    let spans = resolve_emoticons(":piccola: :grande: :piccola:", &triggers).unwrap();
    assert_eq!(spans.len(), 3);
    let offers = relay_emoticon_offers(&spans, &triggers, &store);
    // Una sola copia per immagine, e la grande non ci sta più.
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].metadata.asset_id, spans[0].asset_id);
    fs::remove_dir_all(store).ok();
}

/// Audit #8: un dispositivo aggiornato deve capire il RelayText dei client
/// precedenti, che non hanno i campi delle emoticon.
#[test]
fn relay_request_from_older_client_still_decodes() {
    #[derive(Serialize)]
    enum OldRequest {
        RelayText {
            target: String,
            id: [u8; 16],
            text: String,
        },
    }
    let key = [9u8; 32];
    let sealed = devices::seal(
        &key,
        &OldRequest::RelayText {
            target: "x".into(),
            id: [1; 16],
            text: "ciao".into(),
        },
    )
    .unwrap();
    let DeviceRequest::RelayText {
        text,
        emoticons,
        offers,
        ..
    } = devices::open::<DeviceRequest>(&key, &sealed).unwrap()
    else {
        panic!("variante inattesa")
    };
    assert_eq!(text, "ciao");
    assert!(emoticons.is_empty() && offers.is_empty());
}

#[tokio::test(flavor = "current_thread")]
#[cfg_attr(windows, ignore = "il teardown libp2p può bloccare l'harness Windows")]
async fn sent_file_arrives_intact_and_sender_can_reopen_it() {
    let root = test_root("file");
    fs::create_dir_all(&root).unwrap();
    let source = root.join("foto.bin");
    let bytes = (0..(3 * attachments::CHUNK_SIZE + 123))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&source, &bytes).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut alice =
                TestNode::start(loopback_config("Alice", &root.join("alice"), None)).await;
            let mut bob = TestNode::start(loopback_config("Bob", &root.join("bob"), None)).await;
            connect_pair(&mut alice, &mut bob).await;

            bob.send(ClientCommand::SendFile {
                peer: alice.peer,
                path: source.clone(),
            });
            let ClientEvent::IncomingAttachmentOffered { offer_id, .. } = alice
                .until(|event| matches!(event, ClientEvent::IncomingAttachmentOffered { .. }))
                .await
            else {
                unreachable!()
            };
            alice.send(ClientCommand::AcceptAttachment { offer_id });
            let ClientEvent::AttachmentReceived { id, .. } =
                receive_until_within(&mut alice.events, Duration::from_secs(60), |event| {
                    matches!(event, ClientEvent::AttachmentReceived { .. })
                })
                .await
            else {
                unreachable!()
            };
            let received = root.join("ricevuto.bin");
            alice.send(ClientCommand::ExportAttachment {
                id: id.clone(),
                path: received.clone(),
            });
            alice
                .until(|event| matches!(event, ClientEvent::AttachmentExported { .. }))
                .await;
            assert_eq!(fs::read(&received).unwrap(), bytes);

            // Il mittente riapre il proprio file dal riferimento, senza copia.
            let reopened = root.join("riaperto.bin");
            bob.send(ClientCommand::ExportAttachment {
                id,
                path: reopened.clone(),
            });
            bob.until(|event| matches!(event, ClientEvent::AttachmentExported { .. }))
                .await;
            assert_eq!(fs::read(&reopened).unwrap(), bytes);
            alice.shutdown().await;
            bob.shutdown().await;
        })
        .await;
    fs::remove_dir_all(root).ok();
}

#[test]
fn only_session_rejections_trigger_redelivery() {
    assert!(is_session_rejection(REJECT_NO_SESSION));
    assert!(is_session_rejection(REJECT_UNDECRYPTABLE));
    assert!(!is_session_rejection("contatto rimosso"));
    assert!(!is_session_rejection("testo non valido"));
}

/// Audit #2: se il nodo termina con un errore la UI deve ricevere
/// `Stopped`, altrimenti i contatti restano verdi.
#[tokio::test(flavor = "current_thread")]
async fn failed_node_emits_error_then_stopped() {
    let root = test_root("stopped");
    fs::create_dir_all(root.join("history.db")).unwrap();
    let config = loopback_config("Rotto", &root, None);
    let (_commands, command_rx) = mpsc::unbounded_channel();
    let (event_tx, mut events) = mpsc::unbounded_channel();
    assert!(run(config, command_rx, event_tx).await.is_err());
    let mut received = Vec::new();
    while let Ok(event) = events.try_recv() {
        received.push(event);
    }
    assert!(
        matches!(received.last(), Some(ClientEvent::Stopped)),
        "{received:?}"
    );
    assert!(received
        .iter()
        .any(|event| matches!(event, ClientEvent::Error { .. })));
    fs::remove_dir_all(root).ok();
}

#[test]
fn chat_connections_are_not_treated_as_idle_after_one_minute() {
    assert!(CHAT_IDLE_TIMEOUT >= Duration::from_secs(24 * 60 * 60));
}

#[test]
fn only_known_peers_reconnect_after_the_last_connection_closes() {
    assert!(should_reconnect_closed_peer(true, 0));
    assert!(!should_reconnect_closed_peer(false, 0));
    assert!(!should_reconnect_closed_peer(true, 1));
}

#[test]
fn reconnect_backoff_is_fast_then_bounded() {
    assert_eq!(reconnect_delay(0), Duration::from_secs(1));
    assert_eq!(reconnect_delay(1), Duration::from_secs(2));
    assert_eq!(reconnect_delay(5), Duration::from_secs(30));
    assert_eq!(reconnect_delay(20), Duration::from_secs(30));
}

#[test]
fn reconnects_always_retry_every_relay() {
    let relay_peer = PeerId::from(Keypair::generate_ed25519().public());
    let contact = PeerId::from(Keypair::generate_ed25519().public());
    let relays: Vec<Multiaddr> = vec![
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}")
            .parse()
            .unwrap(),
        // Senza Peer ID finale: non è un relay utilizzabile.
        "/ip4/127.0.0.1/tcp/4002".parse().unwrap(),
    ];

    let routes = relay_routes(&relays, contact);

    assert_eq!(routes, vec![relay_route(&relays[0], contact).unwrap()]);
    assert!(relay_routes(&[], contact).is_empty());
}

#[test]
fn secure_handshake_starts_only_after_presence() {
    let presence = ChatEvent::Presence(presence_update("Alice", "", true, &None, &None));
    let text = ChatEvent::Text(TextMessage {
        text: "ciao".into(),
        emoticons: vec![],
        id: [0; 16],
        timestamp_ms: 0,
        reply_to: None,
        edited_at_ms: 0,
    });

    assert!(event_authorizes_handshake(&presence));
    assert!(!event_authorizes_handshake(&text));
}

#[test]
fn integrated_client_starts_and_stops_through_typed_channels() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let data_dir = std::env::temp_dir().join(format!("msnnext-integrated-{}", std::process::id()));
    fs::remove_dir_all(&data_dir).ok();
    runtime.block_on(async {
        let config = ClientConfig::desktop("Alice".into(), data_dir.clone(), None, None).unwrap();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let client = run(config, command_rx, event_tx);
        tokio::pin!(client);

        let started = loop {
            tokio::select! {
                result = &mut client => panic!("client terminato prima dell'avvio: {result:?}"),
                event = event_rx.recv() => {
                    if let Some(ClientEvent::Started { peer_id, .. }) = event {
                        break peer_id;
                    }
                }
            }
        };
        assert!(!started.is_empty());

        command_tx.send(ClientCommand::Shutdown).unwrap();
        client.await.unwrap();
    });
    runtime.shutdown_background();
    fs::remove_dir_all(data_dir).ok();
}

#[test]
fn desktop_relay_is_used_for_bootstrap_and_fallback() {
    let default = ClientConfig::desktop("Alice".into(), std::env::temp_dir(), None, None).unwrap();
    let relay_peer = PeerId::from(Keypair::generate_ed25519().public());
    let relay = format!("/dns4/relay.example.com/tcp/4001/p2p/{relay_peer}");
    let config = ClientConfig::desktop(
        "Alice".into(),
        std::env::temp_dir(),
        None,
        Some(relay.clone()),
    )
    .unwrap();

    assert_eq!(default.relays, vec![DEFAULT_RELAY_ADDRESS.parse().unwrap()]);
    assert_eq!(config.bootstrap, vec![relay.parse().unwrap()]);
    assert_eq!(config.relays, config.bootstrap);
    assert!(ClientConfig::desktop(
        "Alice".into(),
        std::env::temp_dir(),
        None,
        Some("/dns4/relay.example.com/tcp/4001".into()),
    )
    .is_err());

    let backup_peer = PeerId::from(Keypair::generate_ed25519().public());
    let backup = format!("/ip4/10.0.0.1/udp/4001/quic-v1/p2p/{backup_peer}");
    let several = ClientConfig::desktop(
        "Alice".into(),
        std::env::temp_dir(),
        None,
        Some(format!("{relay}, {backup}\n{relay}")),
    )
    .unwrap();
    assert_eq!(
        several.relays,
        vec![relay.parse().unwrap(), backup.parse().unwrap()]
    );
}

#[tokio::test]
async fn mininode_serves_the_dht() {
    let swarm = build_swarm(
        Keypair::generate_ed25519(),
        SwarmOptions {
            relay_server: true,
            lan_discovery: true,
            only_dial: None,
        },
    )
    .unwrap();
    let relay_peer = PeerId::from(Keypair::generate_ed25519().public());
    let relay = format!("/dns4/relay.example.com/tcp/4001/p2p/{relay_peer}")
        .parse::<Multiaddr>()
        .unwrap();
    let expected_route = format!("{relay}/p2p-circuit").parse::<Multiaddr>().unwrap();

    assert_eq!(swarm.behaviour().kad.mode(), kad::Mode::Server);
    assert_eq!(
        contact_addresses(&swarm, &[relay], *swarm.local_peer_id()).first(),
        Some(&expected_route)
    );
}

#[test]
fn notification_mutes_expire_or_remain_permanent() {
    let mutes = HashMap::from([
        ("peer:temporary".to_owned(), Some(200)),
        ("group:permanent".to_owned(), None),
    ]);

    assert!(!notification_mute_allows(&mutes, "peer:temporary", 199));
    assert!(notification_mute_allows(&mutes, "peer:temporary", 200));
    assert!(!notification_mute_allows(&mutes, "group:permanent", 999));
    assert!(notification_mute_allows(&mutes, "peer:other", 0));
}
