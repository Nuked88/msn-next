//! Comandi su messaggi, emoticon e allegati.

use super::*;

impl Node {
    pub(super) fn on_prepared_file(
        &mut self,
        prepared: PreparedFile,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            local_peer_id,
            swarm,
            peers,
            contact_devices,
            sent_numbers,
            pending_offers,
            pending_handshakes,
            sessions,
            waiting_offers,
            attachment_receiver,
            events,
            known_devices,
            known_contacts,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        let manifest = match prepared.manifest {
            Ok(manifest) => manifest,
            Err(message) => {
                let filename = prepared
                    .path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                report_file_failed(events, &filename, &message);
                return Ok(LoopFlow::Continue);
            }
        };
        let path = prepared.path;
        let attachment_hex = hex_asset_id(&manifest.attachment_id);
        // Niente copia nel vault: solo un riferimento al file originale,
        // che resta riapribile finché esiste.
        if let Err(error) = attachment_receiver.store_reference(&manifest, &path) {
            log::warn!("riferimento al file inviato non salvato: {error}");
        }
        match prepared.target {
            FileTarget::Peer(peer) => {
                if !contact_devices.online(peer, peers) {
                    report_file_failed(events, &manifest.filename, "contatto non collegato");
                    return Ok(LoopFlow::Continue);
                }
                let offer = PendingOffer {
                    peer,
                    path,
                    manifest,
                    retries: 0,
                    group_id: None,
                };
                if contact_devices.secure(peer, sessions) {
                    offer_file(
                        swarm,
                        sessions,
                        contact_devices,
                        sent_numbers,
                        pending_offers,
                        history,
                        events,
                        local_peer_id,
                        offer,
                    );
                } else {
                    waiting_offers.entry(peer).or_default().push(offer);
                    maybe_start_hybrid_handshake(
                        swarm,
                        pending_handshakes,
                        sessions,
                        local_peer_id,
                        peer,
                    );
                }
            }
            FileTarget::Group {
                group_id,
                parsed_id,
            } => {
                let Some(group) = history.group_chat(&group_id)? else {
                    report_file_failed(events, &manifest.filename, "chat di gruppo non trovata");
                    return Ok(LoopFlow::Continue);
                };
                let timestamp_ms = now_ms();
                let (recipients, later) = match group_file_recipients(
                    &group,
                    local_peer_id,
                    known_devices,
                    known_contacts,
                    sessions,
                    timestamp_ms,
                ) {
                    Ok(recipients) => recipients,
                    Err(message) => {
                        report_file_failed(events, &manifest.filename, message);
                        return Ok(LoopFlow::Continue);
                    }
                };
                let mut offered = 0;
                for recipient in recipients {
                    if let Some(request_id) = send_event(
                        swarm,
                        sessions,
                        contact_devices,
                        recipient,
                        local_peer_id,
                        sent_numbers,
                        ChatEvent::GroupAttachmentOffer(GroupAttachmentOffer {
                            group_id: parsed_id,
                            manifest: manifest.clone(),
                        }),
                    ) {
                        offered += 1;
                        pending_offers.insert(
                            request_id,
                            PendingOffer {
                                peer: recipient,
                                path: path.clone(),
                                manifest: manifest.clone(),
                                retries: 0,
                                group_id: Some(parsed_id),
                            },
                        );
                    } else {
                        report_file_failed(events, &manifest.filename, "canale cifrato non pronto");
                    }
                }
                // Chi non è raggiungibile adesso riceve l'offerta quando
                // torna, finché l'app resta aperta.
                for recipient in &later {
                    waiting_offers
                        .entry(*recipient)
                        .or_default()
                        .push(PendingOffer {
                            peer: *recipient,
                            path: path.clone(),
                            manifest: manifest.clone(),
                            retries: 0,
                            group_id: Some(parsed_id),
                        });
                    maybe_start_hybrid_handshake(
                        swarm,
                        pending_handshakes,
                        sessions,
                        local_peer_id,
                        *recipient,
                    );
                }
                // In cronologia solo se almeno un'offerta è partita o aspetta.
                if offered == 0 && later.is_empty() {
                    return Ok(LoopFlow::Continue);
                }
                history.record(
                    &group_history_key(&group_id),
                    "out",
                    &format!("group-file:{local_peer_id}"),
                    &encode_attachment(&manifest),
                    timestamp_ms,
                )?;
                let _ = events.send(ClientEvent::GroupMessage {
                    message: ClientGroupMessage {
                        group_id,
                        sender_peer_id: local_peer_id.to_string(),
                        direction: "out".into(),
                        kind: "file".into(),
                        body: manifest.filename.clone(),
                        timestamp_ms,
                        emoticons: Vec::new(),
                        attachment_id: Some(attachment_hex),
                        attachment_mime: Some(manifest.mime),
                        event_id: None,
                        extras: ClientExtras::default(),
                    },
                });
            }
            FileTarget::AllPeers => {
                log::info!("offerta file ({} chunk)", manifest.chunks.len());
                for peer in peers.iter() {
                    record(history, peer, "out", "file", &manifest.filename);
                    if let Some(request_id) = send_event(
                        swarm,
                        sessions,
                        contact_devices,
                        *peer,
                        local_peer_id,
                        sent_numbers,
                        ChatEvent::AttachmentOffer(manifest.clone()),
                    ) {
                        pending_offers.insert(
                            request_id,
                            PendingOffer {
                                peer: *peer,
                                path: path.clone(),
                                manifest: manifest.clone(),
                                retries: 0,
                                group_id: None,
                            },
                        );
                    }
                }
            }
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_vault_job(&mut self, done: VaultJobDone) -> Result<LoopFlow, Box<dyn Error>> {
        if self.on_pull_finalized(&done)? {
            return Ok(LoopFlow::Continue);
        }
        let Node {
            notification_mutes,
            incoming_attachments,
            args,
            events,
            ..
        } = self;
        let destinations = incoming_attachments
            .remove(&(done.peer, done.id))
            .unwrap_or_else(|| HashSet::from([None]));
        match done.result {
            Ok(completed) => {
                log::info!("{}: file ricevuto nell'archivio cifrato", done.peer);
                let should_notify = args.notifications
                    && destinations.iter().any(|group_id| {
                        let conversation = group_id.as_ref().map_or_else(
                            || format!("peer:{}", done.peer),
                            |id| format!("group:{id}"),
                        );
                        notification_mute_allows(notification_mutes, &conversation, now_ms())
                    });
                notify(should_notify, "File ricevuto", &completed.filename);
                for group_id in destinations {
                    emit_attachment_received(events, done.peer, group_id, &completed);
                }
            }
            Err(message) => {
                let _ = events.send(ClientEvent::Error {
                    message: format!("file ricevuto non valido: {message}"),
                });
            }
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_message_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            account_key,
            history,
            local_peer_id,
            swarm,
            peers,
            contact_devices,
            triggers,
            nudge_limits,
            sent_numbers,
            pending_handshakes,
            outbox,
            pending_messages,
            sessions,
            shared_emoticons,
            prepared_files_tx,
            nudge_counter,
            pending_device_requests,
            online_devices,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        let account_key = *account_key;
        match command {
            ClientCommand::SendText {
                peer,
                text,
                reply_to,
            } => {
                if let Err(message) = check_outgoing_text(&text) {
                    let _ = events.send(ClientEvent::Error { message });
                    return Ok(LoopFlow::Continue);
                }
                let emoticons = resolve_emoticons(&text, triggers)
                    .map_err(|error| format!("trigger emoticon non valido: {error:?}"))?;
                let mut message_id = [0u8; 16];
                OsRng.fill_bytes(&mut message_id);
                let message = TextMessage {
                    text: text.clone(),
                    emoticons,
                    id: message_id,
                    timestamp_ms: now_ms(),
                    reply_to: extras::reply_ref(history, &peer.to_string(), reply_to.as_deref()),
                    edited_at_ms: 0,
                };
                let client_emoticons = client_emoticon_spans(&message);
                // Contatto non connesso ma un mio dispositivo collegato è online:
                // gli chiedo di consegnare il messaggio (relay). Uno solo, così il
                // contatto non riceve doppioni; se il relay fallisce il messaggio
                // torna nella coda diretta. Con il contatto connesso e l'handshake
                // ancora in corso si aspetta la sessione diretta, che arriva a breve.
                let relay_device = if contact_devices.online(peer, peers) {
                    None
                } else {
                    online_devices.iter().min().copied()
                };
                let relayed = relay_device.is_some_and(|device| {
                    log::info!("relay: chiedo a {device} di consegnare a {peer}");
                    let offers = relay_emoticon_offers(&message.emoticons, triggers, &args.emotes);
                    send_relay_text(
                        swarm,
                        &account_key,
                        pending_device_requests,
                        device,
                        peer,
                        message.clone(),
                        offers,
                    )
                    .inspect_err(|error| log::warn!("relay verso dispositivo fallito: {error}"))
                    .is_ok()
                });
                if !relayed {
                    // Le emoticon partono prima del testo e con la stessa
                    // consegna affidabile: il destinatario le ha quando lo legge.
                    for offer in new_emoticon_offers(
                        &message.emoticons,
                        peer,
                        shared_emoticons,
                        triggers,
                        &args.emotes,
                        events,
                    ) {
                        deliver_event(
                            swarm,
                            sessions,
                            contact_devices,
                            sent_numbers,
                            pending_messages,
                            outbox,
                            pending_handshakes,
                            local_peer_id,
                            peer,
                            ChatEvent::EmoticonOffer(offer),
                        );
                    }
                    deliver_event(
                        swarm,
                        sessions,
                        contact_devices,
                        sent_numbers,
                        pending_messages,
                        outbox,
                        pending_handshakes,
                        local_peer_id,
                        peer,
                        ChatEvent::Text(message.clone()),
                    );
                }
                record_text(history, &peer, "out", &message);
                let _ = events.send(ClientEvent::Message {
                    message: ClientMessage {
                        peer_id: peer.to_string(),
                        direction: "out".into(),
                        kind: "text".into(),
                        body: text,
                        timestamp_ms: now_ms(),
                        emoticons: client_emoticons,
                        attachment_id: None,
                        attachment_mime: None,
                        event_id: Some(hex_group_id(&message_id)),
                        relayed,
                        pending: !relayed,
                        extras: extras::text_extras(&message),
                    },
                });
            }
            ClientCommand::SendNudge { peer } => {
                // Prima la connessione, poi il limite: un trillo che non può
                // partire non deve consumare il rate limit.
                if !contact_devices.online(peer, peers) {
                    let _ = events.send(ClientEvent::Error {
                        message: "contatto non collegato".into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                let timestamp_ms = now_ms();
                if let Err(wait_ms) = nudge_limits
                    .entry(peer)
                    .or_default()
                    .try_acquire(timestamp_ms)
                {
                    let _ = events.send(ClientEvent::Error {
                        message: format!(
                            "trillo limitato: riprova tra {}s",
                            wait_ms.div_ceil(1_000)
                        ),
                    });
                    return Ok(LoopFlow::Continue);
                }
                *nudge_counter += 1;
                let mut id = [0; 16];
                id[..8].copy_from_slice(&timestamp_ms.to_be_bytes());
                id[8..].copy_from_slice(&nudge_counter.to_be_bytes());
                deliver_event(
                    swarm,
                    sessions,
                    contact_devices,
                    sent_numbers,
                    pending_messages,
                    outbox,
                    pending_handshakes,
                    local_peer_id,
                    peer,
                    ChatEvent::Nudge(Nudge {
                        id,
                        intensity: 1,
                        timestamp_ms,
                    }),
                );
                record(history, &peer, "out", "nudge", "trillo");
                let _ = events.send(ClientEvent::Message {
                    message: ClientMessage {
                        peer_id: peer.to_string(),
                        direction: "out".into(),
                        kind: "nudge".into(),
                        body: "trillo".into(),
                        timestamp_ms,
                        emoticons: Vec::new(),
                        attachment_id: None,
                        attachment_mime: None,
                        event_id: None,
                        relayed: false,
                        pending: false,
                        extras: ClientExtras::default(),
                    },
                });
            }
            ClientCommand::SendFile { peer, path } => {
                if !contact_devices.online(peer, peers) {
                    let _ = events.send(ClientEvent::Error {
                        message: "contatto non collegato".into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                // L'hash di un file fino a 5 GB richiede minuti: lo calcola un
                // thread a parte e l'offerta parte quando è pronto. Intanto il
                // loop continua a gestire messaggi, ping e handshake.
                prepare_file(prepared_files_tx, FileTarget::Peer(peer), path);
            }
            ClientCommand::DeleteMessageForMe { event_id } => {
                if let Err(error) = history.delete_event(&event_id, now_ms()) {
                    let _ = events.send(ClientEvent::Error {
                        message: error.to_string(),
                    });
                }
            }
            ClientCommand::DeleteMessageForEveryone { peer, event_id } => {
                const DELETE_WINDOW_MS: u64 = 15 * 60 * 1000;
                // Solo un mio messaggio (direction "out") verso questo peer e
                // dentro la finestra può essere cancellato per tutti.
                match history.event_meta(&event_id) {
                    Ok(Some((stored_peer, direction, timestamp_ms))) => {
                        if stored_peer != peer.to_string() || direction != "out" {
                            let _ = events.send(ClientEvent::Error {
                                message: "puoi cancellare per tutti solo i tuoi messaggi".into(),
                            });
                        } else if now_ms().saturating_sub(timestamp_ms) > DELETE_WINDOW_MS {
                            let _ = events.send(ClientEvent::Error {
                                message: "tempo scaduto per la cancellazione per tutti".into(),
                            });
                        } else if let Some(id) = parse_message_id(&event_id) {
                            // Come i messaggi: in coda se il contatto è offline,
                            // con retry e avviso se non arriva.
                            deliver_event(
                                swarm,
                                sessions,
                                contact_devices,
                                sent_numbers,
                                pending_messages,
                                outbox,
                                pending_handshakes,
                                local_peer_id,
                                peer,
                                ChatEvent::DeleteMessage(DeleteRequest {
                                    id,
                                    group_id: None,
                                    origin: None,
                                }),
                            );
                            if let Err(error) = history.tombstone_event(&event_id, now_ms()) {
                                let _ = events.send(ClientEvent::Error {
                                    message: error.to_string(),
                                });
                            } else {
                                let _ = events.send(ClientEvent::MessageDeleted {
                                    peer_id: peer.to_string(),
                                    event_id,
                                });
                            }
                        } else {
                            let _ = events.send(ClientEvent::Error {
                                message: "id messaggio non valido".into(),
                            });
                        }
                    }
                    Ok(None) => {
                        let _ = events.send(ClientEvent::Error {
                            message: "messaggio non trovato".into(),
                        });
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: error.to_string(),
                        });
                    }
                }
            }
            ClientCommand::LoadOlderMessages {
                peer,
                before_event_id,
            } => {
                let messages =
                    conversation_page(history, &peer.to_string(), Some(&before_event_id))?;
                let _ = events.send(ClientEvent::OlderMessagesLoaded {
                    peer_id: peer.to_string(),
                    has_more: messages.len() == HISTORY_PAGE,
                    messages,
                });
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_emoticon_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            triggers,
            pending_emoticons,
            avatar_cache,
            args,
            events,
            ..
        } = self;
        match command {
            ClientCommand::CreateEmoticon { path, trigger } => {
                match create_emoticon(&path, &trigger, &args.emotes, triggers) {
                    Ok(offer) => {
                        let trigger = offer
                            .metadata
                            .suggested_triggers
                            .first()
                            .cloned()
                            .unwrap_or_default();
                        sync_emoticon(history, &args.emotes, &offer, &trigger);
                        let _ = events.send(ClientEvent::EmoticonCatalog {
                            emoticons: vec![client_emoticon(&args.emotes, &offer, &trigger)],
                        });
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: format!("emoticon non creata: {error}"),
                        });
                    }
                }
            }
            ClientCommand::SaveEmoticon { asset_id, trigger } => {
                let parsed = blake3::Hash::from_hex(&asset_id)
                    .map(|hash| *hash.as_bytes())
                    .map_err(|error| format!("id emoticon non valido: {error}"));
                match parsed.and_then(|asset_id| {
                    pending_emoticons
                        .get(&asset_id)
                        .cloned()
                        .ok_or_else(|| "emoticon ricevuta non disponibile".to_owned())
                        .map(|metadata| (asset_id, metadata))
                }) {
                    Ok((asset_id, metadata)) => {
                        match save_received_emoticon(
                            &args.emotes,
                            avatar_cache.key(),
                            asset_id,
                            &metadata,
                            &trigger,
                            triggers,
                        ) {
                            Ok(offer) => {
                                pending_emoticons.remove(&asset_id);
                                sync_emoticon(history, &args.emotes, &offer, trigger.trim());
                                let _ = events.send(ClientEvent::EmoticonCatalog {
                                    emoticons: vec![client_emoticon(
                                        &args.emotes,
                                        &offer,
                                        trigger.trim(),
                                    )],
                                });
                            }
                            Err(error) => {
                                let _ = events.send(ClientEvent::Error {
                                    message: format!("emoticon non salvata: {error}"),
                                });
                            }
                        }
                    }
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            ClientCommand::UpdateEmoticon { asset_id, trigger } => {
                match parse_asset_id(&asset_id).and_then(|asset_id| {
                    let current = triggers
                        .iter()
                        .find(|item| item.asset_id == asset_id)
                        .cloned()
                        .ok_or_else(|| "emoticon non trovata".to_owned())?;
                    let mut offer = load_emoticon_offer(&args.emotes, &current)
                        .map_err(|error| error.to_string())?;
                    offer.metadata.suggested_triggers = vec![trigger.trim().to_owned()];
                    save_offer(&args.emotes, &offer, triggers)
                        .map_err(|error| error.to_string())?;
                    Ok((offer, trigger.trim().to_owned()))
                }) {
                    Ok((offer, trigger)) => {
                        sync_emoticon(history, &args.emotes, &offer, &trigger);
                        let _ = events.send(ClientEvent::EmoticonCatalog {
                            emoticons: vec![client_emoticon(&args.emotes, &offer, &trigger)],
                        });
                    }
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            ClientCommand::DeleteEmoticon { asset_id } => {
                match parse_asset_id(&asset_id).and_then(|asset_id| {
                    let key = emoticon_sync_key(&args.emotes, &asset_id);
                    delete_emoticon(&args.emotes, asset_id, triggers)
                        .map_err(|error| error.to_string())?;
                    if let Err(error) = history.delete_emoticon(&key) {
                        log::warn!("eliminazione emoticon non sincronizzata: {error}");
                    }
                    Ok(())
                }) {
                    Ok(()) => {
                        let _ = events.send(ClientEvent::EmoticonRemoved { asset_id });
                    }
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_attachment_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        // Un allegato che qui manca si chiede prima a un nostro dispositivo.
        if let Some((id, retry)) = pull::Retry::of(&command) {
            if self.pull_if_missing(id, retry) {
                return Ok(LoopFlow::Continue);
            }
        }
        let Node {
            history,
            local_peer_id,
            swarm,
            contact_devices,
            incoming_nudge_limits,
            notification_mutes,
            sent_numbers,
            pending_offers,
            pending_transfers,
            sessions,
            waiting_offers,
            pending_emoticons,
            avatar_cache,
            image_jobs,
            wanted_avatars,
            avatar_requests,
            attachment_receiver,
            vault_jobs_tx,
            incoming_attachments,
            pending_inbound_offers,
            peer_names,
            known_devices,
            display_name,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match command {
            ClientCommand::ReadAttachment {
                id,
                mime,
                thumbnail,
            } => match parse_asset_id(&id) {
                Ok(id_bytes) => open_attachment(
                    attachment_receiver.vault(),
                    events,
                    id,
                    id_bytes,
                    mime,
                    thumbnail,
                ),
                Err(message) => {
                    let _ = events.send(ClientEvent::Error { message });
                }
            },
            ClientCommand::ExportAttachment { id, path } => {
                match parse_asset_id(&id).and_then(|id_bytes| {
                    attachment_receiver
                        .export(&id_bytes, &path)
                        .map_err(|error| error.to_string())
                }) {
                    Ok(()) => {
                        let _ = events.send(ClientEvent::AttachmentExported {
                            path: path.to_string_lossy().into_owned(),
                        });
                    }
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            ClientCommand::CancelFileTransfers { conversation } => {
                // Solo gli invii della conversazione aperta, e il destinatario
                // lo viene a sapere invece di restare con un file a metà.
                let in_scope = |peer: PeerId, group_id: Option<[u8; 16]>| match conversation
                    .as_deref()
                {
                    None => true,
                    Some(key) => match key.strip_prefix("group:") {
                        Some(group) => group_id.is_some_and(|id| hex_group_id(&id) == group),
                        None => {
                            group_id.is_none() && contact_devices.canonical(peer).to_string() == key
                        }
                    },
                };
                let mut cancelled = Vec::new();
                pending_offers.retain(|_, offer| {
                    let keep = !in_scope(offer.peer, offer.group_id);
                    if !keep {
                        cancelled.push((offer.peer, offer.manifest.attachment_id));
                    }
                    keep
                });
                pending_transfers.retain(|_, transfer| {
                    let keep = !in_scope(transfer.peer, transfer.group_id);
                    if !keep {
                        cancelled.push((transfer.peer, transfer.manifest.attachment_id));
                    }
                    keep
                });
                waiting_offers.retain(|_, offers| {
                    offers.retain(|offer| !in_scope(offer.peer, offer.group_id));
                    !offers.is_empty()
                });
                for (peer, attachment_id) in cancelled {
                    // Avviso senza retry: se non arriva, il destinatario scarta
                    // comunque le parti quando l'offerta scade.
                    send_event(
                        swarm,
                        sessions,
                        contact_devices,
                        peer,
                        local_peer_id,
                        sent_numbers,
                        ChatEvent::AttachmentCancelled(AttachmentCancel { attachment_id }),
                    );
                }
                let _ = events.send(ClientEvent::AttachmentTransfersCancelled);
            }
            ClientCommand::AcceptAttachment { offer_id } => {
                let Some(pending) = pending_inbound_offers.remove(&offer_id) else {
                    let _ = events.send(ClientEvent::Error {
                        message: "offerta file scaduta".into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                let client_event = client_event_from_chat(
                    pending.peer,
                    &pending.event,
                    "in",
                    true,
                    peer_names.get(&pending.peer).map(String::as_str),
                );
                let response = receive_event(
                    pending.peer,
                    &pending.event,
                    &mut Incoming {
                        pending_emoticons,
                        emotes: &args.emotes,
                        avatars: avatar_cache,
                        image_jobs,
                        wanted_avatars,
                        avatar_requests,
                        events,
                        nudge_limits: incoming_nudge_limits,
                        attachments: attachment_receiver,
                        history,
                        notifications: args.notifications,
                        notification_mutes,
                        peer_names,
                        local_peer_id,
                        incoming_attachments,
                        vault_jobs: vault_jobs_tx,
                        own_devices: known_devices,
                        own_name: display_name,
                        contact_aliases: &contact_devices.alias,
                    },
                );
                if !matches!(&response, ProtocolResponse::Rejected(_)) {
                    if let Some(event) = client_event {
                        let _ = events.send(event);
                    }
                }
                swarm
                    .behaviour_mut()
                    .secure_chat
                    .send_response(pending.channel, response)
                    .ok();
            }
            ClientCommand::RejectAttachment { offer_id } => {
                let Some(pending) = pending_inbound_offers.remove(&offer_id) else {
                    return Ok(LoopFlow::Continue);
                };
                swarm
                    .behaviour_mut()
                    .secure_chat
                    .send_response(
                        pending.channel,
                        ProtocolResponse::Rejected("file rifiutato dall'utente".into()),
                    )
                    .ok();
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }
}
