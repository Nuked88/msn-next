//! Dispositivi dello stesso account: sincronizzazione, collegamento, revoca e rotazione della chiave.

use super::*;

impl Node {
    pub(super) fn on_device_sync_tick(&mut self) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            account_key,
            history,
            local_peer_id,
            swarm,
            display_name,
            pending_device_requests,
            online_devices,
            known_devices,
            own_avatar,
            triggers,
            account_state_seeded,
            args,
            ..
        } = self;
        // Account già collegato prima che profilo ed emoticon entrassero nel
        // sync: lo stato di questo dispositivo diventa la versione di
        // partenza, una volta per avvio.
        if !*account_state_seeded && !known_devices.is_empty() {
            *account_state_seeded = true;
            seed_account_state(history, display_name, own_avatar, &args.emotes, triggers);
        }
        let local_peer_id = *local_peer_id;
        let account_key = *account_key;
        let latest_seq = history.latest_sync_seq()?;
        let available = online_devices
            .iter()
            .copied()
            .filter(|peer| {
                history
                    .sync_cursors(&peer.to_string())
                    .map(|(_, sent_seq)| latest_seq > sent_seq)
                    .unwrap_or(true)
            })
            .filter(|peer| {
                !pending_device_requests
                    .values()
                    .any(|pending| match pending {
                        PendingDeviceRequest::Pair {
                            peer: pending_peer, ..
                        }
                        | PendingDeviceRequest::Sync { peer: pending_peer }
                        | PendingDeviceRequest::Relay {
                            peer: pending_peer, ..
                        } => pending_peer == peer,
                        PendingDeviceRequest::Rotate => false,
                    })
            })
            .collect::<Vec<_>>();
        for peer in available {
            let descriptor = local_device_descriptor(
                local_peer_id,
                display_name,
                contact_addresses(swarm, &args.relays, local_peer_id),
            );
            send_device_sync(
                swarm,
                history,
                &account_key,
                pending_device_requests,
                peer,
                descriptor,
            )?;
        }
        Ok(LoopFlow::Continue)
    }

    /// Porta su file, nodo e interfaccia le modifiche allo stato dell'account
    /// arrivate da un altro dispositivo (già accettate dal database).
    pub(super) fn apply_account_changes(&mut self, changes: Vec<SyncOperation>) {
        if changes.is_empty() {
            return;
        }
        let mut profile_changed = false;
        let mut avatar_changed = false;
        let mut emoticons = Vec::<ClientEmoticon>::new();
        let mut removed = Vec::<String>::new();
        let mut mutes_changed = false;
        let mut read_changed = false;
        for change in changes {
            match change {
                SyncOperation::SetProfileName { name, .. } => {
                    let name = name.trim();
                    if !name.is_empty() && name.len() <= 64 && name != self.display_name {
                        self.display_name = name.to_owned();
                        profile_changed = true;
                    }
                }
                SyncOperation::SetProfileAvatar { image, .. } => {
                    let Some(path) = self.args.avatar.clone() else {
                        continue;
                    };
                    let written = match image {
                        Some(bytes) => images::reencode_avatar(&bytes)
                            .and_then(|png| fs::write(&path, png).map_err(Into::into)),
                        None => match fs::remove_file(&path) {
                            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                                Err(error.into())
                            }
                            _ => Ok(()),
                        },
                    };
                    if let Err(error) = written {
                        log::warn!("immagine del profilo sincronizzata non salvata: {error}");
                        continue;
                    }
                    self.own_avatar = load_own_avatar(Some(&path));
                    self.own_avatar_id = self.own_avatar.as_ref().map(|avatar| avatar.avatar_id);
                    if let Err(error) = self.history.note_profile_avatar(self.own_avatar_id) {
                        log::warn!("immagine del profilo non registrata: {error}");
                    }
                    profile_changed = true;
                    avatar_changed = true;
                }
                SyncOperation::UpsertEmoticon {
                    key,
                    trigger,
                    name,
                    image,
                    ..
                } => match apply_synced_emoticon(
                    &self.args.emotes,
                    &mut self.triggers,
                    &key,
                    &trigger,
                    &name,
                    &image,
                ) {
                    Ok(Some(offer)) => {
                        let item = client_emoticon(&self.args.emotes, &offer, trigger.trim());
                        removed.retain(|asset_id| *asset_id != item.asset_id);
                        emoticons.retain(|existing| existing.asset_id != item.asset_id);
                        emoticons.push(item);
                    }
                    Ok(None) => {}
                    Err(error) => log::warn!("emoticon sincronizzata non salvata: {error}"),
                },
                SyncOperation::DeleteEmoticon { key, .. } => {
                    let Some(existing) =
                        find_emoticon_by_key(&self.args.emotes, &self.triggers, &key)
                    else {
                        continue;
                    };
                    match delete_emoticon(&self.args.emotes, existing.asset_id, &mut self.triggers)
                    {
                        Ok(()) => {
                            let asset_id = hex_asset_id(&existing.asset_id);
                            emoticons.retain(|item| item.asset_id != asset_id);
                            removed.push(asset_id);
                        }
                        Err(error) => log::warn!("emoticon sincronizzata non eliminata: {error}"),
                    }
                }
                SyncOperation::SetNotificationMute {
                    conversation,
                    muted,
                    until_ms,
                    ..
                } => {
                    if muted {
                        self.notification_mutes.insert(conversation, until_ms);
                    } else {
                        self.notification_mutes.remove(&conversation);
                    }
                    mutes_changed = true;
                }
                SyncOperation::SetReadMark { .. } => read_changed = true,
                _ => {}
            }
        }
        if profile_changed {
            broadcast(
                &mut self.swarm,
                &mut self.sessions,
                &self.contact_devices,
                &self.peers,
                self.local_peer_id,
                &mut self.sent_numbers,
                ChatEvent::Presence(presence_update(
                    &self.display_name,
                    &self.presence_status,
                    true,
                    &self.account_proof,
                    &self.own_avatar_id,
                )),
            );
            let _ = self.events.send(ClientEvent::OwnProfileChanged {
                display_name: self.display_name.clone(),
                avatar_changed,
            });
        }
        if !emoticons.is_empty() || !removed.is_empty() {
            let _ = self
                .events
                .send(ClientEvent::EmoticonsSynced { emoticons, removed });
        }
        if mutes_changed {
            let _ = self.events.send(ClientEvent::NotificationMutes {
                mutes: self.notification_mutes.clone(),
            });
        }
        if read_changed {
            // Letta su un altro dispositivo: i non letti si aggiornano qui.
            if let Ok(counts) = self.history.unread_counts() {
                let _ = self.events.send(ClientEvent::UnreadCounts { counts });
            }
        }
    }

    pub(super) fn on_device_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<SealedDeviceMessage, SealedDeviceMessage>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        if let request_response::Message::Response {
            request_id,
            response,
        } = &message
        {
            if self.pulls.owns(request_id) {
                return self.on_pull_response(peer, *request_id, response);
            }
        }
        let mut account_changes = Vec::new();
        let flow = self.handle_device_message(peer, message, &mut account_changes);
        // Anche se la gestione si è fermata dopo aver applicato i record:
        // quello che è già nel database va riportato su file e interfaccia.
        self.apply_account_changes(account_changes);
        flow
    }

    pub(super) fn handle_device_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<SealedDeviceMessage, SealedDeviceMessage>,
        account_changes: &mut Vec<SyncOperation>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            revoked_devices,
            account_key,
            history,
            ignored_contacts,
            local_peer_id,
            account_root,
            account_proof,
            announce_account,
            ml_dsa_identity,
            contact_identity,
            own_avatar_id,
            own_avatar,
            swarm,
            display_name,
            peers,
            dialing,
            bootstrap_fallbacks,
            known_contacts,
            contact_devices,
            fallback_planner,
            pending_dht,
            triggers,
            sent_numbers,
            pending_handshakes,
            outbox,
            pending_messages,
            presence_status,
            sessions,
            shared_emoticons,
            peer_names,
            pending_pairings,
            pending_pair_targets,
            pending_device_requests,
            online_devices,
            known_devices,
            attachment_receiver,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                if revoked_devices.contains(&peer)
                    && !pending_pairings.contains_key(&request.key_id)
                {
                    let response = devices::seal(
                        &[0u8; 32],
                        &DeviceResponse::Rejected("dispositivo revocato".into()),
                    )?;
                    swarm
                        .behaviour_mut()
                        .devices
                        .send_response(channel, response)
                        .ok();
                    return Ok(LoopFlow::Continue);
                }
                pending_pairings.retain(|_, pairing| pairing.expires_at_ms >= now_ms());
                // Sigillata con una chiave di account ritirata: il mittente è
                // un nostro dispositivo rimasto indietro e riceve la nuova.
                if request.key_id != devices::key_id(account_key)
                    && !pending_pairings.contains_key(&request.key_id)
                {
                    if let Some(retired) = history.retired_account_key(&request.key_id)? {
                        let reply = match devices::open::<DeviceRequest>(&retired, &request) {
                            Ok(DeviceRequest::Sync { device, .. })
                                if device.peer_id == peer.to_string()
                                    && known_devices.contains_key(&peer) =>
                            {
                                match account_root.clone() {
                                    Some(root) => DeviceResponse::RotationRequired {
                                        rotation: AccountRotation {
                                            account_key: (*account_key).into(),
                                            revoked: revoked_list(history)?,
                                            root,
                                        },
                                    },
                                    None => DeviceResponse::Rejected(
                                        "chiave di account non più valida".into(),
                                    ),
                                }
                            }
                            _ => {
                                DeviceResponse::Rejected("chiave di account non più valida".into())
                            }
                        };
                        let response = devices::seal(&retired, &reply)?;
                        swarm
                            .behaviour_mut()
                            .devices
                            .send_response(channel, response)
                            .ok();
                        return Ok(LoopFlow::Continue);
                    }
                }
                let pairing_key = pending_pairings
                    .get(&request.key_id)
                    .map(|pairing| pairing.secret);
                let selected_key = if request.key_id == devices::key_id(account_key) {
                    Some(*account_key)
                } else {
                    pairing_key
                };
                let response = match selected_key {
                    Some(key) => match devices::open::<DeviceRequest>(&key, &request) {
                        Ok(DeviceRequest::Pair {
                            device, records, ..
                        }) if pairing_key.is_some()
                            && device.peer_id == peer.to_string()
                            && (!records.is_empty()
                                || history
                                    .contacts()?
                                    .iter()
                                    .any(|contact| contact.peer == peer.to_string())) =>
                        {
                            // Un contatto, o un dispositivo che porta chat di
                            // un altro account, non entra: i due account si
                            // mescolerebbero. Il codice resta valido.
                            let reason = if records.is_empty() {
                                PAIRING_WITH_CONTACT
                            } else {
                                PAIRING_WITH_LOCAL_DATA
                            };
                            let _ = events.send(ClientEvent::Error {
                                message: format!(
                                    "collegamento di {} rifiutato: {reason}",
                                    device.name
                                ),
                            });
                            devices::seal(&key, &DeviceResponse::Rejected(reason.into()))?
                        }
                        Ok(DeviceRequest::Pair {
                            device,
                            ml_dsa_public_key,
                            ..
                        }) if pairing_key.is_some() && device.peer_id == peer.to_string() => 'pair: {
                            // Il nuovo dispositivo riceve un certificato
                            // firmato da questo, in coda alla nostra catena.
                            let endorsed = account_root
                                .as_ref()
                                .filter(|root| !root.revoked().contains(&peer.to_string()))
                                .and_then(|root| {
                                    let mut chain = root.chain_for(local_peer_id)?.clone();
                                    chain.push(
                                        root::endorse(
                                            &root.id(),
                                            contact_identity,
                                            ml_dsa_identity,
                                            peer,
                                            &ml_dsa_public_key,
                                            now_ms(),
                                        )
                                        .ok()?,
                                    );
                                    let mut next = root.clone();
                                    next.add_chain(chain);
                                    (next.sanitize() && next.trusts(peer)).then_some(next)
                                });
                            let Some(next_root) = endorsed else {
                                let reason = if account_root.is_none() {
                                    PAIRING_WITHOUT_RECOVERY_CODE
                                } else {
                                    PAIRING_NOT_CERTIFIABLE
                                };
                                let _ = events.send(ClientEvent::Error {
                                    message: format!(
                                        "collegamento di {} rifiutato: {reason}",
                                        device.name
                                    ),
                                });
                                break 'pair devices::seal(
                                    &key,
                                    &DeviceResponse::Rejected(reason.into()),
                                )?;
                            };
                            history.save_account_root(&next_root)?;
                            *account_root = Some(next_root.clone());
                            let entry = device_entry(&device, now_ms());
                            history.readmit_device(&peer.to_string())?;
                            revoked_devices.remove(&peer);
                            history.save_device(&entry)?;
                            known_devices.insert(peer, entry);
                            peers.remove(&peer);
                            sessions.remove(&peer);
                            known_contacts.remove(&peer);
                            peer_names.remove(&peer);
                            if history
                                .contacts()?
                                .iter()
                                .any(|contact| contact.peer == peer.to_string())
                            {
                                history.delete_contact(&peer.to_string())?;
                            }
                            online_devices.insert(peer);
                            pending_pairings.remove(&request.key_id);
                            let mut linked = known_devices
                                .values()
                                .map(device_descriptor)
                                .collect::<Vec<_>>();
                            linked.push(local_device_descriptor(
                                local_peer_id,
                                display_name,
                                contact_addresses(swarm, &args.relays, local_peer_id),
                            ));
                            // Il nuovo dispositivo deve ricevere anche nome,
                            // immagine ed emoticon, non solo chat e contatti.
                            seed_account_state(
                                history,
                                display_name,
                                own_avatar,
                                &args.emotes,
                                triggers,
                            );
                            let outgoing =
                                history.sync_records_since(0, devices::MAX_SYNC_RECORDS)?;
                            let payload = DeviceResponse::Paired {
                                account_key: (*account_key).into(),
                                root: next_root,
                                devices: linked,
                                records: outgoing,
                                latest_seq: history.latest_sync_seq()?,
                                accepted_through: 0,
                            };
                            refresh_synced_state(
                                history,
                                known_contacts,
                                ignored_contacts,
                                peer_names,
                                contact_devices,
                                peers,
                                sessions,
                                events,
                            )?;
                            send_group_chats(&history.group_chats()?, events);
                            send_devices(known_devices, online_devices, events);
                            connect_synced_peers(
                                history,
                                known_devices,
                                local_peer_id,
                                &mut SyncConnections {
                                    swarm,
                                    online_contacts: peers,
                                    online_devices,
                                    dialing,
                                    bootstrap_fallbacks,
                                    fallback_planner,
                                    pending_dht,
                                },
                            )?;
                            let _ = events.send(ClientEvent::DeviceSynchronized {
                                peer_id: peer.to_string(),
                                applied: 0,
                                paired: true,
                            });
                            // Ri-annuncia la presence firmata ai contatti
                            // raggiungibili: è così che imparano il legame
                            // fra la persona e il suo account.
                            for contact_peer in peers.iter().copied().collect::<Vec<_>>() {
                                send_event(
                                    swarm,
                                    sessions,
                                    contact_devices,
                                    contact_peer,
                                    local_peer_id,
                                    sent_numbers,
                                    ChatEvent::Presence(presence_update(
                                        display_name,
                                        presence_status,
                                        true,
                                        account_proof,
                                        own_avatar_id,
                                    )),
                                );
                            }
                            devices::seal(&key, &payload)?
                        }
                        Ok(DeviceRequest::Sync {
                            device,
                            after_seq,
                            records,
                            root_stamp,
                        }) if pairing_key.is_none() && device.peer_id == peer.to_string() => {
                            let mut applied = history.apply_sync_records(&records)?;
                            account_changes.append(&mut applied.account_changes);
                            let entry = device_entry(&device, now_ms());
                            history.save_device(&entry)?;
                            known_devices.insert(peer, entry);
                            online_devices.insert(peer);
                            let outgoing =
                                history.sync_records_since(after_seq, devices::MAX_SYNC_RECORDS)?;
                            let payload = DeviceResponse::Synced {
                                root: account_root
                                    .as_ref()
                                    .filter(|root| root.stamp() != root_stamp)
                                    .cloned(),
                                records: outgoing,
                                latest_seq: history.latest_sync_seq()?,
                                accepted_through: records.last().map_or(0, |record| record.seq),
                            };
                            refresh_synced_state(
                                history,
                                known_contacts,
                                ignored_contacts,
                                peer_names,
                                contact_devices,
                                peers,
                                sessions,
                                events,
                            )?;
                            send_group_chats(&history.group_chats()?, events);
                            send_devices(known_devices, online_devices, events);
                            connect_synced_peers(
                                history,
                                known_devices,
                                local_peer_id,
                                &mut SyncConnections {
                                    swarm,
                                    online_contacts: peers,
                                    online_devices,
                                    dialing,
                                    bootstrap_fallbacks,
                                    fallback_planner,
                                    pending_dht,
                                },
                            )?;
                            let _ = events.send(ClientEvent::DeviceSynchronized {
                                peer_id: peer.to_string(),
                                applied: applied.applied,
                                paired: false,
                            });
                            devices::seal(&key, &payload)?
                        }
                        Ok(DeviceRequest::RelayText {
                            target,
                            id,
                            text,
                            emoticons,
                            offers,
                        }) if pairing_key.is_none() && known_devices.contains_key(&peer) => {
                            // Un dispositivo collegato ci chiede di consegnare un
                            // messaggio a un suo contatto che non riesce a raggiungere.
                            // Consegniamo solo verso contatti noti (mai sconosciuti).
                            let parsed = target.parse::<PeerId>().ok();
                            log::info!(
                                        "relay: RelayText da {peer} per {target}; known_contact={}, session={}",
                                        parsed.map(|p| known_contacts.contains(&p)).unwrap_or(false),
                                        parsed.map(|p| sessions.contains_key(&p)).unwrap_or(false)
                                    );
                            // Le emoticon arrivano dal dispositivo mittente insieme
                            // al testo: le sue emoticon personalizzate qui potrebbero
                            // non esistere. Un mittente vecchio non le manda, e si
                            // usano i trigger locali come prima.
                            let emoticons = if emoticons.is_empty() {
                                resolve_emoticons(&text, triggers).unwrap_or_default()
                            } else {
                                emoticons
                            };
                            let message = TextMessage {
                                text: text.clone(),
                                emoticons,
                                id,
                                timestamp_ms: now_ms(),
                                reply_to: None,
                                edited_at_ms: 0,
                            };
                            let delivered = match parsed {
                                Some(target_peer)
                                    if known_contacts.contains(&target_peer)
                                        && validate_text_message(&message).is_ok() =>
                                {
                                    for offer in offers {
                                        let asset_id = offer.metadata.asset_id;
                                        if message
                                            .emoticons
                                            .iter()
                                            .any(|span| span.asset_id == asset_id)
                                            && shared_emoticons.insert((target_peer, asset_id))
                                        {
                                            deliver_event(
                                                swarm,
                                                sessions,
                                                contact_devices,
                                                sent_numbers,
                                                pending_messages,
                                                outbox,
                                                pending_handshakes,
                                                local_peer_id,
                                                target_peer,
                                                ChatEvent::EmoticonOffer(offer),
                                            );
                                        }
                                    }
                                    for offer in new_emoticon_offers(
                                        &message.emoticons,
                                        target_peer,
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
                                            target_peer,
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
                                        target_peer,
                                        ChatEvent::Text(message.clone()),
                                    );
                                    record_text(history, &target_peer, "out", &message);
                                    let _ = events.send(ClientEvent::Message {
                                        message: ClientMessage {
                                            peer_id: target_peer.to_string(),
                                            direction: "out".into(),
                                            kind: "text".into(),
                                            body: text,
                                            timestamp_ms: now_ms(),
                                            emoticons: client_emoticon_spans(&message),
                                            attachment_id: None,
                                            attachment_mime: None,
                                            event_id: Some(hex_group_id(&id)),
                                            relayed: false,
                                            pending: false,
                                            extras: ClientExtras::default(),
                                        },
                                    });
                                    true
                                }
                                _ => false,
                            };
                            log::info!("relay: consegna a {target} delivered={delivered}");
                            devices::seal(&key, &DeviceResponse::RelayResult { id, delivered })?
                        }
                        Ok(DeviceRequest::FetchAttachment { id, index })
                            if pairing_key.is_none() && known_devices.contains_key(&peer) =>
                        {
                            devices::seal(
                                &key,
                                &pull::serve(&attachment_receiver.vault(), id, index),
                            )?
                        }
                        Ok(DeviceRequest::RotateAccount { rotation })
                            if pairing_key.is_none() && known_devices.contains_key(&peer) =>
                        {
                            let response = devices::seal(&key, &DeviceResponse::RotationPending)?;
                            swarm
                                .behaviour_mut()
                                .devices
                                .send_response(channel, response)
                                .ok();
                            self.apply_account_rotation(peer, rotation)?;
                            return Ok(LoopFlow::Continue);
                        }
                        _ => devices::seal(
                            &key,
                            &DeviceResponse::Rejected("richiesta dispositivo non valida".into()),
                        )?,
                    },
                    None => devices::seal(
                        &[0u8; 32],
                        &DeviceResponse::Rejected("codice non riconosciuto".into()),
                    )?,
                };
                swarm
                    .behaviour_mut()
                    .devices
                    .send_response(channel, response)
                    .ok();
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                let Some(pending) = pending_device_requests.remove(&request_id) else {
                    return Ok(LoopFlow::Continue);
                };
                // Il messaggio è già mostrato e verrà sincronizzato dal
                // dispositivo che l'ha inoltrato. Se invece il dispositivo non
                // ha potuto consegnarlo torna nella coda diretta: parte appena
                // abbiamo una sessione col contatto.
                if let PendingDeviceRequest::Relay {
                    peer: relay_peer,
                    target,
                    message,
                } = pending
                {
                    let delivered = relay_peer == peer
                        && match devices::open::<DeviceResponse>(account_key, &response) {
                            Ok(DeviceResponse::RelayResult { delivered, .. }) => delivered,
                            other => {
                                log::warn!("relay: risposta inattesa da {peer}: {other:?}");
                                false
                            }
                        };
                    log::info!("relay: risposta da {peer} delivered={delivered}");
                    if !delivered {
                        for offer in new_emoticon_offers(
                            &message.emoticons,
                            target,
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
                                target,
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
                            target,
                            ChatEvent::Text(message),
                        );
                    }
                    return Ok(LoopFlow::Continue);
                }
                let (expected_peer, key, pairing) = match pending {
                    PendingDeviceRequest::Pair { peer, key } => (peer, key, true),
                    PendingDeviceRequest::Sync { peer } => (peer, *account_key, false),
                    PendingDeviceRequest::Relay { .. } | PendingDeviceRequest::Rotate => {
                        return Ok(LoopFlow::Continue)
                    }
                };
                if expected_peer != peer {
                    return Ok(LoopFlow::Continue);
                }
                match devices::open::<DeviceResponse>(&key, &response) {
                    Ok(DeviceResponse::Paired {
                        account_key: linked_key,
                        root: mut linked_root,
                        devices: linked,
                        records,
                        latest_seq,
                        accepted_through,
                    }) if pairing => {
                        if !linked_root.sanitize() || !linked_root.trusts(local_peer_id) {
                            pending_pair_targets.remove(&peer);
                            let _ = events.send(ClientEvent::Error {
                                message: "collegamento non riuscito: il certificato ricevuto \
                                          non è valido"
                                    .into(),
                            });
                            return Ok(LoopFlow::Continue);
                        }
                        if let Some(store) = &args.account_key_store {
                            store(linked_key.0).map_err(|error| {
                                format!("account collegato ma non salvabile: {error}")
                            })?;
                        }
                        *account_key = linked_key.0;
                        history.readmit_device(&peer.to_string())?;
                        revoked_devices.remove(&peer);
                        // Adottato l'account del dispositivo che ci ha
                        // collegati: da ora le presence portano il nostro
                        // certificato, così i suoi contatti ci riconoscono
                        // senza approvarci di nuovo.
                        history.save_account_root(&linked_root)?;
                        *account_root = Some(linked_root);
                        *account_proof = own_account_proof(account_root, local_peer_id);
                        *announce_account = true;
                        pending_pair_targets.remove(&peer);
                        if history
                            .contacts()?
                            .iter()
                            .any(|contact| contact.peer == local_peer_id.to_string())
                        {
                            history.delete_contact(&local_peer_id.to_string())?;
                        }
                        for device in linked {
                            if device.peer_id == local_peer_id.to_string() {
                                continue;
                            }
                            if let Ok(device_peer) = device.peer_id.parse::<PeerId>() {
                                let entry = device_entry(&device, now_ms());
                                history.save_device(&entry)?;
                                known_devices.insert(device_peer, entry);
                                peers.remove(&device_peer);
                                sessions.remove(&device_peer);
                                known_contacts.remove(&device_peer);
                                peer_names.remove(&device_peer);
                                if history
                                    .contacts()?
                                    .iter()
                                    .any(|contact| contact.peer == device_peer.to_string())
                                {
                                    history.delete_contact(&device_peer.to_string())?;
                                }
                            }
                        }
                        online_devices.insert(peer);
                        let mut applied = history.apply_sync_records(&records)?;
                        account_changes.append(&mut applied.account_changes);
                        let received_through = records.last().map_or(0, |record| record.seq);
                        history.update_sync_cursors(
                            &peer.to_string(),
                            received_through,
                            accepted_through,
                        )?;
                        refresh_synced_state(
                            history,
                            known_contacts,
                            ignored_contacts,
                            peer_names,
                            contact_devices,
                            peers,
                            sessions,
                            events,
                        )?;
                        send_group_chats(&history.group_chats()?, events);
                        send_devices(known_devices, online_devices, events);
                        connect_synced_peers(
                            history,
                            known_devices,
                            local_peer_id,
                            &mut SyncConnections {
                                swarm,
                                online_contacts: peers,
                                online_devices,
                                dialing,
                                bootstrap_fallbacks,
                                fallback_planner,
                                pending_dht,
                            },
                        )?;
                        let _ = events.send(ClientEvent::DeviceSynchronized {
                            peer_id: peer.to_string(),
                            applied: applied.applied,
                            paired: true,
                        });
                        // Ri-annuncia la presence firmata ai contatti
                        // raggiungibili: è così che imparano il legame
                        // fra la persona e il suo account.
                        for contact_peer in peers.iter().copied().collect::<Vec<_>>() {
                            send_event(
                                swarm,
                                sessions,
                                contact_devices,
                                contact_peer,
                                local_peer_id,
                                sent_numbers,
                                ChatEvent::Presence(presence_update(
                                    display_name,
                                    presence_status,
                                    true,
                                    account_proof,
                                    own_avatar_id,
                                )),
                            );
                        }
                        if sync_unfinished(history, peer, &records, latest_seq)? {
                            let descriptor = local_device_descriptor(
                                local_peer_id,
                                display_name,
                                contact_addresses(swarm, &args.relays, local_peer_id),
                            );
                            send_device_sync(
                                swarm,
                                history,
                                account_key,
                                pending_device_requests,
                                peer,
                                descriptor,
                            )?;
                        }
                    }
                    Ok(DeviceResponse::Synced {
                        root: synced_root,
                        records,
                        latest_seq,
                        accepted_through,
                    }) if !pairing => {
                        if let (Some(root), Some(other)) = (account_root.as_mut(), synced_root) {
                            if root.merge(other) {
                                history.save_account_root(root)?;
                                *account_proof = own_account_proof(account_root, local_peer_id);
                                *announce_account = true;
                            }
                        }
                        let mut applied = history.apply_sync_records(&records)?;
                        account_changes.append(&mut applied.account_changes);
                        let received_through = records.last().map_or_else(
                            || {
                                history
                                    .sync_cursors(&peer.to_string())
                                    .map(|cursor| cursor.0)
                                    .unwrap_or_default()
                            },
                            |record| record.seq,
                        );
                        history.update_sync_cursors(
                            &peer.to_string(),
                            received_through,
                            accepted_through,
                        )?;
                        refresh_synced_state(
                            history,
                            known_contacts,
                            ignored_contacts,
                            peer_names,
                            contact_devices,
                            peers,
                            sessions,
                            events,
                        )?;
                        send_group_chats(&history.group_chats()?, events);
                        connect_synced_peers(
                            history,
                            known_devices,
                            local_peer_id,
                            &mut SyncConnections {
                                swarm,
                                online_contacts: peers,
                                online_devices,
                                dialing,
                                bootstrap_fallbacks,
                                fallback_planner,
                                pending_dht,
                            },
                        )?;
                        let _ = events.send(ClientEvent::DeviceSynchronized {
                            peer_id: peer.to_string(),
                            applied: applied.applied,
                            paired: false,
                        });
                        if sync_unfinished(history, peer, &records, latest_seq)? {
                            let descriptor = local_device_descriptor(
                                local_peer_id,
                                display_name,
                                contact_addresses(swarm, &args.relays, local_peer_id),
                            );
                            send_device_sync(
                                swarm,
                                history,
                                account_key,
                                pending_device_requests,
                                peer,
                                descriptor,
                            )?;
                        }
                    }
                    Ok(DeviceResponse::RotationRequired { rotation }) if !pairing => {
                        self.apply_account_rotation(peer, rotation)?;
                    }
                    Ok(DeviceResponse::Rejected(message)) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                    // Un dispositivo che non ha ancora adottato la nostra
                    // nuova chiave non sa rispondere al sync periodico: non è
                    // un errore da mostrare ogni pochi secondi.
                    Err(_) if !pairing => {
                        log::warn!("risposta di sync da {peer} non leggibile");
                    }
                    _ => {
                        let _ = events.send(ClientEvent::Error {
                            message: "risposta dispositivo non valida".into(),
                        });
                    }
                }
            }
        }
        Ok(LoopFlow::Continue)
    }

    /// Revoca chiesta dall'utente su questo dispositivo: la firma la chiave
    /// principale, ricavata sul momento dal codice di recupero.
    pub(super) fn revoke_device(
        &mut self,
        peer: PeerId,
        code: &str,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        if !self.known_devices.contains_key(&peer) {
            return Err("dispositivo non collegato".into());
        }
        let Some(mut account) = self.account_root.clone() else {
            return Err("questo account non ha ancora un codice di recupero".into());
        };
        let root = RootIdentity::from_code(code).map_err(|_| "codice di recupero non valido")?;
        if root.id() != account.id() {
            return Err("il codice di recupero non è di questo account".into());
        }
        let now = now_ms();
        let target = peer.to_string();
        // Chi era stato collegato dal dispositivo revocato perderebbe la
        // propria catena: riceve un certificato diretto.
        let stranded = account
            .chains
            .iter()
            .filter_map(|chain| {
                let last = chain.last()?;
                let device = last.device.parse::<PeerId>().ok()?;
                (device != peer
                    && (device == self.local_peer_id || self.known_devices.contains_key(&device))
                    && chain.iter().any(|cert| cert.device == target))
                .then(|| (device, last.ml_dsa_public_key.clone()))
            })
            .collect::<Vec<_>>();
        let mut revoked = account.revocations.revoked.clone();
        revoked.push(target);
        account.revocations = root.revocations(
            account.revocations.version.saturating_add(1).max(now),
            revoked,
            account.revocations.not_before_ms,
        )?;
        for (device, ml_dsa_public_key) in stranded {
            account.add_chain(vec![root.certify(device, &ml_dsa_public_key, now)?]);
        }
        drop(root);
        if !account.sanitize() || !account.trusts(self.local_peer_id) {
            return Err("revoca non riuscita: questo dispositivo non è certificato".into());
        }
        self.set_account_root(account)?;
        self.rotate_account(&[peer])?;
        Ok(LoopFlow::Continue)
    }

    /// Crea la chiave principale dell'account. Il codice da cui deriva esce
    /// una volta sola, nell'evento, e non viene salvato.
    pub(super) fn create_recovery_code(&mut self) -> Result<LoopFlow, Box<dyn Error>> {
        if self.account_root.is_some() {
            return Err("questo account ha già un codice di recupero".into());
        }
        let code = root::generate_code();
        let root = RootIdentity::from_code(&code)?;
        let now = now_ms();
        let (classic_public_key, ml_dsa_public_key) = root.public_keys();
        let account = AccountRoot {
            classic_public_key,
            ml_dsa_public_key,
            revocations: root.revocations(now, Vec::new(), 0)?,
            chains: vec![vec![root.certify(
                self.local_peer_id,
                self.ml_dsa_identity.public_key(),
                now,
            )?]],
        };
        drop(root);
        self.set_account_root(account)?;
        let _ = self.events.send(ClientEvent::RecoveryCodeCreated {
            code: code.to_string(),
        });
        Ok(LoopFlow::Continue)
    }

    /// Riprende l'account con il codice di recupero: questo dispositivo
    /// diventa l'unico valido e ogni certificato precedente decade.
    pub(super) fn recover_account(&mut self, code: &str) -> Result<LoopFlow, Box<dyn Error>> {
        let root = RootIdentity::from_code(code).map_err(|_| "codice di recupero non valido")?;
        if self
            .account_root
            .as_ref()
            .is_some_and(|account| account.id() != root.id())
        {
            return Err("il codice di recupero non è di questo account".into());
        }
        let now = now_ms();
        let (version, revoked) = self
            .account_root
            .as_ref()
            .map_or((now, Vec::new()), |known| {
                (
                    known.revocations.version.saturating_add(1).max(now),
                    known.revocations.revoked.clone(),
                )
            });
        let (classic_public_key, ml_dsa_public_key) = root.public_keys();
        let account = AccountRoot {
            classic_public_key,
            ml_dsa_public_key,
            revocations: root.revocations(version, revoked, now)?,
            chains: vec![vec![root.certify(
                self.local_peer_id,
                self.ml_dsa_identity.public_key(),
                now,
            )?]],
        };
        drop(root);
        let others = self
            .known_devices
            .iter()
            .map(|(peer, device)| (*peer, device.name.clone()))
            .collect::<Vec<_>>();
        self.set_account_root(account)?;
        if !others.is_empty() {
            self.exclude_devices(&others)?;
            self.adopt_account_key(generate_secret())?;
        }
        Ok(LoopFlow::Continue)
    }

    /// Salva il nuovo stato dell'account e lo fa arrivare ai contatti.
    pub(super) fn set_account_root(&mut self, account: AccountRoot) -> Result<(), Box<dyn Error>> {
        self.history.save_account_root(&account)?;
        self.account_root = Some(account);
        self.account_proof = own_account_proof(&self.account_root, self.local_peer_id);
        self.announce_account = true;
        self.send_account_security();
        Ok(())
    }

    pub(super) fn send_account_security(&self) {
        let _ = self.events.send(ClientEvent::AccountSecurity {
            has_recovery_code: self.account_root.is_some(),
            certified: self.account_proof.is_some(),
        });
    }

    /// Esclude `revoked`, adotta una chiave di sincronizzazione nuova e la
    /// passa agli altri dispositivi collegati raggiungibili. Quelli offline
    /// la ricevono al primo sync, che arriva sigillato con la chiave ritirata.
    pub(super) fn rotate_account(&mut self, revoked: &[PeerId]) -> Result<(), Box<dyn Error>> {
        let Some(root) = self.account_root.clone() else {
            return Err("questo account non ha ancora un codice di recupero".into());
        };
        let previous = self.account_key;
        let revoked = revoked
            .iter()
            .map(|peer| {
                let name = self
                    .known_devices
                    .get(peer)
                    .map_or_else(|| peer.to_string(), |device| device.name.clone());
                (*peer, name)
            })
            .collect::<Vec<_>>();
        self.exclude_devices(&revoked)?;
        self.adopt_account_key(generate_secret())?;
        let rotation = AccountRotation {
            account_key: self.account_key.into(),
            revoked: revoked_list(&self.history)?,
            root,
        };
        let online = self
            .known_devices
            .keys()
            .filter(|device| self.online_devices.contains(device))
            .copied()
            .collect::<Vec<_>>();
        for device in online {
            let sealed = devices::seal(
                &previous,
                &DeviceRequest::RotateAccount {
                    rotation: rotation.clone(),
                },
            )?;
            let request_id = self
                .swarm
                .behaviour_mut()
                .devices
                .send_request(&device, sealed);
            self.pending_device_requests
                .insert(request_id, PendingDeviceRequest::Rotate);
        }
        Ok(())
    }

    /// Rotazione arrivata da `from`. Si applica da sola, senza chiedere
    /// all'utente, ma solo se le revoche sono firmate dalla chiave principale
    /// del nostro account e `from` è ancora un dispositivo valido: chi è
    /// stato revocato conosce la vecchia chiave di sincronizzazione ma non
    /// può far adottare una chiave sua.
    pub(super) fn apply_account_rotation(
        &mut self,
        from: PeerId,
        rotation: AccountRotation,
    ) -> Result<(), Box<dyn Error>> {
        if rotation.account_key.0 == self.account_key {
            return Ok(());
        }
        let Some(mut account) = self.account_root.clone() else {
            return Ok(());
        };
        let mut incoming = rotation.root;
        if incoming.id() != account.id()
            || !incoming.sanitize()
            || !incoming.trusts(from)
            || incoming.revocations.version < account.revocations.version
        {
            log::warn!("rotazione di account non valida da {from}: ignorata");
            return Ok(());
        }
        account.merge(incoming);
        if !account.trusts(self.local_peer_id) {
            log::warn!("{from} segnala che questo dispositivo è stato revocato");
            let _ = self.events.send(ClientEvent::AccountSecurity {
                has_recovery_code: true,
                certified: false,
            });
            return Ok(());
        }
        let named = account.revoked();
        let revoked = self
            .known_devices
            .iter()
            .filter(|(peer, _)| named.contains(&peer.to_string()))
            .map(|(peer, device)| (*peer, device.name.clone()))
            .collect::<Vec<_>>();
        self.exclude_devices(&revoked)?;
        self.set_account_root(account)?;
        self.adopt_account_key(rotation.account_key.0)?;
        if self.known_devices.contains_key(&from) {
            let descriptor = local_device_descriptor(
                self.local_peer_id,
                &self.display_name,
                contact_addresses(&self.swarm, &self.args.relays, self.local_peer_id),
            );
            send_device_sync(
                &mut self.swarm,
                &self.history,
                &self.account_key,
                &mut self.pending_device_requests,
                from,
                descriptor,
            )?;
        }
        Ok(())
    }

    /// Riannuncia la presence (con la prova di account) ai contatti connessi.
    pub(super) fn announce_presence(&mut self) {
        for contact in self.peers.iter().copied().collect::<Vec<_>>() {
            send_event(
                &mut self.swarm,
                &mut self.sessions,
                &self.contact_devices,
                contact,
                self.local_peer_id,
                &mut self.sent_numbers,
                ChatEvent::Presence(presence_update(
                    &self.display_name,
                    &self.presence_status,
                    true,
                    &self.account_proof,
                    &self.own_avatar_id,
                )),
            );
        }
    }

    pub(super) fn exclude_devices(
        &mut self,
        revoked: &[(PeerId, String)],
    ) -> Result<(), Box<dyn Error>> {
        for (peer, name) in revoked {
            self.history.revoke_device(&peer.to_string(), name)?;
            self.known_devices.remove(peer);
            self.online_devices.remove(peer);
            self.revoked_devices.insert(*peer);
            let _ = self.swarm.disconnect_peer_id(*peer);
            let _ = self.events.send(ClientEvent::DeviceRevoked {
                peer_id: peer.to_string(),
            });
        }
        send_devices(&self.known_devices, &self.online_devices, &self.events);
        Ok(())
    }

    /// Passa a una nuova chiave di account: la vecchia resta solo per
    /// riconoscere i dispositivi che non l'hanno ancora cambiata.
    pub(super) fn adopt_account_key(
        &mut self,
        account_key: [u8; 32],
    ) -> Result<(), Box<dyn Error>> {
        let store = self
            .args
            .account_key_store
            .as_ref()
            .ok_or("la chiave di account non si può salvare su questo client")?;
        store(account_key)
            .map_err(|error| format!("nuova chiave di account non salvata: {error}"))?;
        self.history
            .retire_account_key(&devices::key_id(&self.account_key), &self.account_key)?;
        self.account_key = account_key;
        Ok(())
    }
}
