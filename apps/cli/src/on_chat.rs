//! Messaggi in arrivo dai contatti: presence in chiaro, canale cifrato, handshake.

use super::*;

impl Node {
    pub(super) fn on_chat_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<Envelope, ProtocolResponse>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            ignored_contacts,
            local_peer_id,
            account_proof,
            own_avatar_id,
            swarm,
            display_name,
            peers,
            pending_contact_requests,
            pending_accounts,
            known_contacts,
            contact_devices,
            infrastructure_peers,
            incoming_nudge_limits,
            notification_mutes,
            sent_numbers,
            pending_handshakes,
            presence_status,
            sessions,
            pending_emoticons,
            avatar_cache,
            image_jobs,
            wanted_avatars,
            avatar_requests,
            attachment_receiver,
            vault_jobs_tx,
            incoming_attachments,
            peer_names,
            known_devices,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                // Riconosci il mittente PRIMA di decidere se è uno
                // sconosciuto: un dispositivo che dimostra di appartenere
                // all'account di un contatto già approvato non lo è.
                let mut source_account = None;
                if let ChatEvent::Presence(presence) = &request.event {
                    let source = recognize_presence(
                        contact_devices,
                        known_contacts,
                        &history.contacts()?,
                        peer,
                        presence,
                    );
                    source_account = source.account.clone();
                    apply_presence_source(
                        &source,
                        peer,
                        &mut PresenceBinding {
                            history,
                            events,
                            known_contacts,
                            ignored_contacts,
                            peer_names,
                            pending_contact_requests,
                        },
                    )?;
                }
                // Cronologia e UI seguono sempre il contatto, non il
                // singolo dispositivo che ha aperto la connessione.
                let contact = contact_devices.canonical(peer);
                let validation =
                    if ignored_contacts.contains(&peer) || ignored_contacts.contains(&contact) {
                        Err("contatto rimosso")
                    } else if matches!(&request.event, ChatEvent::Presence(_)) {
                        validate_envelope(peer, local_peer_id, &request)
                    } else {
                        Err("usa il protocollo chat cifrato")
                    };
                let is_known_peer = known_contacts.contains(&peer)
                    || known_devices.contains_key(&peer)
                    || infrastructure_peers.contains(&peer);
                let (response, valid) = match validation {
                    // Uno sconosciuto può solo presentarsi: la sua presence
                    // diventa al più una richiesta di contatto (con tetto),
                    // senza toccare nomi, avatar o altro stato dei contatti.
                    Ok(()) if !is_known_peer => (ProtocolResponse::Ack, true),
                    Ok(()) => (
                        receive_event(
                            contact,
                            &request.event,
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
                        ),
                        true,
                    ),
                    Err(error) => (ProtocolResponse::Rejected(error.into()), false),
                };
                swarm
                    .behaviour_mut()
                    .chat
                    .send_response(channel, response)
                    .ok();
                if valid {
                    if !is_known_peer {
                        // Presence non sollecitata da uno sconosciuto: niente
                        // auto-aggiunta. Chiedi conferma all'utente una volta.
                        if let ChatEvent::Presence(presence) = &request.event {
                            // Tetto alle richieste in attesa: uno spam di
                            // peer nuovi non riempie memoria e UI.
                            // Coda piena: esce una richiesta già in attesa
                            // invece di rifiutare le nuove. Prima bastavano
                            // 20 peer finti per nascondere quelle vere finché
                            // l'utente non le respingeva; chi è uscito rientra
                            // alla sua prossima presence.
                            let accepting = !ignored_contacts.contains(&peer);
                            if accepting
                                && !pending_contact_requests.contains_key(&peer)
                                && pending_contact_requests.len() >= MAX_PENDING_CONTACT_REQUESTS
                            {
                                if let Some(evicted) =
                                    pending_contact_requests.keys().next().copied()
                                {
                                    pending_contact_requests.remove(&evicted);
                                    pending_accounts.remove(&evicted);
                                    peer_names.remove(&evicted);
                                    let _ = events.send(ClientEvent::ContactRemoved {
                                        peer_id: evicted.to_string(),
                                        reason: "withdrawn".into(),
                                    });
                                }
                            }
                            if accepting {
                                if let Some(account) = &source_account {
                                    pending_accounts.insert(peer, account.clone());
                                }
                            }
                            if accepting
                                && pending_contact_requests
                                    .insert(peer, presence.display_name.clone())
                                    .is_none()
                            {
                                peer_names.insert(peer, presence.display_name.clone());
                                let _ = events.send(ClientEvent::ContactRequest {
                                    peer_id: peer.to_string(),
                                    name: presence.display_name.clone(),
                                    fingerprint: peer_fingerprint(peer),
                                    via_invite: false,
                                });
                            }
                        }
                    } else {
                        if let ChatEvent::Presence(presence) = &request.event {
                            // Un nostro dispositivo collegato non è un
                            // contatto: non deve finire in rubrica.
                            if !known_devices.contains_key(&peer) {
                                history.ensure_contact(
                                    &contact.to_string(),
                                    &presence.display_name,
                                    now_ms(),
                                )?;
                            }
                        }
                        if let Some(event) = client_event_from_chat(
                            contact,
                            &request.event,
                            "in",
                            contact_devices.secure(contact, sessions),
                            peer_names.get(&contact).map(String::as_str),
                        ) {
                            let _ = events.send(event);
                        }
                        emit_contact_status(events, contact, &request.event);
                        if should_classify_application_peer(
                            true,
                            infrastructure_peers.contains(&peer),
                            peers.contains(&peer),
                        ) {
                            known_contacts.insert(peer);
                            peers.insert(peer);
                            log::info!("connesso: {peer}");
                            send_event(
                                swarm,
                                sessions,
                                contact_devices,
                                peer,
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
                        if event_authorizes_handshake(&request.event) {
                            // Una presence IN CHIARO da un contatto con cui
                            // crediamo di avere una sessione significa che
                            // l'altro lato l'ha persa (un restart, altrimenti
                            // userebbe il canale cifrato). La nostra è stale:
                            // la scartiamo così l'handshake riparte pulito
                            // (l'iniziatore reinvia l'hello; il responder
                            // accetta e sostituisce la sessione). Auto-heal
                            // del caso "connesso ma bloccato su preparazione".
                            if known_contacts.contains(&peer)
                                && !pending_handshakes.just_installed(peer)
                                && sessions.remove(&peer).is_some()
                            {
                                log::info!(
                                    "sessione stale scartata per {peer}: presence in chiaro"
                                );
                            }
                            maybe_start_hybrid_handshake(
                                swarm,
                                pending_handshakes,
                                sessions,
                                local_peer_id,
                                peer,
                            );
                        }
                    }
                }
            }
            request_response::Message::Response { .. } => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_secure_chat_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<RatchetMessage, ProtocolResponse>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            recent_events,
            ignored_contacts,
            local_peer_id,
            account_proof,
            own_avatar_id,
            swarm,
            display_name,
            pending_contact_requests,
            known_contacts,
            contact_devices,
            incoming_nudge_limits,
            notification_mutes,
            sent_numbers,
            pending_offers,
            pending_transfers,
            pending_handshakes,
            outbox,
            pending_messages,
            #[cfg(test)]
            withhold_acks,
            #[cfg(test)]
            held_responses,
            auto_accept_extensions,
            presence_status,
            sessions,
            decrypt_failures,
            shared_emoticons,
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
            inbound_offer_counter,
            peer_names,
            known_devices,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                // Il canale è per dispositivo, la conversazione è per
                // contatto: cronologia e UI seguono il contatto.
                let contact = contact_devices.canonical(peer);
                let envelope =
                    if ignored_contacts.contains(&peer) || ignored_contacts.contains(&contact) {
                        Err("contatto rimosso")
                    } else {
                        pending_handshakes.decrypt(sessions, peer, local_peer_id, &request)
                    };
                match &envelope {
                    Ok(_) => {
                        decrypt_failures.remove(&peer);
                    }
                    Err(reason) if *reason == REJECT_UNDECRYPTABLE => {
                        let failures = decrypt_failures.entry(peer).or_insert(0);
                        *failures += 1;
                        if *failures >= MAX_DECRYPT_FAILURES {
                            decrypt_failures.remove(&peer);
                            log::warn!("sessione con {peer} non decifrabile: nuovo handshake");
                            sessions.remove(&peer);
                            if should_initiate(local_peer_id, peer) {
                                maybe_start_hybrid_handshake(
                                    swarm,
                                    pending_handshakes,
                                    sessions,
                                    local_peer_id,
                                    peer,
                                );
                            } else {
                                // Senza sessione la presence parte in chiaro:
                                // per l'iniziatore è il segnale di rifare
                                // l'handshake.
                                send_event(
                                    swarm,
                                    sessions,
                                    contact_devices,
                                    peer,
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
                        }
                    }
                    Err(_) => {}
                }
                let response = match envelope {
                    Ok(envelope) => match validate_envelope(peer, local_peer_id, &envelope) {
                        Ok(()) => {
                            match incoming_offer_details(
                                contact,
                                local_peer_id,
                                &envelope.event,
                                history,
                            ) {
                                Ok(Some((manifest, group_id))) => {
                                    if offer_auto_accepted(&manifest, auto_accept_extensions) {
                                        // Estensione consentita e file piccolo: accetta senza chiedere.
                                        let client_event = client_event_from_chat(
                                            contact,
                                            &envelope.event,
                                            "in",
                                            true,
                                            peer_names.get(&contact).map(String::as_str),
                                        );
                                        let resp = receive_event(
                                            contact,
                                            &envelope.event,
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
                                        if !matches!(&resp, ProtocolResponse::Rejected(_)) {
                                            if let Some(event) = client_event {
                                                let _ = events.send(event);
                                            }
                                        }
                                        swarm
                                            .behaviour_mut()
                                            .secure_chat
                                            .send_response(channel, resp)
                                            .ok();
                                        return Ok(LoopFlow::Continue);
                                    }
                                    if pending_inbound_offers.len() >= MAX_PENDING_INBOUND_OFFERS {
                                        swarm
                                            .behaviour_mut()
                                            .secure_chat
                                            .send_response(
                                                channel,
                                                ProtocolResponse::Rejected(
                                                    "troppe offerte file in attesa".into(),
                                                ),
                                            )
                                            .ok();
                                        return Ok(LoopFlow::Continue);
                                    }
                                    *inbound_offer_counter =
                                        inbound_offer_counter.checked_add(1).unwrap_or(1);
                                    let offer_id = *inbound_offer_counter;
                                    let _ = events.send(ClientEvent::IncomingAttachmentOffered {
                                        offer_id,
                                        peer_id: contact.to_string(),
                                        filename: manifest.filename.clone(),
                                        mime: manifest.mime.clone(),
                                        size: manifest.size,
                                        group_id,
                                    });
                                    pending_inbound_offers.insert(
                                        offer_id,
                                        PendingInboundOffer {
                                            // Il trasferimento appartiene alla
                                            // conversazione del contatto, non al
                                            // dispositivo che l'ha aperto.
                                            peer: contact,
                                            request_id,
                                            event: envelope.event,
                                            channel,
                                        },
                                    );
                                    return Ok(LoopFlow::Continue);
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    swarm
                                        .behaviour_mut()
                                        .secure_chat
                                        .send_response(channel, ProtocolResponse::Rejected(error))
                                        .ok();
                                    return Ok(LoopFlow::Continue);
                                }
                            }
                            // Annullato un file ancora in attesa di risposta:
                            // chiudi l'offerta invece di lasciarla aperta.
                            if let ChatEvent::AttachmentCancelled(cancel) = &envelope.event {
                                let offers = pending_inbound_offers
                                    .iter()
                                    .filter(|(_, pending)| {
                                        pending.peer == contact
                                            && offered_attachment_id(&pending.event)
                                                == Some(cancel.attachment_id)
                                    })
                                    .map(|(offer_id, _)| *offer_id)
                                    .collect::<Vec<_>>();
                                for offer_id in offers {
                                    if let Some(pending) = pending_inbound_offers.remove(&offer_id)
                                    {
                                        swarm
                                            .behaviour_mut()
                                            .secure_chat
                                            .send_response(
                                                pending.channel,
                                                ProtocolResponse::Rejected(
                                                    "invio annullato dal mittente".into(),
                                                ),
                                            )
                                            .ok();
                                        let _ =
                                            events.send(ClientEvent::IncomingAttachmentCancelled {
                                                peer_id: contact.to_string(),
                                                attachment_id: hex_asset_id(&cancel.attachment_id),
                                                offer_id: Some(offer_id),
                                            });
                                    }
                                }
                            }
                            let client_event = client_event_from_chat(
                                contact,
                                &envelope.event,
                                "in",
                                true,
                                peer_names.get(&contact).map(String::as_str),
                            );
                            if let ChatEvent::Presence(presence) = &envelope.event {
                                // Aggiorna anche qui il legame con l'account:
                                // la prova viaggia su entrambi i canali.
                                let source = recognize_presence(
                                    contact_devices,
                                    known_contacts,
                                    &history.contacts()?,
                                    peer,
                                    presence,
                                );
                                apply_presence_source(
                                    &source,
                                    peer,
                                    &mut PresenceBinding {
                                        history,
                                        events,
                                        known_contacts,
                                        ignored_contacts,
                                        peer_names,
                                        pending_contact_requests,
                                    },
                                )?;
                                // Difesa: aggiorna il contatto solo se già
                                // noto; mai auto-aggiungere via canale cifrato.
                                // Un nostro dispositivo collegato non è un
                                // contatto e non va in rubrica.
                                if known_contacts.contains(&peer)
                                    && !known_devices.contains_key(&peer)
                                {
                                    history.ensure_contact(
                                        &contact.to_string(),
                                        &presence.display_name,
                                        now_ms(),
                                    )?;
                                }
                                // La chiave di casella vale solo se arriva
                                // dal canale cifrato di un contatto.
                                if known_contacts.contains(&contact)
                                    && !known_devices.contains_key(&peer)
                                {
                                    offline::remember_key(history, peer, presence)?;
                                }
                                if presence.online && !should_initiate(local_peer_id, peer) {
                                    // Il responder ricambia dentro il canale
                                    // cifrato: è lì che viaggia la sua chiave
                                    // di casella. L'iniziatore non risponde,
                                    // quindi non c'è ping-pong.
                                    send_event(
                                        swarm,
                                        sessions,
                                        contact_devices,
                                        peer,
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
                            }
                            // Un reinvio dopo un timeout può far arrivare due volte
                            // lo stesso messaggio: confermalo senza mostrarlo di nuovo.
                            if already_received(history, recent_events, contact, &envelope.event) {
                                #[cfg(test)]
                                let _ = events.send(ClientEvent::ContactStatus {
                                    peer_id: contact.to_string(),
                                    status: "duplicate-ignored".into(),
                                });
                                swarm
                                    .behaviour_mut()
                                    .secure_chat
                                    .send_response(channel, ProtocolResponse::Ack)
                                    .ok();
                                return Ok(LoopFlow::Continue);
                            }
                            let response = receive_event(
                                contact,
                                &envelope.event,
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
                            if let Some(event) = client_event {
                                let _ = events.send(event);
                            }
                            emit_contact_status(events, contact, &envelope.event);
                            if matches!(response, ProtocolResponse::Ack) {
                                recent_events.remember(contact, &envelope.event);
                                let mut courier = Courier {
                                    swarm,
                                    sessions,
                                    devices: contact_devices,
                                    sent_numbers,
                                    pending_messages,
                                    outbox,
                                    pending_handshakes,
                                    local_peer_id,
                                };
                                match &envelope.event {
                                    ChatEvent::GroupText(message) => relay_group_text(
                                        &mut courier,
                                        history,
                                        known_contacts,
                                        known_devices,
                                        contact,
                                        message,
                                    ),
                                    ChatEvent::DeleteMessage(request) => relay_group_delete(
                                        &mut courier,
                                        history,
                                        known_contacts,
                                        known_devices,
                                        contact,
                                        request,
                                    ),
                                    ChatEvent::GroupLeave(leave) => on_group_leave(
                                        &mut courier,
                                        history,
                                        events,
                                        known_devices,
                                        display_name,
                                        peer_names,
                                        contact,
                                        leave,
                                    )?,
                                    event
                                    @ (ChatEvent::EditMessage(_) | ChatEvent::Reaction(_)) => {
                                        extras::relay_group_extra(
                                            &mut courier,
                                            history,
                                            known_contacts,
                                            known_devices,
                                            contact,
                                            event,
                                        )
                                    }
                                    _ => {}
                                }
                            }
                            response
                        }
                        Err(error) => ProtocolResponse::Rejected(error.into()),
                    },
                    Err(error) => ProtocolResponse::Rejected(error.into()),
                };
                #[cfg(test)]
                if *withhold_acks {
                    held_responses.push(channel);
                    return Ok(LoopFlow::Continue);
                }
                swarm
                    .behaviour_mut()
                    .secure_chat
                    .send_response(channel, response)
                    .ok();
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(pending) = pending_offers.remove(&request_id) {
                    match response {
                        ProtocolResponse::MissingChunks(indices) => {
                            match validate_missing_chunks(indices, pending.manifest.chunks.len()) {
                                Ok(remaining) => {
                                    log::info!("invio file: {} chunk richiesti", remaining.len());
                                    let total = remaining.len();
                                    let _ = events.send(ClientEvent::AttachmentProgress {
                                        filename: pending.manifest.filename.clone(),
                                        completed_chunks: 0,
                                        total_chunks: total,
                                    });
                                    send_next_transfer_chunk(
                                        swarm,
                                        sessions,
                                        contact_devices,
                                        sent_numbers,
                                        pending_transfers,
                                        local_peer_id,
                                        events,
                                        PendingTransfer {
                                            peer: pending.peer,
                                            path: pending.path,
                                            manifest: pending.manifest,
                                            group_id: pending.group_id,
                                            remaining,
                                            current: 0,
                                            retries: 0,
                                            completed: 0,
                                            total,
                                        },
                                    );
                                }
                                Err(error) => {
                                    report_file_failed(
                                        events,
                                        &pending.manifest.filename,
                                        &format!("richiesta chunk non valida: {error}"),
                                    );
                                }
                            }
                        }
                        // Come per i messaggi: un'offerta cifrata con una
                        // sessione che il destinatario non ha più va
                        // riproposta dopo un nuovo handshake, non persa.
                        ProtocolResponse::Rejected(reason)
                            if is_session_rejection(&reason)
                                && pending.retries < MAX_DELIVERY_ATTEMPTS =>
                        {
                            log::info!("offerta file rifiutata da {peer} ({reason}): nuova sessione e reinvio");
                            sessions.remove(&peer);
                            let mut offer = pending;
                            offer.retries += 1;
                            waiting_offers.entry(offer.peer).or_default().push(offer);
                            maybe_start_hybrid_handshake(
                                swarm,
                                pending_handshakes,
                                sessions,
                                local_peer_id,
                                peer,
                            );
                        }
                        ProtocolResponse::Rejected(error) => {
                            report_file_failed(
                                events,
                                &pending.manifest.filename,
                                &format!("file rifiutato: {error}"),
                            );
                        }
                        ProtocolResponse::Ack => {
                            let _ = events.send(ClientEvent::AttachmentSent {
                                peer_id: pending.peer.to_string(),
                                filename: pending.manifest.filename,
                            });
                        }
                    }
                } else if let Some(transfer) = pending_transfers.remove(&request_id) {
                    match response {
                        ProtocolResponse::Ack => {
                            let mut transfer = transfer;
                            transfer.completed += 1;
                            let _ = events.send(ClientEvent::AttachmentProgress {
                                filename: transfer.manifest.filename.clone(),
                                completed_chunks: transfer.completed,
                                total_chunks: transfer.total,
                            });
                            send_next_transfer_chunk(
                                swarm,
                                sessions,
                                contact_devices,
                                sent_numbers,
                                pending_transfers,
                                local_peer_id,
                                events,
                                transfer,
                            )
                        }
                        ProtocolResponse::Rejected(error) => {
                            report_file_failed(
                                events,
                                &transfer.manifest.filename,
                                &format!("trasferimento rifiutato: {error}"),
                            );
                        }
                        ProtocolResponse::MissingChunks(_) => {
                            report_file_failed(
                                events,
                                &transfer.manifest.filename,
                                "risposta non valida durante il trasferimento",
                            );
                        }
                    }
                } else if let Some((msg_peer, event, attempts, _)) =
                    pending_messages.remove(&request_id)
                {
                    match response {
                        // Consegnato: smetti di tracciarlo.
                        ProtocolResponse::Ack => {
                            if let ChatEvent::Text(message) = &event {
                                let _ = events.send(ClientEvent::MessageDelivered {
                                    peer_id: msg_peer.to_string(),
                                    event_id: hex_group_id(&message.id),
                                });
                            }
                        }
                        // Il destinatario non riesce a decifrare (sessione
                        // persa o sostituita da un nuovo handshake): la
                        // nostra è stale. La scartiamo, rimettiamo il
                        // messaggio in testa alla coda e rifacciamo
                        // l'handshake; parte appena il canale è pronto.
                        ProtocolResponse::Rejected(reason)
                            if is_session_rejection(&reason)
                                && attempts < MAX_DELIVERY_ATTEMPTS =>
                        {
                            log::info!("messaggio rifiutato da {peer} ({reason}): nuova sessione e reinvio");
                            sessions.remove(&peer);
                            requeue_in_order(
                                outbox.entry(msg_peer).or_default(),
                                event,
                                attempts + 1,
                            );
                            maybe_start_hybrid_handshake(
                                swarm,
                                pending_handshakes,
                                sessions,
                                local_peer_id,
                                peer,
                            );
                        }
                        ProtocolResponse::Rejected(reason) => {
                            report_undelivered(events, shared_emoticons, msg_peer, &event, &reason);
                        }
                        ProtocolResponse::MissingChunks(_) => {
                            report_undelivered(
                                events,
                                shared_emoticons,
                                msg_peer,
                                &event,
                                "risposta non valida",
                            );
                        }
                    }
                }
            }
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_handshake_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<crypto::HybridClientHello, HybridResponse>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            display_name,
            presence_status,
            account_proof,
            own_avatar_id,
            ignored_contacts,
            local_peer_id,
            swarm,
            peers,
            known_contacts,
            contact_devices,
            infrastructure_peers,
            sent_numbers,
            pending_offers,
            pending_handshakes,
            handshake_retries,
            outbox,
            pending_messages,
            pending_inbound_handshakes,
            sessions,
            waiting_offers,
            peer_names,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                let authorized = handshake_peer_authorized(
                    known_contacts.contains(&peer),
                    peers.contains(&peer),
                    swarm.is_connected(&peer)
                        && !infrastructure_peers.contains(&peer)
                        && !ignored_contacts.contains(&peer),
                );
                let (response, pending_key) =
                    if !accepts_inbound(local_peer_id, peer) || !authorized {
                        (
                            HybridResponse::Rejected("handshake non autorizzato".into()),
                            None,
                        )
                    } else {
                        match respond_hybrid(
                            &request,
                            peer,
                            local_peer_id,
                            &pending_handshakes.identity,
                        )
                        .map_err(|error| error.to_string())
                        .and_then(|(hello, handshaked)| {
                            pin_pq_identity(history, peer, handshaked.peer_ml_dsa_key.as_deref())?;
                            Ok((hello, handshaked.key))
                        }) {
                            Ok((hello, session_key)) => {
                                (HybridResponse::Accepted(hello), Some(session_key))
                            }
                            Err(error) => {
                                log::warn!("handshake da {peer} rifiutato: {error}");
                                (HybridResponse::Rejected(error), None)
                            }
                        }
                    };
                if swarm
                    .behaviour_mut()
                    .handshake
                    .send_response(channel, response)
                    .is_ok()
                {
                    if let Some(session_key) = pending_key {
                        pending_inbound_handshakes
                            .insert(request_id, (peer, session_key, request.rekey));
                    }
                } else {
                    log::warn!("risposta handshake non consegnata a {peer}");
                }
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                let Some((expected_peer, initiator)) =
                    pending_handshakes.pending.remove(&request_id)
                else {
                    return Ok(LoopFlow::Continue);
                };
                if expected_peer != peer {
                    log::warn!("risposta handshake ricevuta dal peer errato");
                    return Ok(LoopFlow::Continue);
                }
                match response {
                    HybridResponse::Accepted(hello) => {
                        // Il responder tiene la sessione nuova in attesa
                        // finché non la vede usata: se l'hello era un
                        // rinnovo, gli si manda subito un messaggio.
                        let rekey = initiator.rekey();
                        match initiator
                            .finish(&hello)
                            .map_err(|error| error.to_string())
                            .and_then(|handshaked| {
                                pin_pq_identity(
                                    history,
                                    peer,
                                    handshaked.peer_ml_dsa_key.as_deref(),
                                )?;
                                Ok(handshaked.key)
                            }) {
                            Ok(session_key) => {
                                pending_handshakes.install(
                                    sessions,
                                    peer,
                                    RatchetSession::new(session_key, local_peer_id, peer),
                                    rekey,
                                );
                                handshake_retries.remove(&peer);
                                log::info!("handshake ibrido completato: {peer}");
                                // Presence dentro il canale cifrato: fa usare
                                // subito al responder una sessione rinnovata e
                                // porta ciò che vale solo se autenticato (la
                                // chiave della casella offline).
                                {
                                    send_event(
                                        swarm,
                                        sessions,
                                        contact_devices,
                                        peer,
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
                                let contact = contact_devices.canonical(peer);
                                let _ = events.send(ClientEvent::ContactUpdated {
                                    contact: ClientContact {
                                        peer_id: contact.to_string(),
                                        name: peer_names
                                            .get(&contact)
                                            .cloned()
                                            .unwrap_or_else(|| "Contatto".into()),
                                        online: true,
                                        secure: true,
                                        fingerprint: peer_fingerprint(contact),
                                    },
                                });
                                send_group_definitions_for_peer(
                                    history,
                                    swarm,
                                    sessions,
                                    contact_devices,
                                    sent_numbers,
                                    local_peer_id,
                                    peer,
                                );
                                flush_outbox(
                                    swarm,
                                    sessions,
                                    contact_devices,
                                    sent_numbers,
                                    pending_messages,
                                    outbox,
                                    local_peer_id,
                                    peer,
                                );
                                for offer in
                                    take_waiting_offers(waiting_offers, contact_devices, peer)
                                {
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
                                }
                            }
                            Err(error) => {
                                log::warn!("handshake ibrido fallito con {peer}: {error}")
                            }
                        }
                    }
                    HybridResponse::Rejected(error) => {
                        log::warn!("handshake ibrido rifiutato da {peer}: {error:?}");
                    }
                }
            }
        }
        Ok(LoopFlow::Continue)
    }
}
