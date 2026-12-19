//! Eventi della rete: connessioni, protocolli libp2p, riconnessioni.

use super::*;

impl Node {
    pub(super) fn on_swarm_event(
        &mut self,
        event: SwarmEvent<BehaviourEvent>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        if let SwarmEvent::Behaviour(BehaviourEvent::Devices(
            request_response::Event::OutboundFailure { request_id, .. },
        )) = &event
        {
            // Una richiesta di allegato a un nostro dispositivo è caduta.
            if self.pulls.request_failed(request_id) {
                self.retry_lost_pulls()?;
                return Ok(LoopFlow::Continue);
            }
        }
        let Node {
            ml_dsa_identity,
            contact_identity,
            history,
            local_peer_id,
            swarm,
            display_name,
            peers,
            dialing,
            mdns_dialing,
            reconnect_at,
            reconnect_attempts,
            bootstrap_fallbacks,
            known_contacts,
            contact_devices,
            infrastructure_peers,
            fallback_planner,
            pending_dht,
            triggers,
            nudge_limits,
            incoming_nudge_limits,
            sent_numbers,
            pending_offers,
            pending_transfers,
            pending_handshakes,
            handshake_retries,
            outbox,
            pending_messages,
            pending_inbound_handshakes,
            sessions,
            decrypt_failures,
            shared_emoticons,
            waiting_offers,
            pending_inbound_offers,
            peer_names,
            contact_link_requested,
            device_link_requested,
            pending_pairings,
            pending_pair_targets,
            pending_device_requests,
            online_devices,
            known_devices,
            requested_relay_reservations,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match event {
            SwarmEvent::ListenerClosed {
                listener_id,
                reason,
                ..
            } => {
                let relay = requested_relay_reservations
                    .iter()
                    .find(|(_, id)| **id == listener_id)
                    .map(|(relay, _)| *relay);
                if let Some(relay) = relay {
                    log::warn!("prenotazione relay {relay} chiusa: {reason:?}");
                    requested_relay_reservations.remove(&relay);
                    schedule_reconnect(relay, reconnect_at, reconnect_attempts);
                }
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                let address = if split_peer_address(&address).is_ok() {
                    address
                } else {
                    address.with(Protocol::P2p(local_peer_id))
                };
                log::info!("ascolto: {address}");
                if *contact_link_requested {
                    let addresses = contact_addresses(swarm, &args.relays, local_peer_id);
                    if !addresses.is_empty() {
                        let links = contacts::share_links(
                            display_name,
                            local_peer_id,
                            contact_identity,
                            ml_dsa_identity,
                            addresses,
                        );
                        match links {
                            Ok((link, qr_link)) => {
                                *contact_link_requested = false;
                                let _ = events.send(ClientEvent::ContactLink { link, qr_link });
                            }
                            Err(error) => {
                                let _ = events.send(ClientEvent::Error {
                                    message: error.to_string(),
                                });
                            }
                        }
                    }
                }
                if *device_link_requested {
                    let addresses = contact_addresses(swarm, &args.relays, local_peer_id);
                    if !addresses.is_empty() {
                        let descriptor =
                            local_device_descriptor(local_peer_id, display_name, addresses);
                        match devices::create_pairing_link(descriptor, now_ms()) {
                            Ok((link, pairing)) => {
                                *device_link_requested = false;
                                pending_pairings.insert(
                                    devices::key_id(&pairing.secret.0),
                                    PendingPairing {
                                        secret: pairing.secret.0,
                                        expires_at_ms: pairing.expires_at_ms,
                                    },
                                );
                                let _ = events.send(ClientEvent::DeviceLink {
                                    qr_link: link.clone(),
                                    link,
                                    expires_at_ms: pairing.expires_at_ms,
                                });
                            }
                            Err(error) => {
                                let _ = events.send(ClientEvent::Error {
                                    message: error.to_string(),
                                });
                            }
                        }
                    }
                }
            }
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                return self.on_connection_established(peer_id)
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                cause,
                ..
            } => {
                if num_established == 0 {
                    if online_devices.remove(&peer_id) {
                        send_devices(known_devices, online_devices, events);
                    }
                    let was_application_peer = peers.remove(&peer_id);
                    sessions.remove(&peer_id);
                    shared_emoticons.retain(|(peer, _)| *peer != peer_id);
                    pending_handshakes.forget(peer_id);
                    pending_inbound_handshakes
                        .retain(|_, (pending_peer, _, _)| *pending_peer != peer_id);
                    handshake_retries.remove(&peer_id);
                    decrypt_failures.remove(&peer_id);
                    if !contact_devices.online(contact_devices.canonical(peer_id), peers) {
                        for offer in take_waiting_offers(waiting_offers, contact_devices, peer_id) {
                            // Un file di gruppo aspetta il ritorno del
                            // partecipante; uno diretto fallisce subito.
                            if offer.group_id.is_some() {
                                waiting_offers.entry(offer.peer).or_default().push(offer);
                            } else {
                                report_file_failed(
                                    events,
                                    &offer.manifest.filename,
                                    "contatto disconnesso",
                                );
                            }
                        }
                    }
                    nudge_limits.remove(&peer_id);
                    incoming_nudge_limits.remove(&peer_id);
                    if was_application_peer {
                        log::info!("offline: {peer_id} ({cause:?})");
                        // Un contatto va offline solo quando cade l'ultimo dei
                        // suoi dispositivi.
                        let contact = contact_devices.canonical(peer_id);
                        if !contact_devices.online(contact, peers) {
                            let _ = events.send(ClientEvent::ContactUpdated {
                                contact: ClientContact {
                                    peer_id: contact.to_string(),
                                    name: peer_names
                                        .get(&contact)
                                        .cloned()
                                        .unwrap_or_else(|| "Contatto".into()),
                                    online: false,
                                    secure: false,
                                    fingerprint: peer_fingerprint(contact),
                                },
                            });
                        }
                    }
                    if should_reconnect_closed_peer(
                        known_contacts.contains(&peer_id) || known_devices.contains_key(&peer_id),
                        num_established,
                    ) {
                        dialing.remove(&peer_id);
                        schedule_reconnect(peer_id, reconnect_at, reconnect_attempts);
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Chat(request_response::Event::Message {
                peer,
                message,
                ..
            })) => return self.on_chat_message(peer, message),
            SwarmEvent::Behaviour(BehaviourEvent::SecureChat(
                request_response::Event::Message { peer, message, .. },
            )) => return self.on_secure_chat_message(peer, message),
            SwarmEvent::Behaviour(BehaviourEvent::SecureChat(
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                },
            )) => {
                if let Some(mut pending) = pending_offers.remove(&request_id) {
                    if let Some(retries) = next_request_retry(pending.retries) {
                        pending.retries = retries;
                        let event = offer_event(&pending);
                        if let Some(next_id) = send_event(
                            swarm,
                            sessions,
                            contact_devices,
                            pending.peer,
                            local_peer_id,
                            sent_numbers,
                            event,
                        ) {
                            pending_offers.insert(next_id, pending);
                        } else {
                            report_file_failed(
                                events,
                                &pending.manifest.filename,
                                "sessione cifrata persa",
                            );
                        }
                    } else {
                        log::warn!("offerta file fallita definitivamente per {peer}: {error}");
                        report_file_failed(events, &pending.manifest.filename, &error.to_string());
                    }
                } else if let Some(mut transfer) = pending_transfers.remove(&request_id) {
                    if let Some(retries) = next_request_retry(transfer.retries) {
                        transfer.retries = retries;
                        send_current_transfer_chunk(
                            swarm,
                            sessions,
                            contact_devices,
                            sent_numbers,
                            pending_transfers,
                            local_peer_id,
                            events,
                            transfer,
                        );
                    } else {
                        log::warn!(
                            "trasferimento file fallito definitivamente per {peer}: {error}"
                        );
                        report_file_failed(events, &transfer.manifest.filename, &error.to_string());
                    }
                } else if let Some((msg_peer, event, retries, _)) =
                    pending_messages.remove(&request_id)
                {
                    // Retry di un messaggio di testo fallito in transito.
                    if let Some(next) = next_delivery_attempt(retries) {
                        resend_pending(
                            swarm,
                            sessions,
                            contact_devices,
                            sent_numbers,
                            pending_messages,
                            outbox,
                            local_peer_id,
                            msg_peer,
                            event,
                            next,
                        );
                    } else {
                        log::warn!("messaggio non consegnato definitivamente a {peer}: {error}");
                        report_undelivered(
                            events,
                            shared_emoticons,
                            msg_peer,
                            &event,
                            &error.to_string(),
                        );
                    }
                } else {
                    log::warn!("invio cifrato fallito per {peer}: {error}");
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::SecureChat(
                request_response::Event::InboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                },
            )) => {
                // Un'offerta di file scaduta o caduta con la connessione: la UI
                // deve chiudere la scheda, altrimenti accettarla non fa nulla.
                let closed = pending_inbound_offers
                    .iter()
                    .filter(|(_, pending)| pending.request_id == request_id)
                    .map(|(offer_id, _)| *offer_id)
                    .collect::<Vec<_>>();
                for offer_id in closed {
                    if let Some(pending) = pending_inbound_offers.remove(&offer_id) {
                        if let Some(attachment_id) = offered_attachment_id(&pending.event) {
                            let _ = events.send(ClientEvent::IncomingAttachmentCancelled {
                                peer_id: pending.peer.to_string(),
                                attachment_id: hex_asset_id(&attachment_id),
                                offer_id: Some(offer_id),
                            });
                        }
                    }
                }
                log::warn!("messaggio cifrato non ricevibile da {peer}: {error}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::SecureChat(
                request_response::Event::ResponseSent { .. },
            )) => {}
            SwarmEvent::Behaviour(BehaviourEvent::Handshake(
                request_response::Event::Message { peer, message, .. },
            )) => return self.on_handshake_message(peer, message),
            SwarmEvent::Behaviour(BehaviourEvent::Handshake(
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                },
            )) => {
                pending_handshakes.pending.remove(&request_id);
                log::warn!("handshake ibrido fallito con {peer}: {error}");
                // Riprova finché il peer è connesso e non è già cifrato: evita
                // di restare bloccati su "preparazione" per un invio transitorio.
                let attempts = handshake_retries.entry(peer).or_insert(0);
                if *attempts < MAX_REQUEST_RETRIES
                    && peers.contains(&peer)
                    && !sessions.contains_key(&peer)
                {
                    *attempts += 1;
                    maybe_start_hybrid_handshake(
                        swarm,
                        pending_handshakes,
                        sessions,
                        local_peer_id,
                        peer,
                    );
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Handshake(
                request_response::Event::InboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                },
            )) => {
                pending_inbound_handshakes.remove(&request_id);
                log::warn!("richiesta handshake non valida da {peer}: {error}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Handshake(
                request_response::Event::ResponseSent {
                    peer, request_id, ..
                },
            )) => {
                if let Some((expected_peer, session_key, rekey)) =
                    pending_inbound_handshakes.remove(&request_id)
                {
                    if expected_peer == peer {
                        let session = RatchetSession::new(session_key, local_peer_id, peer);
                        if rekey && sessions.contains_key(&peer) {
                            // Si continua a cifrare con la vecchia finché
                            // l'iniziatore non usa la nuova: i messaggi già
                            // in volo restano decifrabili da entrambi.
                            pending_handshakes.stage(peer, session);
                            log::info!("sessione rinnovata (responder): {peer}");
                            return Ok(LoopFlow::Continue);
                        }
                        pending_handshakes.install(sessions, peer, session, false);
                        log::info!("handshake ibrido completato (responder): {peer}");
                        // La presence cifrata del responder parte in risposta
                        // a quella dell'iniziatore: mandata qui può arrivare
                        // prima della risposta di handshake ed essere
                        // rifiutata per sessione mancante.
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
                        for offer in take_waiting_offers(waiting_offers, contact_devices, peer) {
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
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Invite(request_response::Event::Message {
                peer,
                message,
                ..
            })) => return self.on_invite_message(peer, message),
            SwarmEvent::Behaviour(BehaviourEvent::Invite(
                request_response::Event::OutboundFailure { peer, error, .. },
            )) => {
                log::warn!("invito verso {peer} fallito: {error}");
                return self
                    .invite_candidate_failed(peer, "chi ha creato il codice non è raggiungibile");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                id,
                result: kad::QueryResult::GetProviders(result),
                step,
                ..
            })) if self
                .invite_join
                .as_ref()
                .is_some_and(|join| join.query == Some(id)) =>
            {
                return self.on_invite_providers(result, step.last)
            }
            SwarmEvent::Behaviour(BehaviourEvent::Devices(request_response::Event::Message {
                peer,
                message,
                ..
            })) => return self.on_device_message(peer, message),
            SwarmEvent::Behaviour(BehaviourEvent::Devices(
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                },
            )) => {
                if let Some(PendingDeviceRequest::Relay {
                    target, message, ..
                }) = pending_device_requests.remove(&request_id)
                {
                    // Relay non riuscito: il messaggio torna nella coda diretta.
                    log::warn!("relay tramite {peer} fallito: {error}");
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
                    return Ok(LoopFlow::Continue);
                }
                let _ = events.send(ClientEvent::Error {
                    message: format!("sincronizzazione con {peer} fallita: {error}"),
                });
            }
            SwarmEvent::Behaviour(BehaviourEvent::Devices(
                request_response::Event::InboundFailure { peer, error, .. },
            )) => {
                log::warn!("sincronizzazione non ricevibile da {peer}: {error}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Devices(
                request_response::Event::ResponseSent { .. },
            )) => {}
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                for address in info.listen_addrs {
                    let address = match split_peer_address(&address) {
                        Ok((address_peer, base)) if address_peer == peer_id => base,
                        Ok(_) => continue,
                        Err(_) => address,
                    };
                    swarm.behaviour_mut().kad.add_address(&peer_id, address);
                }
                // L'indirizzo che un peer dice di vedere finisce tra quelli
                // annunciati: vale solo se lo dice un nodo dell'infrastruttura
                // o un contatto, e mai oltre un numero fisso. Un relay ascolta
                // chiunque, perché è così che scopre il proprio indirizzo.
                let trusted = args.relay_server
                    || infrastructure_peers.contains(&peer_id)
                    || known_contacts.contains(&peer_id);
                if trusted
                    && !args.hides_ip()
                    && swarm.external_addresses().count() < MAX_EXTERNAL_ADDRESSES
                {
                    swarm.add_external_address(info.observed_addr);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                id,
                step,
                ..
            })) if step.last => {
                if let Some(peer) = pending_dht.remove(&id) {
                    let recovery = fallback_planner.after_dht(peer);
                    execute_recovery(swarm, pending_dht, fallback_planner, peer, recovery);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Autonat(autonat::Event::StatusChanged {
                new,
                ..
            })) => {
                log::info!("raggiungibilità (autonat): {new:?}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::RelayClient(event)) => {
                log::debug!("relay client: {event:?}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::RelayServer(event)) => {
                // Chi prenota e chi si collega a chi sono metadati degli
                // utenti: il relay non li scrive nei log.
                log::debug!("relay server: {event:?}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Dcutr(event)) => {
                log::info!("hole punching: {event:?}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Ping(_)) => {}
            SwarmEvent::Behaviour(BehaviourEvent::Mailbox(event)) => {
                return self.on_mailbox_event(event)
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(discovered))) => {
                for (peer_id, address) in discovered {
                    let base = split_peer_address(&address)
                        .map(|(_, base)| base)
                        .unwrap_or(address);
                    swarm
                        .behaviour_mut()
                        .kad
                        .add_address(&peer_id, base.clone());
                    let is_device = known_devices.contains_key(&peer_id)
                        || pending_pair_targets.contains_key(&peer_id);
                    // Privacy: sulla LAN ci si connette solo ai device in
                    // pairing e ai contatti GIÀ noti. Mai auto-aggiungere o
                    // dialare uno sconosciuto trovato via mDNS: la presence
                    // scambiata lo trasformerebbe in contatto senza consenso.
                    if !args.relay_server
                        && peer_id != local_peer_id
                        && !infrastructure_peers.contains(&peer_id)
                        && (is_device || known_contacts.contains(&peer_id))
                        && if is_device {
                            !online_devices.contains(&peer_id)
                        } else {
                            !peers.contains(&peer_id)
                        }
                        && mdns_dialing.insert(peer_id)
                    {
                        dialing.insert(peer_id);
                        log::info!("peer LAN trovato: {peer_id}");
                        let address = base.with(Protocol::P2p(peer_id));
                        let options = DialOpts::peer_id(peer_id)
                            .condition(PeerCondition::Always)
                            .addresses(vec![address])
                            .build();
                        if let Err(error) = swarm.dial(options) {
                            log::warn!("dial mDNS fallito: {error}");
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(_))) => {}
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                if let Some(peer_id) = peer_id {
                    mdns_dialing.remove(&peer_id);
                    if peers.contains(&peer_id) || online_devices.contains(&peer_id) {
                        log::warn!("dial duplicato ignorato per peer già connesso: {peer_id}");
                    } else if let Some(address) = bootstrap_fallbacks
                        .get_mut(&peer_id)
                        .and_then(VecDeque::pop_front)
                    {
                        log::warn!("bootstrap fallito, provo il prossimo indirizzo: {error}");
                        if let Err(next_error) = swarm.dial(address) {
                            log::warn!("indirizzo non raggiungibile: {next_error}");
                        }
                    } else {
                        dialing.remove(&peer_id);
                        log::warn!("connessione fallita: {error}");
                        if pending_pair_targets.contains_key(&peer_id) {
                            let _ = events.send(ClientEvent::Error {
                                    message: "l'altro dispositivo non è raggiungibile; verifica che sia online e che il codice non sia scaduto".into(),
                                });
                        }
                        if known_contacts.contains(&peer_id) || known_devices.contains_key(&peer_id)
                        {
                            let recovery = fallback_planner.after_failure(peer_id);
                            execute_recovery(
                                swarm,
                                pending_dht,
                                fallback_planner,
                                peer_id,
                                recovery,
                            );
                            schedule_reconnect(peer_id, reconnect_at, reconnect_attempts);
                        }
                    }
                } else {
                    log::warn!("connessione fallita: {error}");
                }
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_connection_established(
        &mut self,
        peer_id: PeerId,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            ml_dsa_identity,
            account_key,
            history,
            local_peer_id,
            account_proof,
            own_avatar_id,
            swarm,
            relay_addresses,
            display_name,
            peers,
            dialing,
            mdns_dialing,
            reconnect_at,
            reconnect_attempts,
            bootstrap_fallbacks,
            known_contacts,
            contact_devices,
            infrastructure_peers,
            accept_unclassified_manual,
            fallback_planner,
            requested_relay_reservations,
            sent_numbers,
            pending_handshakes,
            handshake_retries,
            presence_status,
            sessions,
            peer_names,
            pending_pair_targets,
            pending_device_requests,
            online_devices,
            known_devices,
            active_invite,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        let account_key = *account_key;
        dialing.remove(&peer_id);
        mdns_dialing.remove(&peer_id);
        bootstrap_fallbacks.remove(&peer_id);
        reconnect_at.remove(&peer_id);
        reconnect_attempts.remove(&peer_id);
        fallback_planner.connected(peer_id);
        // Un invito creato prima di raggiungere il mininodo non era arrivato
        // nella DHT: lo ripubblichiamo appena c'è.
        if infrastructure_peers.contains(&peer_id) {
            if let Some(invite) = active_invite.as_ref() {
                let key = kad::RecordKey::new(&invite.code.rendezvous_key());
                if let Err(error) = swarm.behaviour_mut().kad.start_providing(key) {
                    log::warn!("invito non pubblicato: {error}");
                }
            }
        }
        if let Some(address) = relay_addresses.get(&peer_id) {
            request_relay_reservation(swarm, requested_relay_reservations, peer_id, address);
        }
        let device_request_pending =
            pending_device_requests
                .values()
                .any(|pending| match pending {
                    PendingDeviceRequest::Pair { peer, .. }
                    | PendingDeviceRequest::Sync { peer }
                    | PendingDeviceRequest::Relay { peer, .. } => *peer == peer_id,
                    PendingDeviceRequest::Rotate => false,
                });
        if let Some(pairing) = pending_pair_targets
            .get(&peer_id)
            .filter(|_| !device_request_pending)
        {
            let descriptor = local_device_descriptor(
                local_peer_id,
                display_name,
                contact_addresses(swarm, &args.relays, local_peer_id),
            );
            // Chi si collega non porta dati suoi: riceve quelli dell'account.
            let request = DeviceRequest::Pair {
                device: descriptor,
                records: Vec::new(),
                ml_dsa_public_key: ml_dsa_identity.public_key().to_vec(),
            };
            let sealed = devices::seal(&pairing.secret.0, &request)?;
            let request_id = swarm.behaviour_mut().devices.send_request(&peer_id, sealed);
            pending_device_requests.insert(
                request_id,
                PendingDeviceRequest::Pair {
                    peer: peer_id,
                    key: pairing.secret.0,
                },
            );
        } else if known_devices.contains_key(&peer_id) && !device_request_pending {
            online_devices.insert(peer_id);
            if let Some(device) = known_devices.get_mut(&peer_id) {
                device.last_seen_ms = now_ms();
                history.save_device(device)?;
            }
            send_devices(known_devices, online_devices, events);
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
                peer_id,
                descriptor,
            )?;
        }
        let is_manual = *accept_unclassified_manual && !infrastructure_peers.contains(&peer_id);
        if is_manual {
            *accept_unclassified_manual = false;
            known_contacts.insert(peer_id);
        }
        if (known_contacts.contains(&peer_id) || is_manual) && peers.insert(peer_id) {
            log::info!("connesso: {peer_id}");
            // La UI conosce il contatto, non il suo singolo dispositivo.
            let contact = contact_devices.canonical(peer_id);
            let _ = events.send(ClientEvent::ContactUpdated {
                contact: ClientContact {
                    peer_id: contact.to_string(),
                    name: peer_names
                        .get(&contact)
                        .cloned()
                        .unwrap_or_else(|| "Nuovo contatto".into()),
                    online: true,
                    secure: contact_devices.secure(contact, sessions),
                    fingerprint: peer_fingerprint(contact),
                },
            });
            send_event(
                swarm,
                sessions,
                contact_devices,
                peer_id,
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
            // Avvia subito l'handshake appena la connessione è su, senza
            // attendere il round-trip della presence (che può perdersi).
            handshake_retries.remove(&peer_id);
            maybe_start_hybrid_handshake(
                swarm,
                pending_handshakes,
                sessions,
                local_peer_id,
                peer_id,
            );
        }
        Ok(LoopFlow::Continue)
    }
}
