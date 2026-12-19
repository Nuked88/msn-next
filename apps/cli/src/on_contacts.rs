//! Comandi su contatti, link e inviti.

use super::*;

impl Node {
    pub(super) fn on_link_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            account_proof,
            ml_dsa_identity,
            contact_identity,
            history,
            ignored_contacts,
            local_peer_id,
            swarm,
            display_name,
            dialing,
            bootstrap_fallbacks,
            known_contacts,
            fallback_planner,
            pending_dht,
            peer_names,
            contact_link_requested,
            device_link_requested,
            pending_pairings,
            pending_pair_targets,
            pending_device_requests,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match command {
            ClientCommand::RequestContactLink => {
                *contact_link_requested = true;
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
            ClientCommand::RequestDeviceLink if account_proof.is_none() => {
                let _ = events.send(ClientEvent::Error {
                    message: PAIRING_WITHOUT_RECOVERY_CODE.into(),
                });
            }
            ClientCommand::RequestDeviceLink => {
                *device_link_requested = true;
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
            ClientCommand::ImportDeviceLink { link } => {
                match devices::parse_pairing_link(&link, now_ms()) {
                    Ok(pairing) => {
                        let peer = pairing.inviter.peer_id.parse::<PeerId>()?;
                        if peer == local_peer_id {
                            let _ = events.send(ClientEvent::Error {
                                message: "non puoi collegare il dispositivo a se stesso".into(),
                            });
                            return Ok(LoopFlow::Continue);
                        }
                        // Un codice mostrato da un contatto è di un'altra
                        // persona: collegarsi unirebbe i due account.
                        if history
                            .contacts()?
                            .iter()
                            .any(|contact| contact.peer == peer.to_string())
                        {
                            let _ = events.send(ClientEvent::Error {
                                message: PAIRING_WITH_CONTACT.into(),
                            });
                            return Ok(LoopFlow::Continue);
                        }
                        // Un dispositivo con chat o contatti propri appartiene
                        // già a un account: va prima svuotato (l'app archivia i
                        // dati), altrimenti i due account si mescolano.
                        if history.latest_sync_seq()? > 0 {
                            let _ = events.send(ClientEvent::Error {
                                message: PAIRING_WITH_LOCAL_DATA.into(),
                            });
                            return Ok(LoopFlow::Continue);
                        }
                        let addresses = pairing
                            .inviter
                            .addresses
                            .iter()
                            .map(|address| address.parse::<Multiaddr>())
                            .collect::<Result<Vec<_>, _>>()?;
                        let secret = pairing.secret;
                        pending_pair_targets.insert(peer, pairing);
                        if swarm.is_connected(&peer) {
                            let descriptor = local_device_descriptor(
                                local_peer_id,
                                display_name,
                                contact_addresses(swarm, &args.relays, local_peer_id),
                            );
                            let request = DeviceRequest::Pair {
                                device: descriptor,
                                records: Vec::new(),
                                ml_dsa_public_key: ml_dsa_identity.public_key().to_vec(),
                            };
                            let sealed = devices::seal(&secret.0, &request)?;
                            let request_id =
                                swarm.behaviour_mut().devices.send_request(&peer, sealed);
                            pending_device_requests.insert(
                                request_id,
                                PendingDeviceRequest::Pair {
                                    peer,
                                    key: secret.0,
                                },
                            );
                        } else {
                            connect_contact(
                                swarm,
                                peer,
                                addresses,
                                dialing,
                                bootstrap_fallbacks,
                                fallback_planner,
                                pending_dht,
                            );
                        }
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: error.to_string(),
                        });
                    }
                }
            }
            ClientCommand::ImportContactLink { link } => match contacts::import_link(&link) {
                Ok((name, peer_id, addresses)) => {
                    history.allow_contact(&peer_id.to_string())?;
                    ignored_contacts.remove(&peer_id);
                    history.save_contact(&peer_id.to_string(), &name, &link, now_ms())?;
                    peer_names.insert(peer_id, name.clone());
                    known_contacts.insert(peer_id);
                    let _ = events.send(ClientEvent::ContactUpdated {
                        contact: ClientContact {
                            peer_id: peer_id.to_string(),
                            name,
                            online: false,
                            secure: false,
                            fingerprint: peer_fingerprint(peer_id),
                        },
                    });
                    connect_contact(
                        swarm,
                        peer_id,
                        addresses,
                        dialing,
                        bootstrap_fallbacks,
                        fallback_planner,
                        pending_dht,
                    );
                }
                Err(error) => {
                    let _ = events.send(ClientEvent::Error {
                        message: error.to_string(),
                    });
                }
            },
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_invite_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        match command {
            ClientCommand::CreateInvite => {
                self.stop_invite();
                let invite = invite::ActiveInvite::new(now_ms());
                let key = kad::RecordKey::new(&invite.code.rendezvous_key());
                if let Err(error) = self.swarm.behaviour_mut().kad.start_providing(key) {
                    self.invite_failed(true, error.to_string());
                    return Ok(LoopFlow::Continue);
                }
                let _ = self.events.send(ClientEvent::Invite {
                    code: invite.code.to_string(),
                    expires_at_ms: invite.expires_at_ms,
                });
                self.active_invite = Some(invite);
            }
            ClientCommand::CancelInvite => self.stop_invite(),
            ClientCommand::JoinInvite { code } => {
                let code = match invite::InviteCode::parse(&code) {
                    Ok(code) => code,
                    Err(message) => {
                        self.invite_failed(false, message.into());
                        return Ok(LoopFlow::Continue);
                    }
                };
                if self
                    .active_invite
                    .as_ref()
                    .is_some_and(|active| active.code == code)
                {
                    self.invite_failed(
                        false,
                        "questo è il tuo codice: va inserito dall'altra persona".into(),
                    );
                    return Ok(LoopFlow::Continue);
                }
                let key = kad::RecordKey::new(&code.rendezvous_key());
                let query = self.swarm.behaviour_mut().kad.get_providers(key);
                self.invite_join = Some(InviteJoin {
                    code,
                    query: Some(query),
                    candidates: VecDeque::new(),
                    tried: HashSet::new(),
                    current: None,
                    session: None,
                    card: None,
                    last_error: None,
                });
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn invite_failed(&mut self, inviter: bool, message: String) {
        let _ = self
            .events
            .send(ClientEvent::InviteFailed { inviter, message });
    }

    /// Ritira l'invito mostrato: la DHT smette di indicare questo peer e i
    /// tentativi successivi vengono rifiutati.
    pub(super) fn stop_invite(&mut self) {
        if let Some(invite) = self.active_invite.take() {
            self.swarm
                .behaviour_mut()
                .kad
                .stop_providing(&kad::RecordKey::new(&invite.code.rendezvous_key()));
        }
    }

    pub(super) fn own_invite_card(&self) -> Result<Vec<u8>, Box<dyn Error>> {
        contacts::invite_card(
            &self.display_name,
            self.local_peer_id,
            &self.contact_identity,
            &self.ml_dsa_identity,
            contact_addresses(&self.swarm, &self.args.relays, self.local_peer_id).into_iter(),
        )
    }

    pub(super) fn on_invite_providers(
        &mut self,
        result: kad::GetProvidersResult,
        last: bool,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let local_peer_id = self.local_peer_id;
        let Some(join) = self.invite_join.as_mut() else {
            return Ok(LoopFlow::Continue);
        };
        if let Ok(kad::GetProvidersOk::FoundProviders { providers, .. }) = result {
            for provider in providers {
                if provider != local_peer_id
                    && !join.tried.contains(&provider)
                    && !join.candidates.contains(&provider)
                    && join.tried.len() + join.candidates.len() < invite::MAX_INVITE_CANDIDATES
                {
                    join.candidates.push_back(provider);
                }
            }
        }
        // Ogni server DHT restituisce tutti i provider che conosce: appena
        // ne arriva uno non serve interrogare anche i peer più lontani, che
        // in modalità client non rispondono e farebbero solo attendere.
        if !join.candidates.is_empty() {
            if let Some(mut query) = join
                .query
                .take()
                .and_then(|id| self.swarm.behaviour_mut().kad.query_mut(&id))
            {
                query.finish();
            }
        } else if last {
            join.query = None;
        }
        self.invite_next_candidate();
        Ok(LoopFlow::Continue)
    }

    /// Prova il prossimo provider del nameplate, oppure chiude la ricerca.
    pub(super) fn invite_next_candidate(&mut self) {
        let Some(join) = self.invite_join.as_mut() else {
            return;
        };
        if join.current.is_some() {
            return;
        }
        let Some(peer) = join.candidates.pop_front() else {
            if join.query.is_none() {
                let message = join.last_error.take().unwrap_or_else(|| {
                    "codice non trovato: controlla che sia giusto e che chi l'ha creato sia online"
                        .into()
                });
                self.invite_join = None;
                self.invite_failed(false, message);
            }
            return;
        };
        join.tried.insert(peer);
        join.current = Some(peer);
        let (session, request) = invite::JoinSession::start(join.code, peer, self.local_peer_id);
        join.session = Some(session);
        // La richiesta compone da sola il numero: indirizzi dalla ricerca DHT
        // in corso, più i circuiti sui relay configurati.
        for relay in &self.args.relays {
            if let Ok(route) = relay_route(relay, peer) {
                self.swarm.add_peer_address(peer, route);
            }
        }
        self.swarm
            .behaviour_mut()
            .invite
            .send_request(&peer, request);
    }

    pub(super) fn invite_candidate_failed(
        &mut self,
        peer: PeerId,
        reason: &str,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        if let Some(join) = self
            .invite_join
            .as_mut()
            .filter(|join| join.current == Some(peer))
        {
            join.current = None;
            join.session = None;
            join.card = None;
            join.last_error = Some(reason.to_owned());
            self.invite_next_candidate();
        }
        Ok(LoopFlow::Continue)
    }

    pub(super) fn on_invite_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<invite::InviteRequest, invite::InviteResponse>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                let (response, card) = self.answer_invite(peer, request);
                let finished = matches!(response, invite::InviteResponse::Finished);
                self.swarm
                    .behaviour_mut()
                    .invite
                    .send_response(channel, response)
                    .ok();
                if let (true, Some(card)) = (finished, card) {
                    // Il codice è usato: nessun altro può più provarci. Chi
                    // l'ha usato però non entra in rubrica da solo: il codice
                    // potrebbe essere stato letto da qualcun altro, quindi
                    // diventa una richiesta da accettare con nome e impronta.
                    self.stop_invite();
                    let name = card.name.clone();
                    self.ignored_contacts.remove(&peer);
                    self.peer_names.insert(peer, name.clone());
                    self.pending_contact_requests.insert(peer, name.clone());
                    self.pending_invite_cards.insert(peer, card);
                    let _ = self.events.send(ClientEvent::InviteCompleted {
                        peer_id: peer.to_string(),
                        name: name.clone(),
                        inviter: true,
                    });
                    let _ = self.events.send(ClientEvent::ContactRequest {
                        peer_id: peer.to_string(),
                        name,
                        fingerprint: peer_fingerprint(peer),
                        via_invite: true,
                    });
                }
            }
            request_response::Message::Response { response, .. } => {
                if !self
                    .invite_join
                    .as_ref()
                    .is_some_and(|join| join.current == Some(peer))
                {
                    return Ok(LoopFlow::Continue);
                }
                match response {
                    invite::InviteResponse::Started { message, card } => {
                        let Some(session) =
                            self.invite_join.as_mut().and_then(|j| j.session.take())
                        else {
                            return Ok(LoopFlow::Continue);
                        };
                        let own_card = self.own_invite_card()?;
                        let verified = session
                            .complete(&message, &card, &own_card)
                            .map_err(|error| error.to_string())
                            .and_then(|(bytes, finish)| {
                                let card = contacts::decode_invite_card(&bytes)
                                    .map_err(|error| error.to_string())?;
                                if card.peer_id != peer {
                                    return Err("la scheda non è di chi ha risposto".into());
                                }
                                Ok((card, finish))
                            });
                        match verified {
                            Ok((card, finish)) => {
                                // Chi invita è verificato: lo aggiungiamo subito,
                                // così la sua presence non diventa una richiesta.
                                if let Err(error) = self.add_invited_contact(card.clone()) {
                                    return self.invite_candidate_failed(peer, &error.to_string());
                                }
                                if let Some(join) = self.invite_join.as_mut() {
                                    join.card = Some(card);
                                }
                                self.swarm
                                    .behaviour_mut()
                                    .invite
                                    .send_request(&peer, finish);
                            }
                            Err(error) => return self.invite_candidate_failed(peer, &error),
                        }
                    }
                    invite::InviteResponse::Finished => {
                        let Some(card) = self.invite_join.take().and_then(|join| join.card) else {
                            return Ok(LoopFlow::Continue);
                        };
                        let _ = self.events.send(ClientEvent::InviteCompleted {
                            peer_id: peer.to_string(),
                            name: card.name,
                            inviter: false,
                        });
                        return self.on_connection_established(peer);
                    }
                    invite::InviteResponse::Rejected(reason) => {
                        return self.invite_candidate_failed(peer, &reason)
                    }
                }
            }
        }
        Ok(LoopFlow::Continue)
    }

    /// Lato di chi invita: risponde a `Start` e `Finish`. Con `Finished`
    /// restituisce anche la scheda verificata di chi ha usato il codice.
    pub(super) fn answer_invite(
        &mut self,
        peer: PeerId,
        request: invite::InviteRequest,
    ) -> (invite::InviteResponse, Option<contacts::InviteCard>) {
        let now = now_ms();
        let rejected = |reason: &str| (invite::InviteResponse::Rejected(reason.into()), None);
        if self.known_devices.contains_key(&peer) {
            return rejected("un tuo dispositivo non può essere un contatto");
        }
        if self
            .active_invite
            .as_ref()
            .is_none_or(|invite| invite.expired(now))
        {
            self.stop_invite();
            return rejected(invite::INVITE_EXPIRED);
        }
        match request {
            invite::InviteRequest::Start { nameplate, message } => {
                if self
                    .active_invite
                    .as_ref()
                    .is_some_and(|invite| invite.exhausted(now))
                {
                    self.stop_invite();
                    self.invite_failed(true, invite::INVITE_BURNED.into());
                    return rejected(invite::INVITE_EXPIRED);
                }
                let card = match self.own_invite_card() {
                    Ok(card) => card,
                    Err(error) => return rejected(&error.to_string()),
                };
                let local_peer_id = self.local_peer_id;
                let Some(active) = self.active_invite.as_mut() else {
                    return rejected(invite::INVITE_EXPIRED);
                };
                match active.start(local_peer_id, peer, nameplate, &message, &card, now) {
                    Ok((message, card)) => {
                        (invite::InviteResponse::Started { message, card }, None)
                    }
                    Err(error) => rejected(error),
                }
            }
            invite::InviteRequest::Finish { nameplate, card } => {
                let Some(active) = self.active_invite.as_mut() else {
                    return rejected(invite::INVITE_EXPIRED);
                };
                let card = active
                    .finish(peer, nameplate, &card, now)
                    .map_err(|error| error.to_string())
                    .and_then(|bytes| {
                        contacts::decode_invite_card(&bytes).map_err(|error| error.to_string())
                    });
                match card {
                    Ok(card) if card.peer_id == peer => {
                        (invite::InviteResponse::Finished, Some(card))
                    }
                    Ok(_) => rejected("la scheda non è di chi ha usato il codice"),
                    Err(error) => rejected(&error),
                }
            }
        }
    }

    /// Mette in rubrica un contatto arrivato con un invito e fissa subito la
    /// sua chiave ML-DSA, già verificata dalla firma della scheda.
    pub(super) fn add_invited_contact(
        &mut self,
        card: contacts::InviteCard,
    ) -> Result<(), Box<dyn Error>> {
        let peer = card.peer_id;
        let key = peer.to_string();
        store_invite_card(&self.history, &mut self.swarm, &card)?;
        self.history.allow_contact(&key)?;
        self.ignored_contacts.remove(&peer);
        self.pending_contact_requests.remove(&peer);
        self.peer_names.insert(peer, card.name.clone());
        self.known_contacts.insert(peer);
        let _ = self.events.send(ClientEvent::ContactUpdated {
            contact: ClientContact {
                peer_id: key,
                name: card.name,
                online: false,
                secure: false,
                fingerprint: peer_fingerprint(peer),
            },
        });
        Ok(())
    }

    pub(super) fn on_contact_command(
        &mut self,
        command: ClientCommand,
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
            pending_invite_cards,
            pending_accounts,
            reconnect_at,
            reconnect_attempts,
            known_contacts,
            contact_devices,
            sent_numbers,
            pending_handshakes,
            presence_status,
            sessions,
            peer_names,
            avatar_cache,
            wanted_avatars,
            attachment_receiver,
            outbox,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match command {
            ClientCommand::RenameContact { peer, name } => {
                match history.rename_contact(&peer.to_string(), &name) {
                    Ok(()) => {
                        let name = name.trim().to_owned();
                        peer_names.insert(peer, name.clone());
                        let _ = events.send(ClientEvent::ContactUpdated {
                            contact: ClientContact {
                                peer_id: peer.to_string(),
                                name,
                                online: contact_devices.online(peer, peers),
                                secure: contact_devices.secure(peer, sessions),
                                fingerprint: peer_fingerprint(peer),
                            },
                        });
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: error.to_string(),
                        });
                    }
                }
            }
            ClientCommand::ClearConversation { peer } => {
                let attachments = conversation_attachments(history, &peer.to_string());
                match history.clear_conversation(&peer.to_string()) {
                    Ok(()) => {
                        purge_attachments(history, &attachment_receiver.vault(), attachments);
                        let _ = events.send(ClientEvent::ConversationCleared {
                            peer_id: peer.to_string(),
                        });
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: error.to_string(),
                        });
                    }
                }
            }
            ClientCommand::DeleteContact { peer } => {
                let mut attachments = conversation_attachments(history, &peer.to_string());
                match history.delete_contact(&peer.to_string()) {
                    Ok(()) => {
                        avatar_cache.remove(&peer.to_string());
                        wanted_avatars.remove(&peer);
                        outbox.remove(&peer);
                        // Bloccare una persona blocca tutti i suoi dispositivi.
                        for device in contact_devices.forget(peer) {
                            attachments
                                .extend(conversation_attachments(history, &device.to_string()));
                            history.delete_contact(&device.to_string())?;
                            avatar_cache.remove(&device.to_string());
                            wanted_avatars.remove(&device);
                            outbox.remove(&device);
                            ignored_contacts.insert(device);
                            known_contacts.remove(&device);
                            peer_names.remove(&device);
                            peers.remove(&device);
                            sessions.remove(&device);
                            reconnect_at.remove(&device);
                            reconnect_attempts.remove(&device);
                            let _ = swarm.disconnect_peer_id(device);
                        }
                        ignored_contacts.insert(peer);
                        known_contacts.remove(&peer);
                        peer_names.remove(&peer);
                        peers.remove(&peer);
                        sessions.remove(&peer);
                        reconnect_at.remove(&peer);
                        reconnect_attempts.remove(&peer);
                        let _ = swarm.disconnect_peer_id(peer);
                        purge_attachments(history, &attachment_receiver.vault(), attachments);
                        let _ = events.send(ClientEvent::ContactRemoved {
                            peer_id: peer.to_string(),
                            reason: "deleted".into(),
                        });
                    }
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: error.to_string(),
                        });
                    }
                }
            }
            ClientCommand::AcceptContactRequest { peer } => {
                let invite_card = pending_invite_cards.remove(&peer);
                if let Some(name) = pending_contact_requests.remove(&peer) {
                    ignored_contacts.remove(&peer);
                    history.allow_contact(&peer.to_string())?;
                    history.ensure_contact(&peer.to_string(), &name, now_ms())?;
                    // Arrivato con il nostro codice: scheda già verificata,
                    // si fissa subito la sua chiave ML-DSA.
                    if let Some(card) = &invite_card {
                        store_invite_card(history, swarm, card)?;
                    }
                    // Approvata la persona, i suoi altri dispositivi non
                    // dovranno più chiedere.
                    if let Some(account) = pending_accounts.remove(&peer) {
                        if contact_devices.bind(peer, account.clone()) {
                            history.bind_contact_account(&peer.to_string(), &account, now_ms())?;
                        }
                    }
                    known_contacts.insert(peer);
                    peer_names.entry(peer).or_insert_with(|| name.clone());
                    peers.insert(peer);
                    let _ = events.send(ClientEvent::ContactUpdated {
                        contact: ClientContact {
                            peer_id: peer.to_string(),
                            name: peer_names.get(&peer).cloned().unwrap_or(name),
                            online: true,
                            secure: contact_devices.secure(peer, sessions),
                            fingerprint: peer_fingerprint(peer),
                        },
                    });
                    // Ricambia la presence e avvia il canale cifrato.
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
                    maybe_start_hybrid_handshake(
                        swarm,
                        pending_handshakes,
                        sessions,
                        local_peer_id,
                        peer,
                    );
                }
            }
            ClientCommand::RejectContactRequest { peer } => {
                pending_contact_requests.remove(&peer);
                pending_invite_cards.remove(&peer);
                pending_accounts.remove(&peer);
                // Il rifiuto resta dopo un riavvio e arriva agli altri
                // dispositivi: lo stesso sconosciuto non può richiedere di nuovo.
                history.delete_contact(&peer.to_string())?;
                ignored_contacts.insert(peer);
                known_contacts.remove(&peer);
                peers.remove(&peer);
                sessions.remove(&peer);
                let _ = swarm.disconnect_peer_id(peer);
                let _ = events.send(ClientEvent::ContactRemoved {
                    peer_id: peer.to_string(),
                    reason: "rejected".into(),
                });
            }
            ClientCommand::RequestPendingContactRequests => {
                // Gli eventi UI non vengono conservati da Tauri. Su mobile la
                // WebView può essere sospesa o ricreata mentre il nodo continua
                // a girare: ripubblica quindi le richieste ancora in attesa.
                for (peer, name) in pending_contact_requests.iter() {
                    let _ = events.send(ClientEvent::ContactRequest {
                        peer_id: peer.to_string(),
                        name: name.clone(),
                        fingerprint: peer_fingerprint(*peer),
                        via_invite: pending_invite_cards.contains_key(peer),
                    });
                }
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }
}
