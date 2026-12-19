//! Casella offline vista dal nodo: il client deposita sul relay i messaggi
//! per chi non è raggiungibile e ritira i propri; il relay li conserva
//! cifrati finché il destinatario non li conferma o scadono.

use super::*;
use mailbox::{MailboxRequest, MailboxResponse, MailboxSecret, StoredMessage};

/// Ogni quanto il nodo guarda se c'è da depositare o da ritirare.
pub(crate) const TICK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });
/// Dopo l'avvio si aspetta che i contatti online si colleghino prima di
/// depositare ciò che è rimasto in coda.
const STARTUP_GRACE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 20 });
/// Ritiro periodico, oltre a quello fatto appena il relay è raggiungibile.
const FETCH_EVERY: Duration = Duration::from_secs(10 * 60);
/// Depositi avviati per ogni giro, per non intasare il relay dopo una lunga
/// assenza di rete.
const PUTS_PER_TICK: usize = 20;
/// Dimensione massima di una risposta di ritiro.
const FETCH_BYTES: usize = 512 * 1024;
/// Relay: richieste accettate da un peer in un minuto.
const RELAY_REQUESTS_PER_MINUTE: u32 = 120;
const RELAY_EXPIRE_EVERY: Duration = Duration::from_secs(60 * 60);
/// Un messaggio più vecchio di così non viene accettato dalla casella.
const MAX_AGE_MS: u64 = history::MAILBOX_TTL_MS + 24 * 60 * 60 * 1000;
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;

pub(crate) struct State {
    /// L'utente usa la casella (sempre falso sul relay).
    enabled: bool,
    secrets: Vec<MailboxSecret>,
    started: Instant,
    /// Messaggi già depositati, per destinatario: `deposit_mark`.
    deposited: HashSet<[u8; 16]>,
    pending_puts: HashMap<request_response::OutboundRequestId, [u8; 16]>,
    pending_fetches: HashMap<request_response::OutboundRequestId, PeerId>,
    /// Relay collegati all'ultimo giro: uno nuovo fa partire un ritiro.
    connected: HashSet<PeerId>,
    fetch_due: HashSet<PeerId>,
    last_fetch: HashMap<PeerId, Instant>,
    /// Relay che non offrono la casella (versione vecchia): non si riprova.
    unsupported: HashSet<PeerId>,
    /// Relay: richieste per peer nel minuto corrente.
    rates: HashMap<PeerId, (Instant, u32)>,
    last_expire: Option<Instant>,
}

impl State {
    pub(crate) fn new(history: &History, enabled: bool) -> Result<Self, Box<dyn Error>> {
        let now = now_ms();
        let (secrets, deposited) = if enabled {
            (
                history.mailbox_secrets(now)?,
                history.mailbox_deposits(now)?.into_iter().collect(),
            )
        } else {
            (Vec::new(), HashSet::new())
        };
        Ok(Self {
            enabled,
            secrets,
            started: Instant::now(),
            deposited,
            pending_puts: HashMap::new(),
            pending_fetches: HashMap::new(),
            connected: HashSet::new(),
            fetch_due: HashSet::new(),
            last_fetch: HashMap::new(),
            unsupported: HashSet::new(),
            rates: HashMap::new(),
            last_expire: None,
        })
    }

    /// La chiave da annunciare ai contatti: quella più recente.
    pub(crate) fn public_key(&self) -> Option<MailboxKey> {
        self.secrets.first().and_then(|secret| secret.public().ok())
    }

    /// Relay: `peer` può fare un'altra richiesta in questo minuto?
    fn allow(&mut self, peer: PeerId) -> bool {
        let now = Instant::now();
        if self.rates.len() > 4096 {
            self.rates
                .retain(|_, (since, _)| now.duration_since(*since) < Duration::from_secs(60));
        }
        let (since, count) = self.rates.entry(peer).or_insert((now, 0));
        if now.duration_since(*since) >= Duration::from_secs(60) {
            (*since, *count) = (now, 0);
        }
        *count += 1;
        *count <= RELAY_REQUESTS_PER_MINUTE
    }
}

/// Ricorda (o dimentica) la chiave di casella che un dispositivo di un
/// contatto annuncia nella presence cifrata.
pub(crate) fn remember_key(
    history: &History,
    peer: PeerId,
    presence: &PresenceUpdate,
) -> Result<(), Box<dyn Error>> {
    let peer = peer.to_string();
    match &presence.mailbox {
        Some(key) if key.ml_kem.len() == ML_KEM_768_PUBLIC_KEY_BYTES => {
            if history.mailbox_key(&peer)?.as_ref() != Some(key) {
                history.save_mailbox_key(&peer, key)?;
            }
        }
        _ => history.forget_mailbox_key(&peer)?,
    }
    Ok(())
}

/// Segno di "già depositato" per un evento verso un dispositivo.
fn deposit_mark(target: PeerId, event: &ChatEvent) -> Option<[u8; 16]> {
    let id = outbox_id(event)?;
    let kind: u8 = match event {
        ChatEvent::Text(_) => 1,
        ChatEvent::GroupText(_) => 2,
        ChatEvent::GroupRelay(_) => 3,
        ChatEvent::GroupLeave(_) => 4,
        ChatEvent::DeleteMessage(_) => 5,
        ChatEvent::EditMessage(_) => 6,
        ChatEvent::Reaction(_) => 7,
        _ => return None,
    };
    let mut hasher = blake3::Hasher::new_derive_key("msnnext mailbox deposit v1");
    hasher.update(&target.to_bytes());
    hasher.update(&id);
    hasher.update(&[kind]);
    let mut mark = [0u8; 16];
    mark.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    Some(mark)
}

impl Node {
    pub(crate) fn on_mailbox_tick(&mut self) -> Result<LoopFlow, Box<dyn Error>> {
        if self.args.relay_server {
            let due = self
                .mailbox
                .last_expire
                .is_none_or(|last| last.elapsed() >= RELAY_EXPIRE_EVERY);
            if due {
                self.mailbox.last_expire = Some(Instant::now());
                self.history.mailbox_expire(now_ms())?;
            }
            return Ok(LoopFlow::Continue);
        }
        if !self.mailbox.enabled {
            return Ok(LoopFlow::Continue);
        }
        let mut relays = self
            .relay_addresses
            .keys()
            .copied()
            .filter(|relay| {
                self.swarm.is_connected(relay) && !self.mailbox.unsupported.contains(relay)
            })
            .collect::<Vec<_>>();
        relays.sort();
        for relay in &relays {
            if !self.mailbox.connected.contains(relay) {
                self.mailbox.fetch_due.insert(*relay);
            }
        }
        self.mailbox.connected = relays.iter().copied().collect();
        for relay in &relays {
            let waiting = self
                .mailbox
                .pending_fetches
                .values()
                .any(|pending| pending == relay);
            let due = self.mailbox.fetch_due.contains(relay)
                || self
                    .mailbox
                    .last_fetch
                    .get(relay)
                    .is_none_or(|last| last.elapsed() >= FETCH_EVERY);
            if due && !waiting {
                self.mailbox.fetch_due.remove(relay);
                self.mailbox.last_fetch.insert(*relay, Instant::now());
                let request = self
                    .swarm
                    .behaviour_mut()
                    .mailbox
                    .send_request(relay, MailboxRequest::Fetch);
                self.mailbox.pending_fetches.insert(request, *relay);
            }
        }
        if let Some(relay) = relays.first() {
            if self.mailbox.started.elapsed() >= STARTUP_GRACE {
                self.deposit_offline(*relay)?;
            }
        }
        Ok(LoopFlow::Continue)
    }

    /// Lascia sul relay ciò che è in coda per i contatti non collegati. Il
    /// messaggio resta anche in coda: se il contatto torna mentre siamo
    /// online lo riceve direttamente e scarta il doppione.
    fn deposit_offline(&mut self, relay: PeerId) -> Result<(), Box<dyn Error>> {
        let Node {
            contact_identity,
            ml_dsa_identity,
            history,
            swarm,
            peers,
            known_contacts,
            known_devices,
            contact_devices,
            outbox,
            mailbox,
            ..
        } = self;
        let mut budget = PUTS_PER_TICK.saturating_sub(mailbox.pending_puts.len());
        let mut keys = HashMap::<PeerId, Option<MailboxKey>>::new();
        for (contact, queue) in outbox.iter() {
            if budget == 0 {
                break;
            }
            if !known_contacts.contains(contact)
                || known_devices.contains_key(contact)
                || contact_devices.online(*contact, peers)
            {
                continue;
            }
            let targets = std::iter::once(*contact)
                .chain(contact_devices.devices(*contact))
                .collect::<Vec<_>>();
            for (event, _) in queue {
                for target in &targets {
                    let Some(mark) = deposit_mark(*target, event) else {
                        continue;
                    };
                    if budget == 0
                        || mailbox.deposited.contains(&mark)
                        || mailbox
                            .pending_puts
                            .values()
                            .any(|pending| *pending == mark)
                    {
                        continue;
                    }
                    let key = match keys.get(target) {
                        Some(key) => key.clone(),
                        None => {
                            let key = history.mailbox_key(&target.to_string())?;
                            keys.insert(*target, key.clone());
                            key
                        }
                    };
                    let Some(key) = key else {
                        continue;
                    };
                    let blob = match mailbox::seal(
                        contact_identity,
                        ml_dsa_identity,
                        *target,
                        &key,
                        event,
                        now_ms(),
                    ) {
                        Ok(blob) => blob,
                        Err(error) => {
                            // Troppo grande o chiave non valida: non si
                            // riprova a ogni giro, resta la consegna diretta.
                            log::warn!("messaggio non depositabile nella casella: {error}");
                            mailbox.deposited.insert(mark);
                            continue;
                        }
                    };
                    let request = swarm.behaviour_mut().mailbox.send_request(
                        &relay,
                        MailboxRequest::Put {
                            recipient: target.to_string(),
                            blob,
                        },
                    );
                    mailbox.pending_puts.insert(request, mark);
                    budget -= 1;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn on_mailbox_event(
        &mut self,
        event: request_response::Event<MailboxRequest, MailboxResponse>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        match event {
            request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let response = self.serve_mailbox(peer, request)?;
                self.swarm
                    .behaviour_mut()
                    .mailbox
                    .send_response(channel, response)
                    .ok();
            }
            request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(mark) = self.mailbox.pending_puts.remove(&request_id) {
                    match response {
                        MailboxResponse::Stored => {
                            self.mailbox.deposited.insert(mark);
                            self.history.record_mailbox_deposit(&mark, now_ms())?;
                        }
                        MailboxResponse::Rejected(reason) => {
                            // Casella piena o relay pieno: si riprova al
                            // prossimo avvio, non a ogni giro.
                            log::warn!("casella offline: deposito rifiutato ({reason})");
                            self.mailbox.deposited.insert(mark);
                        }
                        _ => {}
                    }
                } else if self.mailbox.pending_fetches.remove(&request_id).is_some() {
                    if let MailboxResponse::Messages(messages) = response {
                        self.collect_mailbox(peer, messages);
                    }
                }
            }
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                self.mailbox.pending_puts.remove(&request_id);
                self.mailbox.pending_fetches.remove(&request_id);
                if matches!(
                    error,
                    request_response::OutboundFailure::UnsupportedProtocols
                ) {
                    log::info!("il relay {peer} non offre la casella offline");
                    self.mailbox.unsupported.insert(peer);
                }
            }
            request_response::Event::InboundFailure { .. }
            | request_response::Event::ResponseSent { .. } => {}
        }
        Ok(LoopFlow::Continue)
    }

    /// Relay: risponde a una richiesta. Chi chiede è autenticato dalla
    /// connessione, quindi ognuno ritira e cancella solo la propria casella.
    fn serve_mailbox(
        &mut self,
        peer: PeerId,
        request: MailboxRequest,
    ) -> Result<MailboxResponse, Box<dyn Error>> {
        if !self.args.relay_server {
            return Ok(MailboxResponse::Rejected("non è un relay".into()));
        }
        if !self.mailbox.allow(peer) {
            return Ok(MailboxResponse::Rejected("troppe richieste".into()));
        }
        Ok(match request {
            MailboxRequest::Put { recipient, blob } => {
                if blob.is_empty()
                    || blob.len() > mailbox::MAX_BLOB_BYTES
                    || recipient.parse::<PeerId>().is_err()
                {
                    return Ok(MailboxResponse::Rejected("richiesta non valida".into()));
                }
                match self.history.mailbox_put(
                    &recipient,
                    &mailbox::blob_id(&blob),
                    &blob,
                    now_ms(),
                )? {
                    Ok(()) => MailboxResponse::Stored,
                    Err(reason) => MailboxResponse::Rejected(reason.into()),
                }
            }
            MailboxRequest::Fetch => MailboxResponse::Messages(
                self.history
                    .mailbox_fetch(&peer.to_string(), FETCH_BYTES)?
                    .into_iter()
                    .map(|(id, blob)| StoredMessage { id, blob })
                    .collect(),
            ),
            MailboxRequest::Ack { ids } => {
                if ids.len() > 4096 {
                    return Ok(MailboxResponse::Rejected("richiesta non valida".into()));
                }
                self.history.mailbox_ack(&peer.to_string(), &ids)?;
                MailboxResponse::Done
            }
        })
    }

    /// Apre ciò che il relay aveva per noi e lo conferma, così viene
    /// cancellato. Anche ciò che non si riesce ad aprire viene confermato:
    /// non diventerà leggibile riprovando.
    fn collect_mailbox(&mut self, relay: PeerId, messages: Vec<StoredMessage>) {
        if messages.is_empty() {
            return;
        }
        let mut ids = Vec::with_capacity(messages.len());
        for message in messages {
            ids.push(message.id);
            // Il relay potrebbe mandare di tutto: l'id deve essere quello
            // del contenuto e la dimensione nei limiti.
            if message.blob.len() > mailbox::MAX_BLOB_BYTES {
                continue;
            }
            if let Err(error) = self.accept_offline(&message.blob) {
                log::warn!("messaggio della casella scartato: {error}");
            }
        }
        self.swarm
            .behaviour_mut()
            .mailbox
            .send_request(&relay, MailboxRequest::Ack { ids });
        // Potrebbe essercene ancora: si richiede al prossimo giro.
        self.mailbox.fetch_due.insert(relay);
    }

    /// Un messaggio arrivato dalla casella passa gli stessi controlli di uno
    /// arrivato dal canale cifrato: mittente in rubrica, con la chiave
    /// ML-DSA già fissata, contenuto valido, niente doppioni.
    fn accept_offline(&mut self, blob: &[u8]) -> Result<(), Box<dyn Error>> {
        let Node {
            history,
            recent_events,
            ignored_contacts,
            local_peer_id,
            swarm,
            display_name,
            known_contacts,
            contact_devices,
            incoming_nudge_limits,
            notification_mutes,
            sent_numbers,
            pending_handshakes,
            outbox,
            pending_messages,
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
            mailbox,
            args,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        let opened = mailbox::open(&mailbox.secrets, local_peer_id, blob)?;
        let sender = opened.sender;
        let contact = contact_devices.canonical(sender);
        if ignored_contacts.contains(&sender) || ignored_contacts.contains(&contact) {
            return Err("contatto rimosso".into());
        }
        if !known_contacts.contains(&contact) || known_devices.contains_key(&sender) {
            return Err("mittente non in rubrica".into());
        }
        if history.pq_identity(&sender.to_string())?.as_deref()
            != Some(opened.ml_dsa_public_key.as_slice())
        {
            return Err("chiave ML-DSA del mittente non riconosciuta".into());
        }
        let now = now_ms();
        if now.saturating_sub(opened.sent_at_ms) > MAX_AGE_MS
            || opened.sent_at_ms > now.saturating_add(MAX_AGE_MS)
        {
            return Err("messaggio troppo vecchio".into());
        }
        let event = opened.event;
        if outbox_id(&event).is_none() {
            return Err("tipo di messaggio non ammesso nella casella".into());
        }
        validate_event(&event)?;
        if already_received(history, recent_events, contact, &event) {
            return Ok(());
        }
        let client_event = client_event_from_chat(
            contact,
            &event,
            "in",
            true,
            peer_names.get(&contact).map(String::as_str),
        );
        let response = receive_event(
            contact,
            &event,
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
        match response {
            ProtocolResponse::Ack => {}
            ProtocolResponse::Rejected(reason) => return Err(reason.into()),
            _ => return Ok(()),
        }
        if let Some(event) = client_event {
            let _ = events.send(event);
        }
        recent_events.remember(contact, &event);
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
        match &event {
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
            event @ (ChatEvent::EditMessage(_) | ChatEvent::Reaction(_)) => {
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
        Ok(())
    }
}
