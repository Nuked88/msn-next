//! Allegati tra i propri dispositivi. La cronologia si sincronizza, i file
//! no: quando se ne apre uno che qui manca lo si chiede, pezzo per pezzo, a
//! un altro nostro dispositivo collegato, dentro il canale sigillato con la
//! chiave dell'account.

use super::*;
use devices::{DeviceRequest, DeviceResponse};

/// Allegati richiesti insieme; gli altri aspettano in coda.
const MAX_ACTIVE: usize = 3;
const MAX_QUEUED: usize = 64;
/// Dopo un tentativo fallito non si richiede lo stesso file per un po'.
const RETRY_AFTER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 * 60 });

/// Il comando dell'interfaccia da ripetere quando il file è arrivato.
#[derive(Clone)]
pub(crate) enum Retry {
    Read {
        id: String,
        mime: String,
        thumbnail: bool,
    },
    Export {
        id: String,
        path: PathBuf,
    },
}

impl Retry {
    /// Il comando è l'apertura o l'esportazione di un allegato?
    pub(crate) fn of(command: &ClientCommand) -> Option<([u8; 32], Self)> {
        let retry = match command {
            ClientCommand::ReadAttachment {
                id,
                mime,
                thumbnail,
            } => Self::Read {
                id: id.clone(),
                mime: mime.clone(),
                thumbnail: *thumbnail,
            },
            ClientCommand::ExportAttachment { id, path } => Self::Export {
                id: id.clone(),
                path: path.clone(),
            },
            _ => return None,
        };
        let (Self::Read { id, .. } | Self::Export { id, .. }) = &retry;
        Some((parse_asset_id(id).ok()?, retry))
    }

    fn command(self) -> ClientCommand {
        match self {
            Self::Read {
                id,
                mime,
                thumbnail,
            } => ClientCommand::ReadAttachment {
                id,
                mime,
                thumbnail,
            },
            Self::Export { id, path } => ClientCommand::ExportAttachment { id, path },
        }
    }
}

struct Pull {
    device: PeerId,
    tried: HashSet<PeerId>,
    missing: VecDeque<u32>,
    /// Comandi dell'interfaccia da ripetere quando il file è arrivato.
    retry: Vec<Retry>,
}

#[derive(Default)]
pub(crate) struct State {
    active: HashMap<[u8; 32], Pull>,
    requests: HashMap<request_response::OutboundRequestId, [u8; 32]>,
    queue: VecDeque<([u8; 32], Retry)>,
    finalizing: HashMap<[u8; 32], Vec<Retry>>,
    failed: HashMap<[u8; 32], Instant>,
    /// Richieste cadute (dispositivo sparito): riprese al prossimo giro.
    lost: Vec<[u8; 32]>,
}

impl State {
    /// Una richiesta in uscita non è arrivata: è una delle nostre?
    pub(crate) fn request_failed(&mut self, request: &request_response::OutboundRequestId) -> bool {
        match self.requests.remove(request) {
            Some(id) => {
                self.lost.push(id);
                true
            }
            None => false,
        }
    }

    pub(crate) fn owns(&self, request: &request_response::OutboundRequestId) -> bool {
        self.requests.contains_key(request)
    }
}

/// Risposta a un nostro dispositivo che chiede un allegato.
pub(crate) fn serve(
    vault: &attachments::Vault,
    id: [u8; 32],
    index: Option<u32>,
) -> DeviceResponse {
    let result = match index {
        None => vault.manifest(&id).map(DeviceResponse::AttachmentManifest),
        Some(index) => vault.chunk(&id, index).map(DeviceResponse::AttachmentChunk),
    };
    result.unwrap_or_else(|error| DeviceResponse::Rejected(error.to_string()))
}

impl Node {
    /// Se l'allegato manca qui e un nostro dispositivo è collegato, lo chiede
    /// e ripete `retry` all'arrivo. `false`: niente da fare, vale il solito
    /// percorso (file presente, oppure nessuno a cui chiederlo).
    pub(crate) fn pull_if_missing(&mut self, id: [u8; 32], retry: Retry) -> bool {
        if self.attachment_receiver.vault().has(&id) || self.online_devices.is_empty() {
            return false;
        }
        if self
            .pulls
            .failed
            .get(&id)
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            return false;
        }
        if let Some(pull) = self.pulls.active.get_mut(&id) {
            pull.retry.push(retry);
            return true;
        }
        if let Some(waiting) = self.pulls.finalizing.get_mut(&id) {
            waiting.push(retry);
            return true;
        }
        if self.pulls.active.len() >= MAX_ACTIVE {
            if self.pulls.queue.len() >= MAX_QUEUED {
                return false;
            }
            self.pulls.queue.push_back((id, retry));
            return true;
        }
        self.start_pull(id, vec![retry], HashSet::new())
    }

    fn start_pull(&mut self, id: [u8; 32], retry: Vec<Retry>, tried: HashSet<PeerId>) -> bool {
        let mut candidates = self
            .online_devices
            .iter()
            .copied()
            .filter(|device| !tried.contains(device))
            .collect::<Vec<_>>();
        candidates.sort();
        let Some(device) = candidates.first().copied() else {
            return false;
        };
        let mut tried = tried;
        tried.insert(device);
        self.pulls.active.insert(
            id,
            Pull {
                device,
                tried,
                missing: VecDeque::new(),
                retry,
            },
        );
        self.send_pull_request(id, device, None);
        true
    }

    fn send_pull_request(&mut self, id: [u8; 32], device: PeerId, index: Option<u32>) {
        match devices::seal(
            &self.account_key,
            &DeviceRequest::FetchAttachment { id, index },
        ) {
            Ok(sealed) => {
                let request = self
                    .swarm
                    .behaviour_mut()
                    .devices
                    .send_request(&device, sealed);
                self.pulls.requests.insert(request, id);
            }
            Err(error) => {
                log::warn!("richiesta allegato non inviabile: {error}");
                self.pulls.lost.push(id);
            }
        }
    }

    /// Risposta di un nostro dispositivo a una richiesta di allegato.
    pub(crate) fn on_pull_response(
        &mut self,
        peer: PeerId,
        request: request_response::OutboundRequestId,
        response: &SealedDeviceMessage,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Some(id) = self.pulls.requests.remove(&request) else {
            return Ok(LoopFlow::Continue);
        };
        let expected = self.pulls.active.get(&id).map(|pull| pull.device);
        if expected != Some(peer) {
            return Ok(LoopFlow::Continue);
        }
        match devices::open::<DeviceResponse>(&self.account_key, response) {
            Ok(DeviceResponse::AttachmentManifest(manifest)) if manifest.attachment_id == id => {
                match self.attachment_receiver.accept_offer(manifest) {
                    Ok((_, Some(attachments::Completion::Ready(_)))) => self.pull_done(id, true)?,
                    Ok((_, Some(attachments::Completion::Finalize(job)))) => {
                        self.finalize_pull(id, peer, job)
                    }
                    Ok((missing, None)) => {
                        let mut missing = missing.into_iter().collect::<VecDeque<_>>();
                        let first = missing.pop_front();
                        if let Some(pull) = self.pulls.active.get_mut(&id) {
                            pull.missing = missing;
                        }
                        self.send_pull_request(id, peer, first);
                    }
                    Err(error) => {
                        log::warn!("allegato da un nostro dispositivo non accettato: {error}");
                        self.pull_next_device(id)?;
                    }
                }
            }
            Ok(DeviceResponse::AttachmentChunk(chunk)) if chunk.attachment_id == id => {
                match self.attachment_receiver.accept_chunk(&chunk) {
                    Ok(Some(job)) => self.finalize_pull(id, peer, job),
                    Ok(None) => {
                        let next = self
                            .pulls
                            .active
                            .get_mut(&id)
                            .and_then(|pull| pull.missing.pop_front());
                        match next {
                            Some(index) => self.send_pull_request(id, peer, Some(index)),
                            None => self.pull_next_device(id)?,
                        }
                    }
                    Err(error) => {
                        log::warn!("pezzo di allegato non valido da {peer}: {error}");
                        self.attachment_receiver.cancel(&id);
                        self.pull_next_device(id)?;
                    }
                }
            }
            // Quel dispositivo non ha il file (o non conosce la richiesta).
            _ => self.pull_next_device(id)?,
        }
        Ok(LoopFlow::Continue)
    }

    fn finalize_pull(&mut self, id: [u8; 32], device: PeerId, job: attachments::FinalizeJob) {
        let retry = self
            .pulls
            .active
            .remove(&id)
            .map(|pull| pull.retry)
            .unwrap_or_default();
        self.pulls.finalizing.insert(id, retry);
        spawn_finalize(&self.vault_jobs_tx, device, job);
    }

    /// Il file ricostruito è stato verificato (o scartato): è uno dei nostri?
    pub(crate) fn on_pull_finalized(
        &mut self,
        done: &VaultJobDone,
    ) -> Result<bool, Box<dyn Error>> {
        let Some(retry) = self.pulls.finalizing.remove(&done.id) else {
            return Ok(false);
        };
        if done.result.is_err() {
            self.pulls.failed.insert(done.id, Instant::now());
        }
        self.rerun(retry)?;
        self.start_queued()?;
        Ok(true)
    }

    fn pull_next_device(&mut self, id: [u8; 32]) -> Result<(), Box<dyn Error>> {
        let Some(pull) = self.pulls.active.remove(&id) else {
            return Ok(());
        };
        if self.start_pull(id, pull.retry.clone(), pull.tried) {
            return Ok(());
        }
        self.pulls.active.insert(
            id,
            Pull {
                device: pull.device,
                tried: HashSet::new(),
                missing: VecDeque::new(),
                retry: pull.retry,
            },
        );
        self.pull_done(id, false)
    }

    fn pull_done(&mut self, id: [u8; 32], found: bool) -> Result<(), Box<dyn Error>> {
        let retry = self
            .pulls
            .active
            .remove(&id)
            .map(|pull| pull.retry)
            .unwrap_or_default();
        if !found {
            // Nessun dispositivo collegato ce l'ha: i comandi ripetuti
            // finiscono nel percorso normale e l'utente vede il solito avviso.
            self.pulls.failed.insert(id, Instant::now());
        }
        self.rerun(retry)?;
        self.start_queued()
    }

    fn rerun(&mut self, commands: Vec<Retry>) -> Result<(), Box<dyn Error>> {
        for command in commands {
            self.on_attachment_command(command.command())?;
        }
        Ok(())
    }

    fn start_queued(&mut self) -> Result<(), Box<dyn Error>> {
        while self.pulls.active.len() < MAX_ACTIVE {
            let Some((id, command)) = self.pulls.queue.pop_front() else {
                break;
            };
            if !self.pull_if_missing(id, command.clone()) {
                self.on_attachment_command(command.command())?;
            }
        }
        Ok(())
    }

    /// Riprende, con un altro dispositivo, le richieste rimaste senza risposta.
    pub(crate) fn retry_lost_pulls(&mut self) -> Result<(), Box<dyn Error>> {
        for id in std::mem::take(&mut self.pulls.lost) {
            self.pull_next_device(id)?;
        }
        Ok(())
    }
}
