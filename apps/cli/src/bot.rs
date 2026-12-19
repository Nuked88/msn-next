//! Modalità bot: `msnnext bot` fa girare un nodo completo (identità propria,
//! cifratura end-to-end come per qualunque contatto) e lo fa pilotare da un
//! altro programma con JSON, una riga per comando su stdin e una riga per
//! evento su stdout. I log vanno su stderr, così stdout resta solo JSON.
//!
//! I comandi sono un sottoinsieme di `ClientCommand` (vedi `BotCommand`), gli
//! eventi sono i `ClientEvent` così come li riceve l'app desktop.

use super::{parse_peer_id, run, ClientCommand, ClientConfig, ClientEvent};
use serde::Deserialize;
use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::mpsc,
};

/// Righe di comando più lunghe vengono scartate: nessun comando legittimo si
/// avvicina a questa misura (i file passano per percorso, non per contenuto).
const MAX_COMMAND_LINE: usize = 64 * 1024;

const USAGE: &str = "uso: msnnext bot [--data <cartella>] [--name <nome>] [--relay <multiaddr>] [--connect <multiaddr>] [--accept-contacts]";

#[derive(Debug, Deserialize, PartialEq)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum BotCommand {
    SendText {
        peer_id: String,
        text: String,
    },
    SendNudge {
        peer_id: String,
    },
    SendFile {
        peer_id: String,
        path: PathBuf,
    },
    SendGroupText {
        group_id: String,
        text: String,
    },
    SendGroupFile {
        group_id: String,
        path: PathBuf,
    },
    AcceptContact {
        peer_id: String,
    },
    RejectContact {
        peer_id: String,
    },
    DeleteContact {
        peer_id: String,
    },
    RenameContact {
        peer_id: String,
        name: String,
    },
    ImportContactLink {
        link: String,
    },
    RequestContactLink,
    RequestPendingContacts,
    CreateInvite,
    CancelInvite,
    JoinInvite {
        code: String,
    },
    AcceptAttachment {
        offer_id: u64,
    },
    RejectAttachment {
        offer_id: u64,
    },
    ExportAttachment {
        id: String,
        path: PathBuf,
    },
    SetAutoAcceptExtensions {
        extensions: Vec<String>,
    },
    SetStatus {
        status: String,
    },
    SetName {
        name: String,
    },
    /// Immagine del profilo da un file (viene ricodificata prima dell'invio);
    /// senza percorso la toglie.
    SetAvatar {
        path: Option<PathBuf>,
    },
    CreateEmoticon {
        path: PathBuf,
        trigger: String,
    },
    LeaveGroup {
        group_id: String,
    },
    Shutdown,
}

struct BotOptions {
    data: PathBuf,
    name: String,
    relay: Option<String>,
    connect: Option<String>,
    accept_contacts: bool,
}

fn parse_options<I: IntoIterator<Item = String>>(args: I) -> Result<BotOptions, String> {
    let mut options = BotOptions {
        data: PathBuf::from(".msnnext-bot"),
        name: "Bot".into(),
        relay: None,
        connect: None,
        accept_contacts: false,
    };
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--accept-contacts" => {
                options.accept_contacts = true;
                continue;
            }
            "--help" | "-h" => return Err(USAGE.into()),
            _ => {}
        }
        let value = args
            .next()
            .ok_or_else(|| format!("manca il valore per {flag}\n{USAGE}"))?;
        match flag.as_str() {
            "--data" => options.data = value.into(),
            "--name" => options.name = value,
            "--relay" => options.relay = Some(value),
            "--connect" => options.connect = Some(value),
            _ => return Err(format!("opzione sconosciuta: {flag}\n{USAGE}")),
        }
    }
    Ok(options)
}

/// Traduce un comando del bot in quello del nodo. `SetAvatar` tocca anche il
/// file dell'immagine del profilo, per questo serve la cartella dei dati.
fn translate(command: BotCommand, data: &Path) -> Result<ClientCommand, String> {
    let peer = |value: &str| parse_peer_id(value);
    Ok(match command {
        BotCommand::SendText { peer_id, text } => ClientCommand::SendText {
            peer: peer(&peer_id)?,
            text,
            reply_to: None,
        },
        BotCommand::SendNudge { peer_id } => ClientCommand::SendNudge {
            peer: peer(&peer_id)?,
        },
        BotCommand::SendFile { peer_id, path } => ClientCommand::SendFile {
            peer: peer(&peer_id)?,
            path,
        },
        BotCommand::SendGroupText { group_id, text } => ClientCommand::SendGroupText {
            group_id,
            text,
            reply_to: None,
        },
        BotCommand::SendGroupFile { group_id, path } => {
            ClientCommand::SendGroupFile { group_id, path }
        }
        BotCommand::AcceptContact { peer_id } => ClientCommand::AcceptContactRequest {
            peer: peer(&peer_id)?,
        },
        BotCommand::RejectContact { peer_id } => ClientCommand::RejectContactRequest {
            peer: peer(&peer_id)?,
        },
        BotCommand::DeleteContact { peer_id } => ClientCommand::DeleteContact {
            peer: peer(&peer_id)?,
        },
        BotCommand::RenameContact { peer_id, name } => ClientCommand::RenameContact {
            peer: peer(&peer_id)?,
            name,
        },
        BotCommand::ImportContactLink { link } => ClientCommand::ImportContactLink { link },
        BotCommand::RequestContactLink => ClientCommand::RequestContactLink,
        BotCommand::RequestPendingContacts => ClientCommand::RequestPendingContactRequests,
        BotCommand::CreateInvite => ClientCommand::CreateInvite,
        BotCommand::CancelInvite => ClientCommand::CancelInvite,
        BotCommand::JoinInvite { code } => ClientCommand::JoinInvite { code },
        BotCommand::AcceptAttachment { offer_id } => ClientCommand::AcceptAttachment { offer_id },
        BotCommand::RejectAttachment { offer_id } => ClientCommand::RejectAttachment { offer_id },
        BotCommand::ExportAttachment { id, path } => ClientCommand::ExportAttachment { id, path },
        BotCommand::SetAutoAcceptExtensions { extensions } => {
            ClientCommand::SetAutoAcceptExtensions { extensions }
        }
        BotCommand::SetStatus { status } => ClientCommand::SetPresenceStatus { status },
        BotCommand::SetName { name } => {
            let name = name.trim().to_owned();
            if name.is_empty() || name.len() > 64 {
                return Err("nome non valido".into());
            }
            ClientCommand::UpdateDisplayName { name }
        }
        BotCommand::SetAvatar { path } => {
            let target = avatar_path(data);
            match path {
                // Il nodo la decodifica e la ricodifica: qui basta copiarla.
                Some(path) => {
                    fs::copy(&path, &target)
                        .map_err(|error| format!("avatar {}: {error}", path.display()))?;
                }
                None => match fs::remove_file(&target) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(format!("avatar: {error}")),
                },
            }
            ClientCommand::RefreshAvatar
        }
        BotCommand::CreateEmoticon { path, trigger } => {
            ClientCommand::CreateEmoticon { path, trigger }
        }
        BotCommand::LeaveGroup { group_id } => ClientCommand::LeaveGroup { group_id },
        BotCommand::Shutdown => ClientCommand::Shutdown,
    })
}

fn avatar_path(data: &Path) -> PathBuf {
    data.join("profile-avatar.png")
}

/// Una riga di stdin → comando del nodo, o il messaggio d'errore da
/// restituire al bot come evento `error`.
fn parse_line(line: &str, data: &Path) -> Option<Result<ClientCommand, String>> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    if line.len() > MAX_COMMAND_LINE {
        return Some(Err("comando troppo lungo".into()));
    }
    Some(
        serde_json::from_str::<BotCommand>(line)
            .map_err(|error| format!("comando non valido: {error}"))
            .and_then(|command| translate(command, data)),
    )
}

fn write_event(event: &ClientEvent) {
    let Ok(line) = serde_json::to_string(event) else {
        return;
    };
    let mut stdout = std::io::stdout().lock();
    // Se chi ci guida ha chiuso stdout non c'è nessuno a cui dirlo.
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

/// Logger della modalità bot: tutto su stderr, stdout è riservato al JSON.
struct BotLogger;

impl log::Log for BotLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info && metadata.target().starts_with("msnnext")
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{}", record.args());
        }
    }

    fn flush(&self) {}
}

pub(crate) async fn run_bot<I: IntoIterator<Item = String>>(args: I) -> Result<(), Box<dyn Error>> {
    if log::set_logger(&BotLogger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    let options = parse_options(args)?;
    fs::create_dir_all(&options.data)?;
    let mut config = ClientConfig::desktop(
        options.name.clone(),
        options.data.clone(),
        options.connect.clone(),
        options.relay.clone(),
    )?;
    config.bot = true;

    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();

    let data = options.data.clone();
    let stdin_commands = command_tx.clone();
    // Lettura di stdin in un task a parte: quando chi ci guida chiude stdin
    // il nodo si spegne in modo ordinato.
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => match parse_line(&line, &data) {
                    Some(Ok(command)) => {
                        if stdin_commands.send(command).is_err() {
                            break;
                        }
                    }
                    Some(Err(message)) => {
                        write_event(&ClientEvent::Error { message });
                    }
                    None => {}
                },
                Ok(None) => break,
                Err(error) => {
                    log::warn!("lettura comandi interrotta: {error}");
                    break;
                }
            }
        }
        let _ = stdin_commands.send(ClientCommand::Shutdown);
    });

    // Gli eventi escono da un task a parte; il nodo gira qui (il suo errore
    // non è `Send`).
    let accept_contacts = options.accept_contacts;
    let forwarder = tokio::spawn(async move {
        while let Some(event) = event_rx.recv().await {
            if accept_contacts {
                if let ClientEvent::ContactRequest { peer_id, .. } = &event {
                    if let Ok(peer) = parse_peer_id(peer_id) {
                        let _ = command_tx.send(ClientCommand::AcceptContactRequest { peer });
                    }
                }
            }
            write_event(&event);
        }
    });
    let result = run(config, command_rx, event_tx).await;
    // `run` ha chiuso il canale: il task scrive gli ultimi eventi ed esce.
    let _ = forwarder.await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "12D3KooWCQBCLXYhjkhay3hXTrhrNF8ZjRLd8qHL2nD2iufais4k";

    #[test]
    fn parses_commands_into_node_commands() {
        let data = Path::new("/tmp/does-not-matter");
        let command = parse_line(
            &format!(r#"{{"type":"sendText","peerId":"{PEER}","text":"ciao"}}"#),
            data,
        )
        .unwrap()
        .unwrap();
        assert!(
            matches!(command, ClientCommand::SendText { peer, text, .. } if peer.to_string() == PEER && text == "ciao")
        );
        assert!(matches!(
            parse_line(r#"{"type":"acceptAttachment","offerId":7}"#, data),
            Some(Ok(ClientCommand::AcceptAttachment { offer_id: 7 }))
        ));
        assert!(matches!(
            parse_line(r#"{"type":"shutdown"}"#, data),
            Some(Ok(ClientCommand::Shutdown))
        ));
        assert!(parse_line("   ", data).is_none());
    }

    #[test]
    fn rejects_malformed_commands() {
        let data = Path::new("/tmp/does-not-matter");
        for line in [
            "not json",
            r#"{"type":"sendText","peerId":"nope","text":"x"}"#,
            r#"{"type":"launchMissiles"}"#,
            r#"{"type":"sendNudge","peerId":"x","extra":1}"#,
            r#"{"type":"setName","name":"   "}"#,
        ] {
            assert!(matches!(parse_line(line, data), Some(Err(_))), "{line}");
        }
        let long = format!(
            r#"{{"type":"sendText","peerId":"{PEER}","text":"{}"}}"#,
            "a".repeat(MAX_COMMAND_LINE)
        );
        assert!(matches!(parse_line(&long, data), Some(Err(_))));
    }

    #[test]
    fn set_avatar_copies_and_removes_the_profile_picture() {
        let dir = std::env::temp_dir().join(format!("msnnext-bot-avatar-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.png");
        fs::write(&source, b"png").unwrap();
        let line = format!(
            r#"{{"type":"setAvatar","path":{}}}"#,
            serde_json::to_string(&source).unwrap()
        );
        assert!(matches!(
            parse_line(&line, &dir),
            Some(Ok(ClientCommand::RefreshAvatar))
        ));
        assert_eq!(fs::read(avatar_path(&dir)).unwrap(), b"png");
        assert!(matches!(
            parse_line(r#"{"type":"setAvatar","path":null}"#, &dir),
            Some(Ok(ClientCommand::RefreshAvatar))
        ));
        assert!(!avatar_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn options_have_safe_defaults() {
        let options = parse_options(Vec::<String>::new()).unwrap();
        assert!(!options.accept_contacts);
        let options = parse_options(
            ["--name", "Meteo", "--accept-contacts", "--data", "/tmp/x"].map(String::from),
        )
        .unwrap();
        assert_eq!(options.name, "Meteo");
        assert!(options.accept_contacts);
        assert_eq!(options.data, PathBuf::from("/tmp/x"));
        assert!(parse_options(["--bogus".to_owned(), "1".to_owned()]).is_err());
    }
}
