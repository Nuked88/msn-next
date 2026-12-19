//! Blocco dell'app con PIN, impronta (mobile) e PIN di emergenza.
//!
//! Il PIN non viene mai salvato: `app-lock.json` contiene solo un hash
//! Argon2id con sale casuale. Lo stato "bloccato" vive qui nel processo, non
//! nella WebView, così ricaricare la pagina non sblocca l'app.
//!
//! Il PIN di emergenza sblocca in apparenza come quello normale, ma prima
//! cancella l'account da questo dispositivo (come "Disconnetti") e ne crea uno
//! nuovo con qualche chat finta. Ogni tentativo calcola sempre entrambi gli
//! hash e dura almeno `MIN_UNLOCK_TIME`, così il tempo non dice quale PIN è
//! stato inserito.
//!
//! Limite noto: è un blocco dell'interfaccia. Chi ha accesso ai file dell'app
//! e alle chiavi del sistema non passa da qui; la cronologia resta comunque
//! cifrata con la chiave dell'identità (SQLCipher).

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::NodeState;

const LOCK_FILE: &str = "app-lock.json";
const MIN_PIN_LEN: usize = 4;
const MAX_PIN_LEN: usize = 12;
/// Tentativi sbagliati prima che scatti l'attesa.
const FREE_ATTEMPTS: u32 = 5;
const MAX_WAIT_MS: u64 = 15 * 60 * 1000;
/// Durata di ogni tentativo col PIN, uguale per PIN giusto, sbagliato e di
/// emergenza: copre la cancellazione dell'account e la creazione delle chat
/// finte, così dal tempo non si capisce quale PIN è stato inserito.
const MIN_UNLOCK_TIME: Duration = Duration::from_millis(1500);
/// Ritardi di blocco automatico accettati (secondi in background).
const LOCK_AFTER_CHOICES: [u32; 5] = [0, 60, 300, 900, 3600];

#[derive(Clone, Serialize, Deserialize)]
struct PinHash {
    salt: String,
    hash: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockConfig {
    version: u8,
    pin: Option<PinHash>,
    duress: Option<PinHash>,
    biometric: bool,
    lock_after_secs: u32,
    failed_attempts: u32,
    blocked_until_ms: u64,
}

impl Default for LockConfig {
    fn default() -> Self {
        Self {
            version: 1,
            pin: None,
            duress: None,
            biometric: false,
            lock_after_secs: 60,
            failed_attempts: 0,
            blocked_until_ms: 0,
        }
    }
}

/// Stato in memoria: bloccato o no, e un lucchetto che serializza le
/// operazioni (due sblocchi in parallelo non devono saltare l'attesa).
pub struct AppLockState {
    locked: Mutex<bool>,
    busy: tokio::sync::Mutex<()>,
}

impl AppLockState {
    pub fn load(app: &AppHandle) -> Self {
        let enabled = data_dir(app)
            .ok()
            .and_then(|dir| read_config(&dir).ok())
            .is_some_and(|config| config.pin.is_some());
        Self {
            locked: Mutex::new(enabled),
            busy: tokio::sync::Mutex::new(()),
        }
    }

    fn is_locked(&self) -> bool {
        self.locked.lock().map(|locked| *locked).unwrap_or(true)
    }

    fn set_locked(&self, value: bool) {
        if let Ok(mut locked) = self.locked.lock() {
            *locked = value;
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockStatus {
    enabled: bool,
    locked: bool,
    biometric: bool,
    biometric_available: bool,
    lock_after_secs: u32,
    retry_after_ms: u64,
}

#[derive(Serialize, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub enum UnlockOutcome {
    /// Sbloccata: l'interfaccia toglie la schermata di blocco.
    Unlocked,
    /// Account sostituito: l'interfaccia deve ricaricarsi da capo.
    Restart,
}

#[derive(PartialEq, Debug)]
enum PinMatch {
    Normal,
    Duress,
    Wrong,
}

fn data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    app.path().app_data_dir().map_err(|error| error.to_string())
}

fn read_config(dir: &Path) -> Result<LockConfig, String> {
    match std::fs::read(dir.join(LOCK_FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "invalid app lock file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(LockConfig::default()),
        Err(error) => Err(error.to_string()),
    }
}

fn write_config(dir: &Path, config: &LockConfig) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec_pretty(config).map_err(|error| error.to_string())?;
    let temporary = dir.join(format!("{LOCK_FILE}.tmp"));
    std::fs::write(&temporary, bytes).map_err(|error| error.to_string())?;
    std::fs::rename(&temporary, dir.join(LOCK_FILE)).map_err(|error| error.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

fn validate_pin(pin: &str) -> Result<(), String> {
    if (MIN_PIN_LEN..=MAX_PIN_LEN).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(format!(
            "the PIN must be {MIN_PIN_LEN} to {MAX_PIN_LEN} digits"
        ))
    }
}

fn kdf() -> Argon2<'static> {
    // 32 MiB, 3 passate: qualche centinaio di ms anche su un telefono.
    let params = Params::new(32 * 1024, 3, 1, Some(32)).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn derive(pin: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // Con parametri e sale validi non fallisce; in caso contrario resta un
    // hash a zero che non corrisponde a nessun PIN salvato.
    let _ = kdf().hash_password_into(pin.as_bytes(), salt, &mut out);
    out
}

fn hash_pin(pin: &str) -> PinHash {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    PinHash {
        salt: BASE64.encode(salt),
        hash: BASE64.encode(derive(pin, &salt)),
    }
}

/// Un hash che nessun PIN può produrre, indistinguibile da uno vero: occupa
/// il posto del PIN di emergenza quando non è impostato, così chi legge
/// `app-lock.json` non può sapere se esiste.
fn placeholder_hash() -> PinHash {
    let mut salt = [0u8; 16];
    let mut hash = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut hash);
    PinHash {
        salt: BASE64.encode(salt),
        hash: BASE64.encode(hash),
    }
}

/// Confronta `pin` con un hash salvato. Senza hash calcola comunque la KDF su
/// un sale casuale, così il tempo non rivela se il PIN di emergenza esiste.
fn matches(pin: &str, stored: Option<&PinHash>) -> bool {
    let decoded = stored.and_then(|stored| {
        Some((
            BASE64.decode(&stored.salt).ok()?,
            BASE64.decode(&stored.hash).ok()?,
        ))
    });
    let (salt, expected) = decoded.unwrap_or_else(|| {
        let mut salt = vec![0u8; 16];
        OsRng.fill_bytes(&mut salt);
        (salt, Vec::new())
    });
    let actual = derive(pin, &salt);
    // blake3::Hash confronta in tempo costante.
    expected.len() == 32 && blake3::hash(&actual) == blake3::hash(&expected)
}

fn check_pin(config: &LockConfig, pin: &str) -> PinMatch {
    let normal = matches(pin, config.pin.as_ref());
    let duress = matches(pin, config.duress.as_ref());
    if normal {
        PinMatch::Normal
    } else if duress {
        PinMatch::Duress
    } else {
        PinMatch::Wrong
    }
}

fn retry_after(config: &LockConfig) -> u64 {
    config.blocked_until_ms.saturating_sub(now_ms())
}

fn register_failure(config: &mut LockConfig) {
    config.failed_attempts = config.failed_attempts.saturating_add(1);
    if config.failed_attempts >= FREE_ATTEMPTS {
        let doublings = (config.failed_attempts - FREE_ATTEMPTS).min(10);
        let wait = (30_000u64 << doublings).min(MAX_WAIT_MS);
        config.blocked_until_ms = now_ms() + wait;
    }
}

fn wrong_pin_error(config: &LockConfig) -> String {
    match retry_after(config) {
        0 => "wrong PIN".into(),
        wait => format!("wrong PIN; try again in {} seconds", wait.div_ceil(1000)),
    }
}

/// Verifica il PIN attuale per le modifiche nelle impostazioni (che si fanno
/// solo ad app sbloccata). Il PIN di emergenza qui vale come sbagliato.
fn require_current(dir: &Path, config: &mut LockConfig, current: &str) -> Result<(), String> {
    if retry_after(config) > 0 {
        return Err(wrong_pin_error(config));
    }
    if check_pin(config, current) == PinMatch::Normal {
        config.failed_attempts = 0;
        config.blocked_until_ms = 0;
        return Ok(());
    }
    register_failure(config);
    write_config(dir, config)?;
    Err(wrong_pin_error(config))
}

fn require_unlocked(lock: &AppLockState) -> Result<(), String> {
    if lock.is_locked() {
        Err("unlock the app first".into())
    } else {
        Ok(())
    }
}

fn biometric_available(app: &AppHandle) -> bool {
    #[cfg(mobile)]
    {
        use tauri_plugin_biometric::BiometricExt;
        app.biometric()
            .status()
            .map(|status| status.is_available)
            .unwrap_or(false)
    }
    #[cfg(not(mobile))]
    {
        let _ = app;
        false
    }
}

#[cfg(mobile)]
fn biometric_prompt(app: &AppHandle, reason: String, cancel: Option<String>) -> Result<(), String> {
    use tauri_plugin_biometric::{AuthOptions, BiometricExt};
    app.biometric()
        .authenticate(
            reason,
            AuthOptions {
                allow_device_credential: false,
                cancel_title: cancel,
                fallback_title: None,
                title: Some("msnnext".into()),
                subtitle: None,
                confirmation_required: Some(false),
            },
        )
        .map_err(|error| error.to_string())
}

#[cfg(not(mobile))]
fn biometric_prompt(
    _app: &AppHandle,
    _reason: String,
    _cancel: Option<String>,
) -> Result<(), String> {
    Err("fingerprint unlock is only available on mobile".into())
}

async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn app_lock_status(
    app: AppHandle,
    lock: State<'_, AppLockState>,
) -> Result<LockStatus, String> {
    let dir = data_dir(&app)?;
    let mut config = read_config(&dir)?;
    // File scritti da versioni precedenti: senza il campo si capiva che il
    // PIN di emergenza non c'era.
    if config.pin.is_some() && config.duress.is_none() {
        config.duress = Some(placeholder_hash());
        write_config(&dir, &config)?;
    }
    let probe = app.clone();
    let biometric_available = blocking(move || Ok(biometric_available(&probe))).await?;
    let enabled = config.pin.is_some();
    if !enabled {
        lock.set_locked(false);
    }
    Ok(LockStatus {
        enabled,
        locked: enabled && lock.is_locked(),
        biometric: config.biometric && biometric_available,
        biometric_available,
        lock_after_secs: config.lock_after_secs,
        retry_after_ms: retry_after(&config),
    })
}

#[tauri::command(async)]
pub fn app_lock_lock(app: AppHandle, lock: State<'_, AppLockState>) -> Result<bool, String> {
    let enabled = read_config(&data_dir(&app)?)?.pin.is_some();
    if enabled {
        lock.set_locked(true);
    }
    Ok(enabled)
}

/// Imposta o cambia il PIN. Per cambiarlo serve quello attuale.
#[tauri::command]
pub async fn app_lock_set_pin(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    current: Option<String>,
    pin: String,
) -> Result<(), String> {
    let _busy = lock.busy.lock().await;
    require_unlocked(&lock)?;
    validate_pin(&pin)?;
    let dir = data_dir(&app)?;
    blocking(move || {
        let mut config = read_config(&dir)?;
        if config.pin.is_some() {
            require_current(&dir, &mut config, current.as_deref().unwrap_or_default())?;
        }
        if matches(&pin, config.duress.as_ref()) {
            return Err("the PIN must differ from the emergency PIN".into());
        }
        config.pin = Some(hash_pin(&pin));
        if config.duress.is_none() {
            config.duress = Some(placeholder_hash());
        }
        write_config(&dir, &config)
    })
    .await
}

/// Toglie il blocco (e con lui PIN di emergenza e impronta).
#[tauri::command]
pub async fn app_lock_disable(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    current: String,
) -> Result<(), String> {
    let _busy = lock.busy.lock().await;
    require_unlocked(&lock)?;
    let dir = data_dir(&app)?;
    blocking(move || {
        let mut config = read_config(&dir)?;
        if config.pin.is_none() {
            return Ok(());
        }
        require_current(&dir, &mut config, &current)?;
        std::fs::remove_file(dir.join(LOCK_FILE)).map_err(|error| error.to_string())
    })
    .await?;
    lock.set_locked(false);
    Ok(())
}

/// Imposta (`Some`) o toglie (`None`) il PIN di emergenza.
#[tauri::command]
pub async fn app_lock_set_duress(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    current: String,
    duress: Option<String>,
) -> Result<(), String> {
    let _busy = lock.busy.lock().await;
    require_unlocked(&lock)?;
    if let Some(duress) = &duress {
        validate_pin(duress)?;
    }
    let dir = data_dir(&app)?;
    blocking(move || {
        let mut config = read_config(&dir)?;
        if config.pin.is_none() {
            return Err("set an app PIN first".into());
        }
        require_current(&dir, &mut config, &current)?;
        if duress.as_deref() == Some(current.as_str()) {
            return Err("the emergency PIN must differ from the app PIN".into());
        }
        // Togliere il PIN di emergenza lascia nel file un hash casuale: da
        // fuori non si distingue da uno impostato.
        config.duress = Some(duress.as_deref().map_or_else(placeholder_hash, hash_pin));
        write_config(&dir, &config)
    })
    .await
}

#[tauri::command]
pub async fn app_lock_set_options(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    biometric: bool,
    lock_after_secs: u32,
    reason: Option<String>,
    cancel: Option<String>,
) -> Result<(), String> {
    let _busy = lock.busy.lock().await;
    require_unlocked(&lock)?;
    if !LOCK_AFTER_CHOICES.contains(&lock_after_secs) {
        return Err("invalid lock delay".into());
    }
    let dir = data_dir(&app)?;
    let prompt_app = app.clone();
    blocking(move || {
        let mut config = read_config(&dir)?;
        if config.pin.is_none() {
            return Err("set an app PIN first".into());
        }
        // Prima di attivare l'impronta, l'utente la conferma una volta.
        if biometric && !config.biometric {
            biometric_prompt(
                &prompt_app,
                reason.unwrap_or_else(|| "msnnext".into()),
                cancel,
            )?;
        }
        config.biometric = biometric;
        config.lock_after_secs = lock_after_secs;
        write_config(&dir, &config)
    })
    .await
}

#[tauri::command]
pub async fn app_lock_unlock(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    pin: String,
    locale: Option<String>,
) -> Result<UnlockOutcome, String> {
    let _busy = lock.busy.lock().await;
    let started = Instant::now();
    let dir = data_dir(&app)?;
    let mut config = read_config(&dir)?;
    if config.pin.is_none() {
        lock.set_locked(false);
        return Ok(UnlockOutcome::Unlocked);
    }
    if retry_after(&config) > 0 {
        return Err(wrong_pin_error(&config));
    }
    let checked = config.clone();
    let result = blocking(move || Ok(check_pin(&checked, &pin))).await?;
    let outcome = match result {
        PinMatch::Normal => {
            config.failed_attempts = 0;
            config.blocked_until_ms = 0;
            write_config(&dir, &config)?;
            Ok(UnlockOutcome::Unlocked)
        }
        PinMatch::Duress => {
            let wipe_app = app.clone();
            let duress = config.clone();
            match blocking(move || {
                replace_with_decoy(&wipe_app, &duress, locale.as_deref().unwrap_or("en"))
            })
            .await
            {
                Ok(()) => Ok(UnlockOutcome::Restart),
                // Messaggio generico: non deve far capire cosa stava facendo.
                // Il file del blocco non è cambiato, quindi si può riprovare.
                Err(error) => {
                    log::warn!("app lock: {error}");
                    Err("unlock failed, try again".to_owned())
                }
            }
        }
        PinMatch::Wrong => {
            register_failure(&mut config);
            write_config(&dir, &config)?;
            Err(wrong_pin_error(&config))
        }
    };
    if outcome.is_ok() {
        lock.set_locked(false);
    }
    if let Some(rest) = MIN_UNLOCK_TIME.checked_sub(started.elapsed()) {
        tokio::time::sleep(rest).await;
    }
    outcome
}

#[tauri::command]
pub async fn app_lock_unlock_biometric(
    app: AppHandle,
    lock: State<'_, AppLockState>,
    reason: String,
    cancel: Option<String>,
) -> Result<(), String> {
    let _busy = lock.busy.lock().await;
    let dir = data_dir(&app)?;
    let config = read_config(&dir)?;
    if config.pin.is_none() {
        lock.set_locked(false);
        return Ok(());
    }
    if !config.biometric {
        return Err("fingerprint unlock is off".into());
    }
    let prompt_app = app.clone();
    blocking(move || biometric_prompt(&prompt_app, reason, cancel)).await?;
    lock.set_locked(false);
    Ok(())
}

/// Percorso del PIN di emergenza: cancella l'account come "Disconnetti",
/// tiene nome e immagine del profilo, crea un account nuovo con chat finte e
/// lascia il blocco con il PIN di emergenza come PIN normale.
fn replace_with_decoy(app: &AppHandle, config: &LockConfig, locale: &str) -> Result<(), String> {
    let dir = data_dir(app)?;
    let kept: Vec<(&str, Vec<u8>)> = ["profile.json", "profile-avatar.png"]
        .into_iter()
        .filter_map(|name| Some((name, std::fs::read(dir.join(name)).ok()?)))
        .collect();
    // Il nodo può metterci qualche secondo a fermarsi: si riprova prima di
    // arrendersi (al secondo giro il nodo non risulta più avviato).
    let mut erased = crate::account_logout(app.clone(), app.state::<NodeState>());
    for _ in 0..2 {
        if erased.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        erased = crate::account_logout(app.clone(), app.state::<NodeState>());
    }
    erased?;
    for (name, bytes) in &kept {
        std::fs::write(dir.join(name), bytes).map_err(|error| error.to_string())?;
    }
    let name = kept
        .iter()
        .find(|(file, _)| *file == "profile.json")
        .and_then(|(_, bytes)| serde_json::from_slice::<serde_json::Value>(bytes).ok())
        .and_then(|profile| profile.get("name")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| "msnnext".into());
    let identity = crate::desktop_identity(&dir)?;
    let client = msnnext_core::ClientConfig::desktop(name, dir.clone(), None, None)
        .and_then(|client| client.with_identity_bytes(identity.classic, identity.ml_dsa_seed))
        .map_err(|error| error.to_string())?;
    msnnext_core::seed_decoy_history(&client, locale).map_err(|error| error.to_string())?;
    write_config(&dir, &decoy_config(config))
}

/// Configurazione dopo il PIN di emergenza: quel PIN diventa il PIN normale.
/// Resta segnato anche come PIN di emergenza, così le impostazioni appaiono
/// identiche a prima; inserirlo di nuovo sblocca normalmente.
fn decoy_config(config: &LockConfig) -> LockConfig {
    LockConfig {
        pin: config.duress.clone(),
        duress: config.duress.clone(),
        failed_attempts: 0,
        blocked_until_ms: 0,
        ..config.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(pin: &str, duress: Option<&str>) -> LockConfig {
        LockConfig {
            pin: Some(hash_pin(pin)),
            duress: duress.map(hash_pin),
            ..LockConfig::default()
        }
    }

    #[test]
    fn pins_are_hashed_and_checked() {
        let config = config_with("1234", Some("9876"));
        let saved = serde_json::to_string(&config).unwrap();
        assert!(!saved.contains("1234") && !saved.contains("9876"));
        assert_eq!(check_pin(&config, "1234"), PinMatch::Normal);
        assert_eq!(check_pin(&config, "9876"), PinMatch::Duress);
        assert_eq!(check_pin(&config, "0000"), PinMatch::Wrong);
        assert_eq!(
            check_pin(&config_with("1234", None), "9876"),
            PinMatch::Wrong
        );
    }

    #[test]
    fn pin_format_is_digits_only() {
        assert!(validate_pin("1234").is_ok());
        assert!(validate_pin("123456789012").is_ok());
        assert!(validate_pin("123").is_err());
        assert!(validate_pin("1234567890123").is_err());
        assert!(validate_pin("12a4").is_err());
    }

    #[test]
    fn repeated_failures_add_a_growing_wait() {
        let mut config = LockConfig::default();
        for _ in 0..FREE_ATTEMPTS - 1 {
            register_failure(&mut config);
        }
        assert_eq!(retry_after(&config), 0);
        register_failure(&mut config);
        let first = retry_after(&config);
        assert!(first > 25_000 && first <= 30_000);
        register_failure(&mut config);
        assert!(retry_after(&config) > first);
        for _ in 0..40 {
            register_failure(&mut config);
        }
        assert!(retry_after(&config) <= MAX_WAIT_MS);
    }

    #[test]
    fn after_duress_the_emergency_pin_opens_the_decoy() {
        let decoy = decoy_config(&config_with("1234", Some("9876")));
        assert_eq!(check_pin(&decoy, "9876"), PinMatch::Normal);
        assert_eq!(check_pin(&decoy, "1234"), PinMatch::Wrong);
        assert!(decoy.duress.is_some());
    }

    #[test]
    fn config_survives_a_round_trip_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "msnnext-app-lock-{}-{}",
            std::process::id(),
            now_ms()
        ));
        assert!(read_config(&dir).unwrap().pin.is_none());
        write_config(&dir, &config_with("4321", None)).unwrap();
        let loaded = read_config(&dir).unwrap();
        assert_eq!(check_pin(&loaded, "4321"), PinMatch::Normal);
        std::fs::remove_dir_all(dir).ok();
    }
}
