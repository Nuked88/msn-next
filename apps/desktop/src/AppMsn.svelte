<script lang="ts">
  import {
    BUILTIN_EMOTICONS,
    formatBytes,
    parseExtensions,
    prepareMessageText,
    prependOlderMessages,
    restoreSlots,
    textParts,
    type Emoticon,
    type PreparedMessage,
    type MessagePart as MessagePartOf,
  } from './lib/messages'
  import { clockTime, dateFormat, sameLocalDay } from './lib/time'
  import { looksLikeMarkdown, markdownToPlain, parseMarkdown, type Block, type Inline } from './lib/markdown'
  import { version as packageVersion } from '../package.json'
  import { invoke, isTauri } from '@tauri-apps/api/core'
  import { getVersion } from '@tauri-apps/api/app'
  import { listen, type UnlistenFn } from '@tauri-apps/api/event'
  import { getCurrentWebview } from '@tauri-apps/api/webview'
  import { getCurrentWindow, UserAttentionType } from '@tauri-apps/api/window'
  import { Image } from '@tauri-apps/api/image'
  import { PhysicalPosition } from '@tauri-apps/api/dpi'
  import { scan, Format, checkPermissions as checkCameraPermission, requestPermissions as requestCameraPermission } from '@tauri-apps/plugin-barcode-scanner'
  import { getCurrent as getDeepLinks, onOpenUrl } from '@tauri-apps/plugin-deep-link'
  import { isPermissionGranted, requestPermission, sendNotification } from '@tauri-apps/plugin-notification'
  import { relaunch } from '@tauri-apps/plugin-process'
  import { check, type Update } from '@tauri-apps/plugin-updater'
  import QRCode from 'qrcode'
  import { sounds } from './lib/sounds'
  import { STANDARD_EMOJI_GROUPS } from './lib/standardEmoji'
  import { setNativeBackdrop } from './lib/nativeInsets'
  import AppLock from './lib/AppLock.svelte'
  import LockWindowBar from './lib/LockWindowBar.svelte'
  import AppLockSettings from './lib/AppLockSettings.svelte'
  import { disabledLockStatus, shouldLockAfter, type LockStatus, type UnlockOutcome } from './lib/appLock'
  import { t, locale, available as availableLocales } from './lib/i18n'
  import { onMount, tick } from 'svelte'
  import {
    Activity,
    BellOff,
    Camera,
    CheckCircle2,
    Copy,
    Database,
    Download,
    ExternalLink,
    Info,
    Link2,
    LogOut,
    LockKeyhole,
    ArrowLeft,
    UserRoundX,
    Bell,
    Ellipsis,
    EllipsisVertical,
    SquarePen,
    Check,
    CheckCheck,
    MessageCircleMore,
    PanelLeftClose,
    PanelLeftOpen,
    Minus,
    Monitor,
    Moon,
    Palette,
    Paperclip,
    Pencil,
    Delete,
    Keyboard,
    Plus,
    QrCode,
    Radio,
    RefreshCw,
    Reply,
    Send,
    Settings,
    Share2,
    ShieldAlert,
    ShieldCheck,
    ShieldOff,
    Ban,
    Smile,
    Sparkles,
    Square,
    Sun,
    Trash2,
    TriangleAlert,
    Upload,
    UserRound,
    UserRoundPlus,
    UsersRound,
    WifiOff,
    X,
    Zap,
  } from '@lucide/svelte'

  import type {
    AndroidUpdate,
    AndroidUpdateProgress,
    ChatMessage,
    ClientEmoticon,
    ClientEmoticonSpan,
    ClientEvent,
    ClientExtras,
    ClientGroupMessage,
    ClientMessage,
    Contact,
    DeviceLinkPreview,
    GroupBan,
    GroupChat,
    IncomingAttachmentOffer,
    LinkedDevice,
    MessagePart,
    MessageReaction,
    MessageReply,
    Profile,
    SearchHit,
    SettingsSection,
    Theme,
    UpdateCandidate,
    UpdateStatus,
  } from './lib/types'

  /** Limite del protocollo per un messaggio di testo (crates/protocol MAX_TEXT_BYTES). */
  const MAX_TEXT_BYTES = 16_384

  const emoticons = BUILTIN_EMOTICONS
  // Le bandiere su Windows non hanno glifo (Segoe UI Emoji mostra due lettere).
  const standardEmojiGroups = typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent)
    ? STANDARD_EMOJI_GROUPS.filter((group) => group.key !== 'flags')
    : STANDARD_EMOJI_GROUPS

  const appWindow = isTauri() ? getCurrentWindow() : null
  const isMobile = typeof navigator !== 'undefined' && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent)
  // Su Android l'updater Tauri non installa: l'APK passa dai comandi android_update_*.
  const isAndroid = typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent)
  const updatesSupported = !isMobile || isAndroid

  // Angoli finestra arrotondati solo su desktop (su mobile è fullscreen). Va
  // impostato subito (non in onMount) così il contenuto è già ritagliato al
  // primo paint, altrimenti il body opaco squadrato buca l'arrotondamento.
  if (typeof document !== 'undefined' && typeof navigator !== 'undefined'
      && !/Android|iPhone|iPad|iPod/i.test(navigator.userAgent)) {
    document.documentElement.classList.add('desktop')
  }

  const securityIntroKey = 'msnnext-security-intro-v1'
  const notificationMutesKey = 'msnnext-notification-mutes-v1'
  const lastUpdateCheckKey = 'msnnext-update-last-check-v1'
  const effectsSoundsKey = 'msnnext-effects-sounds-v1'
  const updateCheckIntervalMs = 5 * 60 * 60 * 1000

  // Master toggle for message/sign-in effect sounds (nudge keeps its own setting).
  let effectsSounds = typeof localStorage === 'undefined'
    ? true
    : localStorage.getItem(effectsSoundsKey) !== '0'
  $: if (typeof localStorage !== 'undefined') localStorage.setItem(effectsSoundsKey, effectsSounds ? '1' : '0')

  // Notifiche di sistema (desktop + Android), disabilitabili.
  const notificationsEnabledKey = 'msnnext-notifications-v1'
  let notificationsEnabled = typeof localStorage === 'undefined'
    ? true
    : localStorage.getItem(notificationsEnabledKey) !== '0'
  $: if (typeof localStorage !== 'undefined') localStorage.setItem(notificationsEnabledKey, notificationsEnabled ? '1' : '0')
  let notifPermissionGranted = false

  async function ensureNotifPermission(): Promise<boolean> {
    if (!isTauri()) return false
    if (notifPermissionGranted) return true
    try {
      notifPermissionGranted = await isPermissionGranted()
      if (!notifPermissionGranted) notifPermissionGranted = (await requestPermission()) === 'granted'
    } catch { notifPermissionGranted = false }
    return notifPermissionGranted
  }

  // Privacy di default: la notifica dice solo "N nuovi messaggi", senza
  // mittente né testo (visibili sulla schermata di blocco). Opt-in nei settings.
  const notificationContentKey = 'msnnext-notification-content-v1'
  const privateNotificationId = 1
  let notificationShowContent = typeof localStorage !== 'undefined'
    && localStorage.getItem(notificationContentKey) === '1'
  $: if (typeof localStorage !== 'undefined') localStorage.setItem(notificationContentKey, notificationShowContent ? '1' : '0')
  let privateNotificationCount = 0

  async function osNotify(title: string, body: string) {
    if (!notificationsEnabled) return
    if (!(await ensureNotifPermission())) return
    try {
      if (notificationShowContent && !appLocked) {
        sendNotification({ title, body })
      } else {
        // Stesso id: su Android la notifica precedente viene sostituita.
        privateNotificationCount += 1
        sendNotification({
          id: privateNotificationId,
          title: 'msnnext',
          body: privateNotificationCount === 1
            ? $t('notif.privateOne')
            : $t('notif.privateMany', { count: privateNotificationCount }),
        })
      }
    } catch (error) { console.warn('notifica non inviata', error) }
  }

  // Android: chiede i permessi runtime (notifiche, fotocamera per i QR) una
  // sola volta al primo avvio, invece che al primo uso.
  const mobilePermissionsAskedKey = 'msnnext-mobile-permissions-v1'
  async function requestMobilePermissionsOnce() {
    if (!isMobile || !isTauri()) return
    if (localStorage.getItem(mobilePermissionsAskedKey) === '1') return
    localStorage.setItem(mobilePermissionsAskedKey, '1')
    if (notificationsEnabled) await ensureNotifPermission()
    try {
      if ((await checkCameraPermission()) !== 'granted') await requestCameraPermission()
    } catch (error) { console.warn('permesso fotocamera non richiesto', error) }
  }

  // Auto-accept media: estensioni consentite (stringa comma/spazio separata).
  const autoAcceptExtKey = 'msnnext-auto-accept-ext-v1'
  const autoAcceptAllKey = 'msnnext-auto-accept-all-v1'
  let autoAcceptExtensions = typeof localStorage === 'undefined'
    ? ''
    : (localStorage.getItem(autoAcceptExtKey) || '')
  let autoAcceptAll = typeof localStorage !== 'undefined' && localStorage.getItem(autoAcceptAllKey) === '1'
  async function applyAutoAccept() {
    if (!isTauri()) return
    const extensions = autoAcceptAll ? ['*'] : parseExtensions(autoAcceptExtensions)
    try { await invoke('node_set_auto_accept_extensions', { extensions }) }
    catch (error) { console.warn('auto-accept non impostato', error) }
  }
  $: {
    autoAcceptExtensions
    autoAcceptAll
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(autoAcceptExtKey, autoAcceptExtensions)
      localStorage.setItem(autoAcceptAllKey, autoAcceptAll ? '1' : '0')
    }
    void applyAutoAccept()
  }

  function loadNotificationMutes() {
    if (typeof localStorage === 'undefined') return {} as Record<string, number>
    try {
      const parsed = JSON.parse(localStorage.getItem(notificationMutesKey) || '{}') as Record<string, unknown>
      return Object.fromEntries(Object.entries(parsed).filter(([, until]) =>
        typeof until === 'number' && (until === -1 || until > Date.now())
      )) as Record<string, number>
    } catch {
      return {} as Record<string, number>
    }
  }

  function dragWindow(event: MouseEvent) {
    if (event.button === 0 && !(event.target as HTMLElement).closest('button')) void appWindow?.startDragging()
  }

  function maximizeWindow(event: MouseEvent) {
    if (!(event.target as HTMLElement).closest('button')) void appWindow?.toggleMaximize()
  }

  const savedTheme = typeof localStorage === 'undefined' ? null : localStorage.getItem('msnnext-theme')
  let theme: Theme = savedTheme === 'light' || savedTheme === 'dark' || savedTheme === 'system'
    ? savedTheme
    : 'system'
  const palettes = ['classic', 'aurora', 'emerald', 'sunset', 'rose', 'graphite'] as const
  type Palette = (typeof palettes)[number]
  const savedPalette = typeof localStorage === 'undefined' ? null : localStorage.getItem('msnnext-palette')
  let palette: Palette = palettes.includes(savedPalette as Palette) ? savedPalette as Palette : 'classic'
  let displayName = typeof localStorage === 'undefined'
    ? 'Amico'
    : localStorage.getItem('msnnext-name') || 'Amico'
  let directAddress = ''
  let relayAddress = ''
  // "Nascondi il mio IP": scelta di questo dispositivo, vale dal prossimo avvio.
  const hideIpKey = 'msnnext-hide-ip-v1'
  let hideIp = typeof localStorage !== 'undefined' && localStorage.getItem(hideIpKey) === '1'
  $: if (typeof localStorage !== 'undefined') localStorage.setItem(hideIpKey, hideIp ? '1' : '0')
  // Android: servizio in primo piano che tiene collegata l'app in background.
  // La scelta vive nel lato nativo (MainActivity), che avvia il servizio.
  type BackgroundBridge = { isEnabled?: () => boolean; setEnabled?: (enabled: boolean) => void }
  const backgroundBridge = (): BackgroundBridge | undefined =>
    typeof window === 'undefined' ? undefined : (window as unknown as { MsnNativeBackground?: BackgroundBridge }).MsnNativeBackground
  const backgroundSupported = isAndroid && !!backgroundBridge()?.setEnabled
  let stayConnected = backgroundSupported ? backgroundBridge()?.isEnabled?.() !== false : false
  function setStayConnected() {
    try { backgroundBridge()?.setEnabled?.(stayConnected) } catch { /* ponte assente: niente da fare */ }
  }
  let searchQuery = ''
  let messageText = ''
  let contactLink = ''
  let ownContactLink = ''
  // Codice d'invito corto: quello mostrato da noi e quello inserito.
  let inviteCode = ''
  let inviteExpiresAt = 0
  let inviteRequested = false
  let joinCode = ''
  let joiningInvite = false
  let ownContactQr = ''
  let peerId = ''
  let ownFingerprint = ''
  let selectedPeerId = ''
  let selectedGroupId = ''
  let contacts: Contact[] = []
  let conversations: Record<string, ChatMessage[]> = {}
  let customEmoticons: ClientEmoticon[] = []
  let offeredEmoticons: ClientEmoticon[] = []
  let running = false
  let starting = false
  // Diventa true quando il nodo ha mandato la lista contatti (evento `ready`):
  // prima di allora la lista vuota non va mostrata, altrimenti all'avvio
  // lampeggia "La tua lista è vuota" prima che arrivino i contatti.
  let rosterLoaded = false
  let rosterLoadedTimer: ReturnType<typeof setTimeout> | undefined
  let setupOpen = true
  let profileOpen = false
  let settingsSection: SettingsSection = 'profile'
  let accountBackupOpen = false
  let accountBackupMode: 'export' | 'import' = 'export'
  let accountBackupPath = ''
  let accountBackupPassword = ''
  let accountBackupBusy = false
  let devicePairingOpen = false
  let pendingDeviceLink = ''
  let shareAfterRecoveryCode = false
  let devicePairingMode: 'share' | 'join' = 'share'
  let devicePairingLink = ''
  let devicePairingQr = ''
  let devicePairingExpiresAt = 0
  let devicePairingBusy = false
  // Il pairing aperto dal setup usa un account appena creato e vuoto: se lo
  // si chiude senza collegarsi, quell'account si scarta e si torna al setup.
  let devicePairingFromSetup = false
  type ConfirmRequest = {
    title: string
    body: string
    warning?: string
    confirmLabel: string
    danger?: boolean
    // Mostra un codice (di recupero) da copiare: una sola azione, niente Annulla.
    showCode?: string
    // Chiede di digitare il codice di recupero: finisce in `confirmCode`.
    askCode?: boolean
    resolve: (accepted: boolean) => void
  }
  let confirmRequest: ConfirmRequest | null = null
  let confirmCode = ''
  let hasRecoveryCode = false
  let deviceCertified = false
  let loggingOut = false
  let linkedDevices: LinkedDevice[] = []
  let securityIntroOpen = typeof localStorage !== 'undefined'
    && localStorage.getItem(securityIntroKey) !== 'seen'
  // Blocco app (PIN, impronta, PIN di emergenza): lo stato vero è nel backend.
  const lockIntroKey = 'msnnext-app-lock-intro-v1'
  let lockStatus: LockStatus = disabledLockStatus
  let lockChecked = !isTauri()
  let appLocked = false
  let lockIntroOpen = false
  let lockSetupFromIntro = false
  let hiddenAt: number | null = null
  let privacyCover = false
  let autoLockTimer: ReturnType<typeof setTimeout> | undefined
  let avatarDataUrl = ''
  let previewSentImages = true
  let startMinimized = true
  let autostartEnabled = false
  let previewReceivedImages = false
  let nudgeSound = true
  let fontScale = 125
  // Valori del profilo all'apertura delle impostazioni: chiudendo senza
  // salvare (Annulla, X, altra scheda) tornano com'erano, invece di restare
  // modificati a schermo ma non salvati.
  type SavedSettings = { displayName: string; relayAddress: string; previewSentImages: boolean; previewReceivedImages: boolean; nudgeSound: boolean; fontScale: number; startMinimized: boolean }
  let settingsSnapshot: SavedSettings | null = null
  function snapshotSettings() {
    settingsSnapshot = { displayName, relayAddress, previewSentImages, previewReceivedImages, nudgeSound, fontScale, startMinimized }
  }
  function restoreSettings() {
    const saved = settingsSnapshot
    settingsSnapshot = null
    if (!saved) return
    ;({ displayName, relayAddress, previewSentImages, previewReceivedImages, nudgeSound, fontScale, startMinimized } = saved)
  }
  let connectOpen = false
  let detailsOpen = false
  let emojiOpen = false
  let emoticonCreateOpen = false
  let emoticonSaveOpen = false
  let emoticonPath = ''
  let emoticonTrigger = ''
  let emoticonToSave: ClientEmoticon | undefined
  let pendingEmoticonAction = ''
  let fileSending = false
  let pendingFileCount = 0
  let transferFilename = ''
  let transferProgress = 0
  let incomingAttachmentOffers: IncomingAttachmentOffer[] = []
  let offersMinimized = false
  // Stato dei file in arrivo in questa sessione: il messaggio compare appena
  // inizia il trasferimento, "ricevuto" solo quando il core lo conferma.
  let attachmentStates: Record<string, 'receiving' | 'failed' | 'done'> = {}

  function markAttachment(id: string | undefined, state: 'receiving' | 'failed' | 'done') {
    if (!id) return
    const current = attachmentStates[id]
    if (state === 'receiving' && current) return
    if (state === 'failed' && current !== 'receiving') return
    attachmentStates = { ...attachmentStates, [id]: state }
  }
  let contactName = ''
  let contactNamePeer = ''
  let chatGroups: GroupChat[] = []
  let groupCreateOpen = false
  let pendingGroupCreation = false
  let groupName = ''
  let groupMemberIds: string[] = []
  /** Il dialogo dei partecipanti aggiunge a un gruppo esistente invece di crearne uno. */
  let groupAddMode = false
  let groupPickerQuery = ''
  let editingGroupName = false
  let groupNameDraft = ''
  /** Testo dopo `@` mentre si scrive in un gruppo; null se non si sta menzionando. */
  let mentionQuery: string | null = null
  let contextPeerId = ''
  let contextGroupId = ''
  let contextX = 0
  let contextY = 0
  let fileDropActive = false
  let mediaPreview = ''
  // Anteprime ridotte per id allegato: una sola copia anche se lo stesso file
  // compare in più messaggi, e solo le più recenti restano in memoria.
  const MAX_INLINE_PREVIEWS = 60
  let attachmentPreviews: Record<string, string> = {}
  let rosterOpen = false
  // Navigazione mobile "lista prima": la lista chat è la schermata principale,
  // una conversazione si apre a tutto schermo e il tasto indietro torna alla lista.
  let mobileChatOpen = false
  // Colonna lista chat (solo desktop): larghezza trascinabile e nascondibile,
  // entrambe ricordate in localStorage.
  const LIST_WIDTH_KEY = 'msnnext-list-width-v1'
  const LIST_COLLAPSED_KEY = 'msnnext-list-collapsed-v1'
  const LIST_DEFAULT_W = 320
  const LIST_MIN_W = 240
  const LIST_MAX_W = 560
  const clampListWidth = (value: number) => Math.round(Math.min(LIST_MAX_W, Math.max(LIST_MIN_W, value)))
  let listWidth = (() => {
    try {
      const saved = Number(localStorage.getItem(LIST_WIDTH_KEY))
      return saved ? clampListWidth(saved) : LIST_DEFAULT_W
    } catch { return LIST_DEFAULT_W }
  })()
  let listCollapsed = (() => {
    try { return !isMobile && localStorage.getItem(LIST_COLLAPSED_KEY) === '1' } catch { return false }
  })()
  let listResizing = false
  // Finestra stretta: la lista si compatta da sola per lasciare spazio alla
  // chat (senza toccare la scelta salvata) e torna quando si allarga.
  // `listPeek`: aperta a mano mentre la finestra è stretta.
  const LIST_NAV_W = 76
  const CONVERSATION_MIN_W = 440
  let windowWidth = typeof window !== 'undefined' ? window.innerWidth : 1200
  let listPeek = false
  $: narrowWindow = !isMobile && windowWidth > 720 && windowWidth - LIST_NAV_W - listWidth < CONVERSATION_MIN_W
  $: if (!narrowWindow) listPeek = false
  $: listHidden = listCollapsed || (narrowWindow && !listPeek)
  // Sul root: anche l'avviso richieste (fuori da <main>) segue la lista.
  $: if (typeof document !== 'undefined') {
    document.documentElement.style.setProperty('--list-w', `${listWidth}px`)
    document.documentElement.classList.toggle('list-collapsed', listHidden)
    // Aperta a mano con la finestra stretta: sopra la chat, non la schiaccia.
    document.documentElement.classList.toggle('list-overlay', narrowWindow && listPeek && !listCollapsed)
  }

  function toggleList() {
    if (listHidden) {
      if (listCollapsed) setListCollapsed(false)
      if (narrowWindow) listPeek = true
    } else if (narrowWindow && !listCollapsed) {
      listPeek = false
    } else {
      setListCollapsed(true)
    }
  }
  let editingContactName = false
  let profileMuteMenu = false
  // Sezioni principali: barra laterale su desktop, barra in basso su mobile.
  let view: 'chats' | 'contacts' | 'settings' = 'chats'
  // La lista mostrata a sinistra: resta l'ultima (chat o contatti) anche
  // mentre le impostazioni sono aperte, così non lampeggia un'altra schermata.
  let listView: 'chats' | 'contacts' = 'chats'
  // Su mobile le impostazioni partono dall'elenco delle sezioni.
  let settingsListOpen = false
  let newChatMenuOpen = false
  let rosterFilter: 'all' | 'unread' | 'groups' = 'all'
  let linkRequested = false
  let toastText = ''
  let contactRequests: { peerId: string; name: string; fingerprint: string; viaInvite: boolean }[] = []
  const deleteEveryoneWindowMs = 15 * 60 * 1000
  let messageMenu: { message: ChatMessage; x: number; y: number } | null = null
  let contactStatuses: Record<string, string> = {}
  /** Contatti che si sono presentati come bot: ricordati anche da offline. */
  const botContactsKey = 'msnnext-bot-contacts-v1'
  let contactBots: Record<string, boolean> = (() => {
    if (typeof localStorage === 'undefined') return {}
    try {
      const saved = JSON.parse(localStorage.getItem(botContactsKey) || '[]')
      return Array.isArray(saved) ? Object.fromEntries(saved.filter((id) => typeof id === 'string').map((id) => [id, true])) : {}
    } catch {
      return {}
    }
  })()
  function setContactBot(peerId: string, bot: boolean) {
    if (!!contactBots[peerId] === bot) return
    const next = { ...contactBots }
    if (bot) next[peerId] = true
    else delete next[peerId]
    contactBots = next
    if (typeof localStorage !== 'undefined') localStorage.setItem(botContactsKey, JSON.stringify(Object.keys(next)))
  }
  /** Avatar dei contatti, già ricodificati dal nodo locale. */
  let contactAvatars: Record<string, string> = {}
  let presenceStatus = 'online'
  let statusMenuOpen = false
  // Composizione IME/tastiera mobile: alcune riportano isComposing male, così
  // l'Invio non spediva e lasciava un a-capo. Tracciamo lo stato esplicitamente.
  let composing = false
  let toastTimer: ReturnType<typeof setTimeout>
  let messageList: HTMLDivElement
  $: availableInlineEmoticons = [...customEmoticons, ...offeredEmoticons]
  // La lista resta incollata in fondo quando si restringe (tastiera Android,
  // composer che cresce) se l'utente era già sugli ultimi messaggi.
  let messagesPinned = true
  let messagesObserver: ResizeObserver | undefined
  let observedMessageList: HTMLDivElement | undefined

  let lastMessagesScrollTop = 0
  function trackMessagesScroll() {
    if (!messageList) return
    const top = messageList.scrollTop
    const distance = messageList.scrollHeight - top - messageList.clientHeight
    // Appena l'utente sale anche di poco, smette di seguire i nuovi messaggi.
    messagesPinned = top < lastMessagesScrollTop - 1 ? distance < 2 : distance < 48
    lastMessagesScrollTop = top
  }

  function observeMessageList(list: HTMLDivElement | undefined) {
    if (list === observedMessageList || typeof ResizeObserver === 'undefined') return
    messagesObserver?.disconnect()
    observedMessageList = list
    if (!list) return
    messagesObserver = new ResizeObserver(() => {
      if (messagesPinned) list.scrollTop = list.scrollHeight
    })
    messagesObserver.observe(list)
  }

  $: observeMessageList(messageList)
  $: if (appLocked) blurActiveField()

  // Toglie il fuoco al campo attivo: chiude la tastiera di sistema e impedisce
  // che Android la riapra al ritorno nell'app (es. sopra la schermata del PIN).
  function blurActiveField() {
    const active = typeof document !== 'undefined' ? document.activeElement : null
    if (active instanceof HTMLElement && active !== document.body) active.blur()
  }
  let messageEditor: HTMLTextAreaElement
  let windowFocused = true
  let notificationMutes = loadNotificationMutes()
  let overlayIcon: Image | undefined
  let taskbarUpdate = 0
  let appVersion = packageVersion
  let updateCandidate: UpdateCandidate | null = null
  let updateStatus: UpdateStatus = 'idle'
  let updateMessage = ''
  let updateProgress = 0
  let updateDownloaded = 0
  let updateDownloadTotal = 0
  let lastUpdateCheck = typeof localStorage === 'undefined'
    ? 0
    : Number(localStorage.getItem(lastUpdateCheckKey) || 0)

  $: activeContact = contacts.find((contact) => contact.peerId === selectedPeerId)
  $: activeGroup = chatGroups.find((group) => group.id === selectedGroupId)
  $: conversationKey = selectedGroupId ? `group:${selectedGroupId}` : selectedPeerId
  $: messages = conversationKey ? conversations[conversationKey] || [] : []
  // Nel DOM solo gli ultimi messaggi: con migliaia di messaggi caricati la
  // chat diventava lenta ad aprirsi e a ogni messaggio in arrivo. I più
  // vecchi, già in memoria, si mostrano con "Carica messaggi precedenti".
  const RENDER_WINDOW = 150
  const RENDER_STEP = 100
  let shownCounts: Record<string, number> = {}
  let windowKey = ''
  let windowLength = 0
  let windowLastId = ''
  // Prima delle righe sotto: può cambiare shownCounts, che leggono.
  $: followMessageWindow(conversationKey, messages)
  $: shownCount = shownCounts[conversationKey] ?? RENDER_WINDOW
  $: hiddenOlder = Math.max(0, messages.length - shownCount)
  $: shownMessages = hiddenOlder ? messages.slice(hiddenOlder) : messages

  function followMessageWindow(key: string, list: ChatMessage[]) {
    const lastId = list.at(-1)?.id || ''
    if (key !== windowKey) {
      // Cambiando chat si riparte dalla finestra corta.
      if (windowKey && shownCounts[windowKey] !== undefined) {
        const { [windowKey]: _left, ...rest } = shownCounts
        shownCounts = rest
      }
    } else if (!messagesPinned && list.length > windowLength && lastId !== windowLastId) {
      // Arrivano messaggi mentre si legge più in alto: si allarga la
      // finestra invece di togliere quelli in cima (lo scorrimento salterebbe).
      shownCounts = { ...shownCounts, [key]: (shownCounts[key] ?? RENDER_WINDOW) + list.length - windowLength }
    }
    windowKey = key
    windowLength = list.length
    windowLastId = lastId
  }

  /** Allarga la finestra di `extra` messaggi restando sullo stesso punto. */
  function showMoreMessages(key: string, extra: number) {
    const previousHeight = messageList?.scrollHeight ?? 0
    messagesPinned = false
    shownCounts = { ...shownCounts, [key]: (shownCounts[key] ?? RENDER_WINDOW) + extra }
    if (key === conversationKey) {
      void tick().then(() => {
        if (messageList) messageList.scrollTop += messageList.scrollHeight - previousHeight
      })
    }
  }
  // Solo queste sezioni hanno campi che si salvano con "Salva modifiche";
  // le altre si applicano subito.
  $: settingsNeedSave = settingsSection === 'profile' || settingsSection === 'appearance' || settingsSection === 'network'
  // Il nodo manda gli ultimi HISTORY_PAGE messaggi per chat; i precedenti
  // arrivano a pagine quando l'utente li chiede.
  const HISTORY_PAGE = 100
  let olderAvailable: Record<string, boolean> = {}
  let loadingOlder = ''
  $: visibleContacts = contacts.filter((contact) =>
    contact.name.toLocaleLowerCase().includes(searchQuery.trim().toLocaleLowerCase())
  )
  $: onlineContacts = visibleContacts.filter((contact) => contact.online)
  $: offlineContacts = visibleContacts.filter((contact) => !contact.online)
  $: sortedContacts = [...visibleContacts].sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name))
  $: rosterItems = ((): RosterItem[] => {
    void $t; void notificationMutes; void contacts
    const query = searchQuery.trim().toLocaleLowerCase()
    const items: RosterItem[] = []
    {
      for (const group of chatGroups) {
        if (query && !group.name.toLocaleLowerCase().includes(query)) continue
        const key = groupConversationKey(group.id)
        const last = conversations[key]?.at(-1)
        items.push({
          key, kind: 'group', name: group.name, group,
          preview: messagePreview(last, true) || $t('roster.participants', { count: group.members.length }),
          lastMs: last?.timestampMs || 0, unread: group.unread, muted: isConversationMuted(key), online: true,
        })
      }
    }
    if (rosterFilter !== 'groups') {
      for (const contact of visibleContacts) {
        const last = conversations[contact.peerId]?.at(-1)
        items.push({
          key: contact.peerId, kind: 'contact', name: contact.name, contact,
          preview: messagePreview(last, false) || contactSubtitle(contact),
          lastMs: last?.timestampMs || 0, unread: contact.unread,
          muted: isConversationMuted(peerConversationKey(contact.peerId)), online: contact.online,
        })
      }
    }
    return items.filter((item) => rosterFilter !== 'unread' || item.unread > 0).sort((a, b) => b.lastMs - a.lastMs || Number(b.online) - Number(a.online) || a.name.localeCompare(b.name))
  })()
  $: if (!profileOpen && view === 'settings') view = listView
  $: if (!profileOpen && settingsSnapshot) restoreSettings()
  $: sharedFiles = messages.filter((message) => message.kind === 'file' && !message.deleted && message.attachmentId).reverse()
  $: if (!detailsOpen) { editingContactName = false; profileMuteMenu = false }
  $: chatItems = !rosterLoaded ? [] : rosterItems.filter((item) => item.lastMs > 0 || item.unread > 0 || item.key === selectedPeerId || item.key === groupConversationKey(selectedGroupId))
  $: directoryContacts = !rosterLoaded ? [] : [...visibleContacts].sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name))
  $: directoryGroups = !rosterLoaded ? [] : chatGroups.filter((group) => group.name.toLocaleLowerCase().includes(searchQuery.trim().toLocaleLowerCase()))
  // Il partecipante che siamo noi: il nostro peer id o quello di un nostro
  // dispositivo collegato (i gruppi sono condivisi tra i dispositivi).
  $: activeSelf = activeGroup
    ? activeGroup.members.find((id) => id === peerId || linkedDevices.some((device) => device.peerId === id)) || ''
    : peerId
  $: groupLeft = !!activeGroup && !activeSelf
  $: groupOnline = activeGroup?.members.filter((id) =>
    id !== activeSelf
    && !memberBan(activeGroup, id)
    && contacts.some((contact) => contact.peerId === id && contact.online)
  ).length || 0
  // Nei gruppi si scrive anche a chi è offline: i messaggi restano in coda.
  $: ready = activeGroup ? !groupLeft : Boolean(activeContact?.online && activeContact?.secure)
  $: groupCanSend = !activeGroup
    || (!groupLeft && !activeGroup.silenced.includes(activeSelf) && !memberBan(activeGroup, activeSelf))
  $: groupRole = activeGroup && activeSelf
    ? activeSelf === activeGroup.ownerPeerId ? 'owner' : activeGroup.admins.includes(activeSelf) ? 'admin' : 'member'
    : ''
  $: mentionOptions = activeGroup && mentionQuery !== null
    ? activeGroup.members
      .filter((id) => id !== activeSelf)
      .map((id) => ({ id, name: memberName(id) }))
      .filter((item) => item.name.toLocaleLowerCase().startsWith(mentionQuery!.toLocaleLowerCase()))
      .slice(0, 6)
    : []
  // Relay: se il canale diretto col contatto non è pronto ma ho un dispositivo
  // collegato online, posso inviare comunque (verrà inoltrato).
  $: relayAvailable = !activeGroup && Boolean(activeContact) && linkedDevices.some((device) => device.online)
  $: contactBlocked = !!activeContact && !activeGroup && blockedPeers.includes(activeContact.peerId)
  $: canSend = !contactBlocked && groupCanSend && (ready || relayAvailable)
  // Stato mostrato per ogni contatto: un contatto bloccato appare sempre
  // offline, anche se il suo nodo è raggiungibile.
  $: peerStatus = Object.fromEntries(contacts.map((contact) => [
    contact.peerId,
    blockedPeers.includes(contact.peerId) || !contact.online ? 'offline' : contactStatuses[contact.peerId] || 'online',
  ])) as Record<string, string>
  $: totalUnread = contacts.reduce((total, contact) => total + contact.unread, 0)
    + chatGroups.reduce((total, group) => total + group.unread, 0)
  $: void updateTaskbarBadge(totalUnread)
  $: if (typeof document !== 'undefined') document.documentElement.dataset.fontScale = String(fontScale)

  onMount(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const syncSystemTheme = () => {
      if (theme === 'system') applyTheme()
    }
    media.addEventListener('change', syncSystemTheme)
    applyTheme()
    // Tasto indietro Android / gesto: chiude la chat e torna alla lista.
    const onPopState = () => { blurActiveField(); mobileChatOpen = false; detailsOpen = false }
    window.addEventListener('popstate', onPopState)
    // Tastiera su: il pannello emoticon che stava cedendo il posto se ne va.
    const onKeyboard = (event: Event) => { if ((event as CustomEvent<boolean>).detail) finishEmojiPanelClose() }
    window.addEventListener('msn-keyboard', onKeyboard)

    let unlisten: UnlistenFn | undefined
    let unlistenDrop: UnlistenFn | undefined
    let unlistenFocus: UnlistenFn | undefined
    let unlistenResize: UnlistenFn | undefined
    let unlistenDeepLink: UnlistenFn | undefined
    let updateTimer: ReturnType<typeof setTimeout> | undefined
    const blockNativeMenu = (event: MouseEvent) => event.preventDefault()
    const openPreferences = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key === ',') {
        event.preventDefault()
        openSettings()
      } else if (!isMobile && (event.metaKey || event.ctrlKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === 'b') {
        event.preventDefault()
        toggleList()
      }
    }
    window.addEventListener('contextmenu', blockNativeMenu)
    window.addEventListener('keydown', openPreferences)
    const refreshPendingContactRequests = () => {
      if (document.visibilityState === 'visible') {
        privateNotificationCount = 0
        void requestPendingContactRequests()
      }
    }
    document.addEventListener('visibilitychange', refreshPendingContactRequests)
    const onVisibility = () => {
      if (document.visibilityState === 'hidden') windowHidden()
      else windowShown()
    }
    document.addEventListener('visibilitychange', onVisibility)
    let unlistenHidden: UnlistenFn | undefined
    if (isTauri()) {
      void refreshLock()
      void listen('window-hidden', windowHidden).then((stop) => unlistenHidden = stop)
    }
    if (isTauri()) {
      void getVersion().then((version) => appVersion = version)
      // Android: il QR letto dalla fotocamera di sistema apre msnnext://add/…
      if (isMobile) {
        void requestMobilePermissionsOnce()
        void getDeepLinks().then((urls) => urls && handleOpenUrls(urls)).catch(() => {})
        void onOpenUrl(handleOpenUrls).then((stop) => unlistenDeepLink = stop).catch(() => {})
      }
      void initializeApp().then((stop) => unlisten = stop)
      const scheduleUpdateCheck = () => {
        const elapsed = Date.now() - lastUpdateCheck
        const delay = Math.max(1_000, updateCheckIntervalMs - Math.max(0, elapsed))
        updateTimer = setTimeout(async () => {
          await checkForUpdates(false)
          scheduleUpdateCheck()
        }, delay)
      }
      if (updatesSupported) scheduleUpdateCheck()
    }
    if (appWindow) {
      const syncMaximized = async () => {
        try { document.documentElement.classList.toggle('maximized', await appWindow.isMaximized()) } catch {}
      }
      void syncMaximized()
      void appWindow.onResized(() => void syncMaximized()).then((stop) => unlistenResize = stop)
    }
    if (appWindow) {
      void appWindow.isFocused().then((focused) => windowFocused = focused)
      void appWindow.onFocusChanged(({ payload: focused }) => {
        windowFocused = focused
        if (focused) windowShown()
        if (focused) {
          privateNotificationCount = 0
          void requestPendingContactRequests()
          markActiveConversationRead()
          void appWindow.requestUserAttention(null)
          if (selectedPeerId || selectedGroupId) void focusComposer()
        }
      }).then((stop) => unlistenFocus = stop)
    }
    if (isTauri()) void getCurrentWebview().onDragDropEvent((event) => {
      fileDropActive = event.payload.type === 'enter' || event.payload.type === 'over'
      if (event.payload.type === 'drop') void sendFiles(event.payload.paths)
      if (event.payload.type === 'drop' || event.payload.type === 'leave') fileDropActive = false
    }).then((stop) => unlistenDrop = stop)

    return () => {
      messagesObserver?.disconnect()
      window.removeEventListener('popstate', onPopState)
      window.removeEventListener('msn-keyboard', onKeyboard)
      unlisten?.()
      unlistenDrop?.()
      unlistenFocus?.()
      unlistenResize?.()
      unlistenDeepLink?.()
      if (updateTimer) clearTimeout(updateTimer)
      window.removeEventListener('contextmenu', blockNativeMenu)
      window.removeEventListener('keydown', openPreferences)
      document.removeEventListener('visibilitychange', refreshPendingContactRequests)
      document.removeEventListener('visibilitychange', onVisibility)
      unlistenHidden?.()
      if (autoLockTimer) clearTimeout(autoLockTimer)
      media.removeEventListener('change', syncSystemTheme)
    }
  })

  function markRosterLoaded() {
    rosterLoaded = true
    if (rosterLoadedTimer) clearTimeout(rosterLoadedTimer)
    rosterLoadedTimer = undefined
  }

  async function initializeApp() {
    // Rete di sicurezza: se `ready` non arriva (nodo che non parte), dopo un
    // po' mostra comunque gli stati vuoti.
    rosterLoadedTimer = setTimeout(markRosterLoaded, 5000)
    const stop = await listen<ClientEvent>('client-event', ({ payload }) => handleEvent(payload))
    try {
      let profile = await invoke<Profile | null>('profile_load')
      if (!profile) {
        const savedName = localStorage.getItem('msnnext-name')
        if (savedName) profile = await invoke<Profile>('profile_save', {
          name: savedName,
          avatarPath: null,
          clearAvatar: false,
        })
      }
      if (!profile) {
        markRosterLoaded()
        setupOpen = true
        return stop
      }
      displayName = profile.name
      avatarDataUrl = profile.avatarDataUrl || ''
      previewSentImages = profile.previewSentImages
      previewReceivedImages = profile.previewReceivedImages
      nudgeSound = profile.nudgeSound
      relayAddress = profile.relayAddress
      fontScale = profile.fontScale
      startMinimized = profile.startMinimized
      try { autostartEnabled = await invoke<boolean>('autostart_get') } catch { autostartEnabled = false }
      const isRunning = await invoke<boolean>('node_status')
      running = isRunning
      setupOpen = false
      if (!isRunning) await startNode(false)
      else {
        markRosterLoaded()
        await requestPendingContactRequests()
      }
    } catch (error) {
      markRosterLoaded()
      setupOpen = true
      showToast(String(error))
    }
    return stop
  }

  function applyTheme() {
    const resolved = theme === 'system'
      ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
      : theme
    document.documentElement.dataset.theme = resolved
    document.documentElement.dataset.palette = palette
    document.documentElement.style.colorScheme = resolved
  }

  function setTheme(next: Theme) {
    theme = next
    localStorage.setItem('msnnext-theme', next)
    applyTheme()
  }

  function setPalette(next: Palette) {
    palette = next
    localStorage.setItem('msnnext-palette', next)
    applyTheme()
  }

  function openSettings(section: SettingsSection = 'profile') {
    settingsSection = section
    if (!profileOpen) snapshotSettings()
    profileOpen = true
    view = 'settings'
    settingsListOpen = false
  }

  function goTo(next: 'chats' | 'contacts' | 'settings') {
    statusMenuOpen = false
    newChatMenuOpen = false
    if (next === 'settings') {
      openSettings()
      settingsListOpen = isMobile
      return
    }
    profileOpen = false
    // Cliccare Chat/Contatti con la lista nascosta la riapre.
    if (listHidden) toggleList()
    view = next
    listView = next
  }

  function setListCollapsed(collapsed: boolean) {
    listCollapsed = collapsed
    try { localStorage.setItem(LIST_COLLAPSED_KEY, collapsed ? '1' : '0') } catch { /* storage non disponibile */ }
  }

  function saveListWidth() {
    try { localStorage.setItem(LIST_WIDTH_KEY, String(listWidth)) } catch { /* storage non disponibile */ }
  }

  // Trascinando il bordo destro della lista: sotto una certa larghezza la lista
  // si nasconde, come in molte app di chat; rilasciata torna alla larghezza di prima.
  function startListResize(event: PointerEvent) {
    if (event.button !== 0) return
    event.preventDefault()
    const handle = event.currentTarget as HTMLElement
    handle.setPointerCapture(event.pointerId)
    const startX = event.clientX
    const startWidth = listWidth
    let collapse = false
    listResizing = true
    const move = (moveEvent: PointerEvent) => {
      const raw = startWidth + moveEvent.clientX - startX
      collapse = raw < LIST_MIN_W - 80
      listWidth = clampListWidth(raw)
    }
    const end = () => {
      handle.removeEventListener('pointermove', move)
      handle.removeEventListener('pointerup', end)
      handle.removeEventListener('pointercancel', end)
      listResizing = false
      if (collapse) {
        listWidth = startWidth
        setListCollapsed(true)
      }
      saveListWidth()
    }
    handle.addEventListener('pointermove', move)
    handle.addEventListener('pointerup', end)
    handle.addEventListener('pointercancel', end)
  }

  function resizeListWithKeys(event: KeyboardEvent) {
    const step = event.shiftKey ? 40 : 16
    if (event.key === 'ArrowLeft') listWidth = clampListWidth(listWidth - step)
    else if (event.key === 'ArrowRight') listWidth = clampListWidth(listWidth + step)
    else if (event.key === 'Home') listWidth = LIST_MIN_W
    else if (event.key === 'End') listWidth = LIST_MAX_W
    else return
    event.preventDefault()
    saveListWidth()
  }

  function openMenuAt(event: MouseEvent, contact?: Contact, group?: GroupChat) {
    event.stopPropagation()
    const target = event.currentTarget as HTMLElement
    const box = target.getBoundingClientRect()
    const fake = { preventDefault() {}, clientX: box.right - 200, clientY: box.bottom + 4 } as unknown as MouseEvent
    if (contact) showContactMenu(fake, contact)
    else if (group) showGroupMenu(fake, group)
  }

  /** Never leave the update UI spinning: a command that doesn't answer becomes an error. */
  function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out')), ms)
      promise.then(
        (value) => { clearTimeout(timer); resolve(value) },
        (error) => { clearTimeout(timer); reject(error) },
      )
    })
  }

  async function checkForUpdates(force: boolean) {
    if (!isTauri() || !updatesSupported || updateStatus === 'checking' || updateStatus === 'downloading' || updateStatus === 'installing') return
    if (!force && Date.now() - lastUpdateCheck < updateCheckIntervalMs) return

    lastUpdateCheck = Date.now()
    localStorage.setItem(lastUpdateCheckKey, String(lastUpdateCheck))
    updateStatus = 'checking'
    updateMessage = $t('update.checking')
    try {
      const update: UpdateCandidate | null = isAndroid
        ? await withTimeout(invoke<AndroidUpdate | null>('android_update_check'), 60_000)
            .then((found) => found && { version: found.version, desktop: null })
        : await check({ timeout: 30_000 }).then((found) => found && { version: found.version, desktop: found })
      await updateCandidate?.desktop?.close()
      if (!update) {
        updateCandidate = null
        updateStatus = 'current'
        updateMessage = $t('update.upToDate')
        if (force) showToast($t('update.upToDateToast'))
        return
      }

      updateCandidate = update
      updateStatus = 'available'
      updateMessage = $t('update.ready', { version: update.version })
      // Su mobile il pulsante in alto è solo un'icona: avvisa anche col toast.
      if (force || isMobile) showToast($t('update.availableToast', { version: update.version }))
    } catch (error) {
      updateStatus = 'error'
      updateMessage = $t('update.checkFailed', { error: String(error) })
      if (force) showToast($t('update.checkFailedToast'))
      else console.warn('Update check failed', error)
    }
  }

  async function installUpdate() {
    if (!updateCandidate || updateStatus === 'downloading' || updateStatus === 'installing') return
    updateStatus = 'downloading'
    updateProgress = 0
    updateDownloaded = 0
    updateDownloadTotal = 0
    updateMessage = $t('update.downloading', { version: updateCandidate.version })
    const desktopUpdate = updateCandidate.desktop
    if (!desktopUpdate) {
      await installAndroidUpdate()
      return
    }
    try {
      await desktopUpdate.downloadAndInstall((event) => {
        if (event.event === 'Started') {
          updateDownloadTotal = event.data.contentLength || 0
          return
        }
        if (event.event === 'Progress') {
          updateDownloaded += event.data.chunkLength
          updateProgress = updateDownloadTotal
            ? Math.min(99, Math.round(updateDownloaded * 100 / updateDownloadTotal))
            : 0
          return
        }
        updateProgress = 100
        updateStatus = 'installing'
        updateMessage = $t('update.installComplete')
      })
      await relaunch()
    } catch (error) {
      updateStatus = 'error'
      updateMessage = $t('update.failed', { error: String(error) })
      showToast($t('update.failedToast'))
    }
  }

  async function installAndroidUpdate() {
    let stopProgress: UnlistenFn | undefined
    try {
      stopProgress = await listen<AndroidUpdateProgress>('android-update-progress', ({ payload }) => {
        updateDownloaded = payload.downloaded
        updateDownloadTotal = payload.total || 0
        updateProgress = updateDownloadTotal
          ? Math.min(99, Math.round(updateDownloaded * 100 / updateDownloadTotal))
          : 0
      })
      // Scarica, verifica la firma e apre l'installer di sistema.
      await withTimeout(invoke('android_update_install'), 15 * 60_000)
      updateProgress = 100
      // Se l'utente annulla l'installer, il pulsante resta per riprovare.
      updateStatus = 'available'
      updateMessage = $t('update.androidConfirm')
    } catch (error) {
      updateStatus = 'error'
      updateMessage = $t('update.failed', { error: String(error) })
      showToast($t('update.failedToast'))
    } finally {
      stopProgress?.()
    }
  }

  function lastUpdateCheckLabel() {
    if (!lastUpdateCheck) return $t('update.notChecked')
    return new Date(lastUpdateCheck).toLocaleString($locale, {
      day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit',
    })
  }

  function peerConversationKey(peer: string) {
    return `peer:${peer}`
  }

  function groupConversationKey(group: string) {
    return `group:${group}`
  }

  function isConversationMuted(conversation: string) {
    const until = notificationMutes[conversation]
    return until === -1 || until > Date.now()
  }

  // I non letti li tiene il core (sopravvivono al riavvio e valgono per
  // tutti i dispositivi dell'account): qui si dice solo "ho letto".
  let savedUnread: Record<string, number> = {}

  function activeConversationKey() {
    return selectedGroupId ? groupConversationKey(selectedGroupId) : selectedPeerId ? peerConversationKey(selectedPeerId) : ''
  }

  // La conversazione è davvero sotto gli occhi: finestra attiva e, su
  // telefono, chat aperta (non la lista).
  function viewingConversation(key: string) {
    return windowFocused && !!key && activeConversationKey() === key && (!isMobile || mobileChatOpen)
  }

  function markRead(key: string) {
    if (!key) return
    delete savedUnread[key]
    if (running) void invoke('node_mark_read', { conversation: key }).catch(() => {})
  }

  function applyUnreadCounts(counts: Record<string, number>) {
    savedUnread = { ...counts }
    const viewing = activeConversationKey()
    if (viewingConversation(viewing) && counts[viewing]) markRead(viewing)
    const unreadOf = (key: string) => viewingConversation(key) ? 0 : counts[key] || 0
    contacts = contacts.map((contact) => ({ ...contact, unread: unreadOf(peerConversationKey(contact.peerId)) }))
    chatGroups = chatGroups.map((group) => ({ ...group, unread: unreadOf(groupConversationKey(group.id)) }))
  }

  function markActiveConversationRead() {
    const key = activeConversationKey()
    if (!viewingConversation(key)) return
    if (selectedPeerId) {
      contacts = contacts.map((contact) =>
        contact.peerId === selectedPeerId ? { ...contact, unread: 0 } : contact
      )
    } else if (selectedGroupId) {
      chatGroups = chatGroups.map((group) =>
        group.id === selectedGroupId ? { ...group, unread: 0 } : group
      )
    }
    markRead(key)
  }

  async function muteConversation(conversation: string, durationMs: number | null) {
    const until = durationMs === null ? -1 : Date.now() + durationMs
    notificationMutes = { ...notificationMutes, [conversation]: until }
    localStorage.setItem(notificationMutesKey, JSON.stringify(notificationMutes))
    closeContextMenu()
    if (running) await invoke('node_set_notification_mute', {
      conversation,
      muted: true,
      untilMs: until === -1 ? null : until,
    }).catch((error) => showToast(String(error)))
    showToast(durationMs === null ? $t('toast.chatMuted') : $t('toast.chatMutedTemp'))
  }

  async function unmuteConversation(conversation: string) {
    const { [conversation]: _removed, ...remaining } = notificationMutes
    notificationMutes = remaining
    localStorage.setItem(notificationMutesKey, JSON.stringify(notificationMutes))
    closeContextMenu()
    if (running) await invoke('node_set_notification_mute', {
      conversation, muted: false, untilMs: null,
    }).catch((error) => showToast(String(error)))
    showToast($t('toast.notificationsOn'))
  }

  async function syncNotificationMutes() {
    for (const [conversation, until] of Object.entries(notificationMutes)) {
      await invoke('node_set_notification_mute', {
        conversation,
        muted: true,
        untilMs: until === -1 ? null : until,
      })
    }
  }

  function notifyTaskbar(conversation: string, title?: string, body?: string, force = false) {
    if (windowFocused || (!force && isConversationMuted(conversation))) return
    void appWindow?.requestUserAttention(UserAttentionType.Informational)
    if (title) void osNotify(title, body || '')
  }

  function notificationPreview(kind: string, body: string): string {
    if (kind === 'nudge') return $t('notif.nudge')
    if (kind === 'file') return $t('notif.file')
    const text = markdownToPlain(body.trim())
    return text.length > 140 ? `${text.slice(0, 140)}…` : text
  }

  function unreadOverlayPixels(count: number) {
    const canvas = document.createElement('canvas')
    canvas.width = 32
    canvas.height = 32
    const context = canvas.getContext('2d')!
    context.fillStyle = '#0872b3'
    context.beginPath()
    context.arc(16, 16, 15, 0, Math.PI * 2)
    context.fill()
    context.fillStyle = '#ffffff'
    context.font = `700 ${count > 99 ? 12 : count > 9 ? 15 : 20}px "Segoe UI"`
    context.textAlign = 'center'
    context.textBaseline = 'middle'
    context.fillText(count > 99 ? '99+' : String(count), 16, 16)
    return new Uint8Array(context.getImageData(0, 0, 32, 32).data)
  }

  async function updateTaskbarBadge(count: number) {
    if (!appWindow) return
    const update = ++taskbarUpdate
    try {
      if (/Windows/i.test(navigator.userAgent)) {
        const nextIcon = count ? await Image.new(unreadOverlayPixels(count), 32, 32) : undefined
        if (update !== taskbarUpdate) {
          await nextIcon?.close()
          return
        }
        await appWindow.setOverlayIcon(nextIcon)
        await overlayIcon?.close()
        overlayIcon = nextIcon
      } else {
        await appWindow.setBadgeCount(count || undefined)
      }
    } catch (error) {
      console.warn('Badge taskbar non aggiornabile', error)
    }
  }

  // Conferma dentro l'app al posto di window.confirm: tradotta, nello stile
  // dei dialog, e funziona anche dove la webview non mostra quella nativa.
  function askConfirm(request: Omit<ConfirmRequest, 'resolve'>): Promise<boolean> {
    confirmRequest?.resolve(false)
    confirmCode = ''
    return new Promise((resolve) => {
      confirmRequest = { ...request, resolve }
    })
  }

  function answerConfirm(accepted: boolean) {
    const request = confirmRequest
    confirmRequest = null
    request?.resolve(accepted)
  }

  function otherDevicesLine() {
    return linkedDevices.length
      ? $t('logout.otherDevices', { devices: linkedDevices.map((device) => device.name).join(', ') })
      : undefined
  }

  // Cancella identità, chat e profilo da questo dispositivo e torna al setup.
  async function eraseAccount(keepName: boolean) {
    const name = displayName
    await invoke('account_logout')
    if (running && effectsSounds) sounds.signOut()
    running = false
    peerId = ''
    ownFingerprint = ''
    ownContactLink = ''
    ownContactQr = ''
    resetInvite()
    contacts = []
    conversations = {}
    chatGroups = []
    linkedDevices = []
    contactRequests = []
    contactStatuses = {}
    contactBots = {}
    if (typeof localStorage !== 'undefined') localStorage.removeItem(botContactsKey)
    contactAvatars = {}
    customEmoticons = []
    offeredEmoticons = []
    incomingAttachmentOffers = []
    attachmentPreviews = {}
    olderAvailable = {}
    messageText = ''
    drafts.clear()
    pendingIds = new Set()
    savedUnread = {}
    selectedPeerId = ''
    selectedGroupId = ''
    detailsOpen = false
    profileOpen = false
    statusMenuOpen = false
    avatarDataUrl = ''
    notificationMutes = {}
    localStorage.removeItem(notificationMutesKey)
    localStorage.removeItem('msnnext-name')
    displayName = keepName ? name : ''
  }

  async function logout() {
    statusMenuOpen = false
    const accepted = await askConfirm({
      title: $t('logout.title'),
      body: $t('logout.body'),
      warning: otherDevicesLine() ?? $t('logout.lastDevice'),
      confirmLabel: $t('logout.confirm'),
      danger: true,
    })
    if (!accepted) return
    loggingOut = true
    try {
      await eraseAccount(false)
      setupOpen = true
      showToast($t('toast.loggedOut'))
    } catch (error) {
      showToast(String(error))
    } finally {
      loggingOut = false
    }
  }

  function closeSecurityIntro() {
    localStorage.setItem(securityIntroKey, 'seen')
    securityIntroOpen = false
    maybeSuggestLock()
  }

  async function refreshLock() {
    try {
      lockStatus = await invoke<LockStatus>('app_lock_status')
      appLocked = lockStatus.locked
    } catch (error) {
      console.warn('app lock status unavailable', error)
    } finally {
      lockChecked = true
    }
  }

  async function lockNow() {
    statusMenuOpen = false
    if (!lockStatus.enabled) return
    try {
      if (await invoke<boolean>('app_lock_lock')) await refreshLock()
    } catch (error) {
      showToast(String(error))
    }
  }

  // Finestra nascosta (tray, app in background): il blocco scatta subito o
  // dopo il ritardo scelto. Al ritorno si ricontrolla, perché i timer in
  // background possono essere sospesi.
  function windowHidden() {
    if (!lockStatus.enabled || appLocked) return
    // Copre subito le chat: al ritorno restano nascoste finché non si decide
    // se bloccare (anche nell'anteprima delle app recenti su Android).
    privacyCover = true
    blurActiveField()
    hiddenAt ??= Date.now()
    if (autoLockTimer) clearTimeout(autoLockTimer)
    if (lockStatus.lockAfterSecs === 0) void lockNow()
    else autoLockTimer = setTimeout(() => void lockNow(), lockStatus.lockAfterSecs * 1000)
  }

  function windowShown() {
    if (autoLockTimer) clearTimeout(autoLockTimer)
    autoLockTimer = undefined
    if (lockStatus.enabled && !appLocked && shouldLockAfter(hiddenAt, Date.now(), lockStatus.lockAfterSecs)) {
      // La schermata di blocco appare subito, senza aspettare il backend.
      appLocked = true
      void lockNow()
    }
    hiddenAt = null
    privacyCover = false
  }

  function handleUnlock(outcome: UnlockOutcome) {
    if (outcome === 'restart') {
      // Account sostituito dal backend: si riparte da zero senza lasciare in
      // memoria o nel browser nulla dell'account precedente.
      localStorage.removeItem(notificationMutesKey)
      window.location.reload()
      return
    }
    appLocked = false
    hiddenAt = null
    void refreshLock()
  }

  // Suggerisce il PIN una volta, dopo il setup e l'introduzione sulla sicurezza.
  function maybeSuggestLock() {
    if (!isTauri() || !lockChecked || lockStatus.enabled || setupOpen || securityIntroOpen) return
    if (localStorage.getItem(lockIntroKey) === 'seen') return
    lockIntroOpen = true
  }

  function closeLockIntro(setup: boolean) {
    localStorage.setItem(lockIntroKey, 'seen')
    lockIntroOpen = false
    if (setup) {
      lockSetupFromIntro = true
      openSettings('security')
      // Il pannello legge il valore solo quando si apre.
      void tick().then(() => lockSetupFromIntro = false)
    }
  }

  function handleEvent(event: ClientEvent) {
    if (event.type === 'started') {
      peerId = event.peerId
      ownFingerprint = event.fingerprint
      displayName = event.displayName
      running = true
      setupOpen = false
      maybeSuggestLock()
      void invoke('node_request_account_security').catch(() => {})
      if (pendingContactLink) void addContactFromLink()
      if (effectsSounds) sounds.signIn()
      void applyAutoAccept()
      if (presenceStatus !== 'online') void invoke('node_set_presence_status', { status: presenceStatus })
      return
    }
    if (event.type === 'contactUpdated') {
      contactRequests = contactRequests.filter((request) => request.peerId !== event.contact.peerId)
      upsertContact(event.contact)
      return
    }
    if (event.type === 'contactRequest') {
      if (!contactRequests.some((request) => request.peerId === event.peerId)) {
        contactRequests = [...contactRequests, { peerId: event.peerId, name: event.name, fingerprint: event.fingerprint, viaInvite: event.viaInvite }]
      }
      return
    }
    if (event.type === 'messageDeleted') {
      markMessageDeleted(event.eventId)
      return
    }
    if (event.type === 'messageEdited') {
      patchMessage(event.eventId, (message) => ({ ...message, body: event.body, emoticons: event.emoticons || [], edited: true }))
      return
    }
    if (event.type === 'messageReactions') {
      patchMessage(event.eventId, (message) => ({ ...message, reactions: event.reactions }))
      return
    }
    if (event.type === 'contactTyping') {
      setContactTyping(event.peerId, event.active)
      return
    }
    if (event.type === 'unreadCounts') {
      applyUnreadCounts(event.counts)
      return
    }
    if (event.type === 'searchResults') {
      // Una risposta arrivata dopo che il testo è cambiato non serve più.
      if (event.query === searchQuery.trim()) messageHits = event.hits
      return
    }
    if (event.type === 'blockedContacts') {
      blockedPeers = event.peers
      return
    }
    if (event.type === 'messageDelivered') {
      setPending([event.eventId], false)
      return
    }
    if (event.type === 'pendingMessages') {
      setPending(event.eventIds, true)
      return
    }
    if (event.type === 'messageFailed') {
      setPending([event.eventId], false)
      markMessageFailed(event.eventId)
      showToast($t('toast.messageNotDelivered', { reason: event.reason }))
      return
    }
    if (event.type === 'contactAvatar') {
      const next = { ...contactAvatars }
      if (event.dataUrl) next[event.peerId] = event.dataUrl
      else delete next[event.peerId]
      contactAvatars = next
      return
    }
    if (event.type === 'contactKind') {
      setContactBot(event.peerId, event.bot)
      return
    }
    if (event.type === 'contactStatus') {
      contactStatuses = { ...contactStatuses, [event.peerId]: event.status }
      return
    }
    if (event.type === 'conversationLoaded') {
      conversations = {
        ...conversations,
        [event.peerId]: event.messages.map(toChatMessage),
      }
      olderAvailable = { ...olderAvailable, [event.peerId]: event.messages.length >= HISTORY_PAGE }
      scrollMessages(false, event.peerId)
      return
    }
    if (event.type === 'olderMessagesLoaded') {
      prependOlder(event.peerId, event.messages.map(toChatMessage), event.hasMore)
      return
    }
    if (event.type === 'olderGroupMessagesLoaded') {
      prependOlder(`group:${event.groupId}`, event.messages.map(toGroupChatMessage), event.hasMore)
      return
    }
    if (event.type === 'message') {
      addMessage(event.message)
      return
    }
    if (event.type === 'emoticonCatalog') {
      for (const emoticon of event.emoticons) upsertCustomEmoticon(emoticon)
      if (pendingEmoticonAction) {
        showToast(pendingEmoticonAction)
        pendingEmoticonAction = ''
        emoticonCreateOpen = false
        emoticonSaveOpen = false
        emoticonToSave = undefined
      }
      return
    }
    if (event.type === 'emoticonOffered') {
      offeredEmoticons = [
        ...offeredEmoticons.filter((item) => item.assetId !== event.emoticon.assetId),
        event.emoticon,
      ]
      showToast($t('toast.newEmoticonFrom', { name: contacts.find((item) => item.peerId === event.peerId)?.name || $t('toast.aContact') }))
      return
    }
    if (event.type === 'invite') {
      inviteCode = event.code
      inviteExpiresAt = event.expiresAtMs
      inviteRequested = false
      return
    }
    if (event.type === 'inviteCompleted') {
      resetInvite()
      connectOpen = false
      showToast($t(event.inviter ? 'toast.inviteRedeemed' : 'toast.inviteCompleted', { name: event.name }))
      return
    }
    if (event.type === 'inviteFailed') {
      if (event.inviter) {
        inviteCode = ''
        inviteRequested = false
      } else {
        joiningInvite = false
      }
      showToast(event.message)
      return
    }
    if (event.type === 'contactLink') {
      ownContactLink = event.link
      linkRequested = false
      void QRCode.toDataURL(event.qrLink, {
        width: 1024,
        margin: 4,
        color: { dark: '#10284a', light: '#ffffff' },
      }).then((qr) => ownContactQr = qr).catch((error) => showToast($t('toast.qrFailed', { error: String(error) })))
      return
    }
    if (event.type === 'deviceLink') {
      devicePairingLink = event.link
      devicePairingExpiresAt = event.expiresAtMs
      devicePairingBusy = false
      void QRCode.toDataURL(event.qrLink, {
        width: 1024,
        margin: 4,
        color: { dark: '#10284a', light: '#ffffff' },
      }).then((qr) => devicePairingQr = qr).catch((error) => showToast($t('toast.qrFailed', { error: String(error) })))
      return
    }
    if (event.type === 'devicesUpdated') {
      linkedDevices = event.devices
      return
    }
    if (event.type === 'accountSecurity') {
      hasRecoveryCode = event.hasRecoveryCode
      deviceCertified = event.certified
      return
    }
    if (event.type === 'recoveryCodeCreated') {
      // Il codice esiste solo qui, per il tempo di questa finestra.
      hasRecoveryCode = true
      void askConfirm({
        title: $t('recovery.created.title'),
        body: $t('recovery.created.body'),
        warning: $t('recovery.created.warning'),
        showCode: event.code,
        confirmLabel: $t('recovery.created.done'),
      }).then(() => {
        if (!shareAfterRecoveryCode) return
        shareAfterRecoveryCode = false
        void shareDevicePairing()
      })
      return
    }
    if (event.type === 'deviceRevoked') {
      showToast($t('toast.deviceRevoked'))
      return
    }
    if (event.type === 'deviceSynchronized') {
      devicePairingBusy = false
      if (event.paired) {
        devicePairingOpen = false
        devicePairingFromSetup = false
        showToast($t('toast.deviceLinked'))
      } else if (event.applied) {
        showToast($t('toast.changesSynced', { count: event.applied }))
      }
      return
    }
    if (event.type === 'attachmentReceived') {
      markAttachment(event.id, 'done')
      const conversation = [...(conversations[event.peerId] || [])]
      const index = receivedFileIndex(conversation, event.id, event.filename)
      if (index >= 0) conversation[index] = {
        ...conversation[index], attachmentId: event.id, attachmentMime: event.mime,
      }
      conversations = { ...conversations, [event.peerId]: conversation }
      showToast($t('toast.fileReceived', { filename: event.filename }))
      if (previewReceivedImages) requestInlinePreview(event.id, event.mime)
      return
    }
    if (event.type === 'attachmentSent') {
      pendingFileCount = Math.max(0, pendingFileCount - 1)
      fileSending = pendingFileCount > 0
      showToast($t('toast.fileSent', { filename: event.filename }))
      return
    }
    if (event.type === 'attachmentProgress') {
      transferFilename = event.filename
      transferProgress = event.totalChunks
        ? Math.round(event.completedChunks * 100 / event.totalChunks)
        : 100
      return
    }
    if (event.type === 'attachmentFailed') {
      pendingFileCount = Math.max(0, pendingFileCount - 1)
      fileSending = pendingFileCount > 0
      if (transferFilename === event.filename || !fileSending) {
        transferFilename = ''
        transferProgress = 0
      }
      showToast($t('toast.fileNotSent', { filename: event.filename, reason: event.reason }))
      return
    }
    if (event.type === 'attachmentTransfersCancelled') {
      pendingFileCount = 0
      fileSending = false
      transferFilename = ''
      transferProgress = 0
      showToast($t('toast.sendCancelled'))
      return
    }
    if (event.type === 'incomingAttachmentCancelled') {
      markAttachment(event.attachmentId, 'failed')
      if (event.offerId != null) {
        incomingAttachmentOffers = incomingAttachmentOffers.filter((offer) => offer.offerId !== event.offerId)
      }
      const name = contacts.find((item) => item.peerId === event.peerId)?.name || $t('toast.aContact')
      showToast($t('toast.incomingCancelled', { name }))
      return
    }
    if (event.type === 'incomingAttachmentOffered') {
      incomingAttachmentOffers = [...incomingAttachmentOffers, event]
      offersMinimized = false
      return
    }
    // Cambi fatti su un altro dispositivo dello stesso account.
    if (event.type === 'emoticonsSynced') {
      const removed = new Set(event.removed)
      customEmoticons = customEmoticons.filter((item) => !removed.has(item.assetId))
      for (const emoticon of event.emoticons) upsertCustomEmoticon(emoticon)
      return
    }
    if (event.type === 'ownProfileChanged') {
      displayName = event.displayName
      localStorage.setItem('msnnext-name', event.displayName)
      if (event.avatarChanged) {
        void invoke<Profile | null>('profile_load')
          .then((profile) => { if (profile) avatarDataUrl = profile.avatarDataUrl || '' })
          .catch(() => {})
      }
      return
    }
    if (event.type === 'notificationMutes') {
      notificationMutes = Object.fromEntries(
        Object.entries(event.mutes).map(([conversation, until]) => [conversation, until ?? -1])
      )
      localStorage.setItem(notificationMutesKey, JSON.stringify(notificationMutes))
      return
    }
    if (event.type === 'emoticonRemoved') {
      customEmoticons = customEmoticons.filter((item) => item.assetId !== event.assetId)
      pendingEmoticonAction = ''
      emoticonSaveOpen = false
      emoticonToSave = undefined
      showToast($t('toast.emoticonDeleted'))
      return
    }
    if (event.type === 'conversationCleared') {
      conversations = { ...conversations, [event.peerId]: [] }
      showToast($t('toast.historyDeleted'))
      return
    }
    if (event.type === 'contactRemoved') {
      contactRequests = contactRequests.filter((request) => request.peerId !== event.peerId)
      contacts = contacts.filter((contact) => contact.peerId !== event.peerId)
      const { [event.peerId]: _removed, ...remaining } = conversations
      conversations = remaining
      if (selectedPeerId === event.peerId) selectedPeerId = contacts[0]?.peerId || ''
      detailsOpen = false
      // Una fusione di duplicati o una richiesta ritirata non sono
      // cancellazioni: niente toast "contatto eliminato".
      if (event.reason === 'deleted') showToast($t('toast.contactDeleted'))
      else if (event.reason === 'rejected') showToast($t('toast.requestRejected'))
      return
    }
    if (event.type === 'groupChatsUpdated') {
      chatGroups = event.groups.map((group) => ({
        ...group,
        unread: chatGroups.find((current) => current.id === group.id)?.unread ?? savedUnread[groupConversationKey(group.id)] ?? 0,
      }))
      if (selectedGroupId && !chatGroups.some((group) => group.id === selectedGroupId)) {
        selectedGroupId = ''
      }
      return
    }
    if (event.type === 'groupConversationLoaded') {
      conversations = {
        ...conversations,
        [`group:${event.groupId}`]: event.messages.map(toGroupChatMessage),
      }
      olderAvailable = { ...olderAvailable, [`group:${event.groupId}`]: event.messages.length >= HISTORY_PAGE }
      if (pendingGroupCreation) {
        pendingGroupCreation = false
        groupCreateOpen = false
        selectGroup(event.groupId)
        showToast($t('toast.groupCreated'))
      }
      scrollMessages(false, groupConversationKey(event.groupId))
      return
    }
    if (event.type === 'groupMessage') {
      const key = `group:${event.message.groupId}`
      const next = { ...toGroupChatMessage(event.message), arrivedAt: Date.now() }
      if (event.message.direction === 'in' && event.message.kind === 'file') markAttachment(event.message.attachmentId, 'receiving')
      if (event.message.direction === 'out' && event.message.kind === 'file' && previewSentImages && event.message.attachmentId) {
        requestInlinePreview(event.message.attachmentId, event.message.attachmentMime)
      }
      conversations = {
        ...conversations,
        [key]: [...(conversations[key] || []), next],
      }
      if (event.message.direction === 'in' && viewingConversation(groupConversationKey(event.message.groupId))) markRead(groupConversationKey(event.message.groupId))
      if (event.message.direction === 'in' && event.message.kind !== 'notice' && !viewingConversation(groupConversationKey(event.message.groupId))) {
        chatGroups = chatGroups.map((group) => group.id === event.message.groupId
          ? { ...group, unread: group.unread + 1 }
          : group)
        const groupName = chatGroups.find((group) => group.id === event.message.groupId)?.name || $t('notif.newMessage')
        const author = senderName(next)
        const preview = notificationPreview(event.message.kind, event.message.body)
        // Una menzione suona anche se il gruppo è silenziato.
        notifyTaskbar(groupConversationKey(event.message.groupId), groupName, author ? `${author}: ${preview}` : preview, mentionsMe(event.message.body))
      }
      scrollMessages(next.mine, groupConversationKey(event.message.groupId))
      return
    }
    if (event.type === 'groupAttachmentReceived') {
      markAttachment(event.id, 'done')
      const key = `group:${event.groupId}`
      const conversation = [...(conversations[key] || [])]
      const index = receivedFileIndex(conversation, event.id, event.filename)
      if (index >= 0) conversation[index] = {
        ...conversation[index], attachmentId: event.id, attachmentMime: event.mime,
      }
      conversations = { ...conversations, [key]: conversation }
      showToast($t('toast.fileReceivedGroup', { filename: event.filename }))
      if (previewReceivedImages) requestInlinePreview(event.id, event.mime)
      return
    }
    if (event.type === 'groupConversationCleared') {
      conversations = { ...conversations, [`group:${event.groupId}`]: [] }
      showToast($t('toast.groupHistoryDeleted'))
      return
    }
    if (event.type === 'attachmentOpened') {
      if (event.thumbnail) storeInlinePreview(event.id, event.dataUrl)
      else mediaPreview = event.dataUrl
      return
    }
    if (event.type === 'attachmentExported') {
      showToast($t('toast.fileExported', { path: event.path }))
      return
    }
    if (event.type === 'error') {
      linkRequested = false
      fileSending = false
      pendingFileCount = 0
      pendingEmoticonAction = ''
      pendingGroupCreation = false
      devicePairingBusy = false
      showToast(event.message)
      return
    }
    if (event.type === 'ready') {
      markRosterLoaded()
      if (contacts.length === 0 && !devicePairingOpen) void openContacts()
      return
    }
    running = false
    contacts = contacts.map((contact) => ({ ...contact, online: false, secure: false }))
  }

  function upsertContact(next: Omit<Contact, 'unread'>) {
    const existing = contacts.find((contact) => contact.peerId === next.peerId)
    if (existing) {
      contacts = contacts.map((contact) =>
        contact.peerId === next.peerId
          ? { ...contact, ...next }
          : contact
      )
    } else {
      contacts = [...contacts, { ...next, unread: savedUnread[peerConversationKey(next.peerId)] ?? 0 }]
    }
    if (!selectedPeerId) {
      selectedPeerId = next.peerId
      if (!selectedGroupId) scrollMessages(true)
    }
  }

  function toChatMessage(message: ClientMessage): ChatMessage {
    return {
      id: message.eventId || `${message.timestampMs}-${crypto.randomUUID()}`,
      kind: message.kind === 'nudge'
        ? 'nudge'
        : message.kind === 'file'
          ? 'file'
          : message.direction === 'out'
            ? 'outgoing'
            : 'incoming',
      body: message.body,
      deleted: message.kind === 'deleted',
      eventId: message.eventId,
      timestampMs: message.timestampMs,
      relayed: message.relayed,
      emoticons: message.emoticons || [],
      attachmentId: message.attachmentId,
      attachmentMime: message.attachmentMime,
      mine: message.direction === 'out',
      reply: message.reply || undefined,
      reactions: message.reactions || [],
      edited: !!message.edited,
      time: clockTime(message.timestampMs),
    }
  }

  function toGroupChatMessage(message: ClientGroupMessage): ChatMessage {
    return {
      id: message.eventId || `${message.timestampMs}-${crypto.randomUUID()}`,
      eventId: message.eventId,
      kind: message.kind === 'notice' ? 'notice' : message.kind === 'file' ? 'file' : message.direction === 'out' ? 'outgoing' : 'incoming',
      body: message.body,
      emoticons: message.emoticons || [],
      mine: message.kind !== 'notice' && message.direction === 'out',
      senderPeerId: message.senderPeerId,
      attachmentId: message.attachmentId,
      attachmentMime: message.attachmentMime,
      timestampMs: message.timestampMs,
      reply: message.reply || undefined,
      reactions: message.reactions || [],
      edited: !!message.edited,
      time: clockTime(message.timestampMs),
    }
  }

  function upsertCustomEmoticon(emoticon: ClientEmoticon) {
    customEmoticons = [
      ...customEmoticons.filter((item) => item.assetId !== emoticon.assetId),
      emoticon,
    ].sort((a, b) => a.trigger.localeCompare(b.trigger))
    const replaced = new Set([emoticon.assetId, ...(emoticon.aliases || [])])
    offeredEmoticons = offeredEmoticons.filter((item) => !replaced.has(item.assetId))
  }

  function addMessage(message: ClientMessage) {
    const conversation = conversations[message.peerId] || []
    const next = { ...toChatMessage(message), arrivedAt: Date.now() }
    if (message.direction === 'in') setContactTyping(message.peerId, false)
    if (message.pending && message.eventId) setPending([message.eventId], true)
    if (message.direction === 'in' && message.kind === 'file') markAttachment(message.attachmentId, 'receiving')
    if (message.direction === 'out' && message.kind === 'file' && previewSentImages && message.attachmentId) {
      requestInlinePreview(message.attachmentId, message.attachmentMime)
    }
    conversations = {
      ...conversations,
      [message.peerId]: [...conversation, next],
    }
    const conversationKey = peerConversationKey(message.peerId)
    if (message.direction === 'in' && viewingConversation(conversationKey)) markRead(conversationKey)
    if (message.direction === 'in' && !viewingConversation(conversationKey)) {
      contacts = contacts.map((contact) =>
        contact.peerId === message.peerId
          ? { ...contact, unread: contact.unread + 1 }
          : contact
      )
      const senderName = contacts.find((contact) => contact.peerId === message.peerId)?.name || $t('notif.newMessage')
      notifyTaskbar(conversationKey, senderName, notificationPreview(message.kind, message.body))
    }
    if (message.kind === 'nudge' && !next.mine && !isConversationMuted(conversationKey)) {
      void shakeWindow()
      playNudgeSound()
      if (typeof navigator !== 'undefined' && navigator.vibrate) navigator.vibrate([120, 60, 120])
    } else if (message.direction === 'in' && message.kind !== 'nudge' && effectsSounds && !isConversationMuted(conversationKey)) {
      sounds.messageIn()
    }
    scrollMessages(next.mine, message.peerId)
  }

  // Il messaggio di un file ricevuto: per id allegato, così due file con lo
  // stesso nome non si scambiano. Per nome solo con la cronologia vecchia,
  // che non ha l'id.
  function receivedFileIndex(conversation: ChatMessage[], id: string, filename: string) {
    const byId = conversation.findLastIndex((message) => message.kind === 'file' && message.attachmentId === id)
    if (byId >= 0) return byId
    return conversation.findLastIndex((message) => !message.mine && message.kind === 'file' && !message.attachmentId && message.body === filename)
  }

  function requestInlinePreview(id: string, mime?: string) {
    if (!mime?.startsWith('image/') || attachmentPreviews[id]) return
    void invoke('node_read_attachment', { id, mime, thumbnail: true }).catch((error) => showToast(String(error)))
  }

  function storeInlinePreview(id: string, dataUrl: string) {
    const { [id]: _previous, ...rest } = attachmentPreviews
    const entries = Object.entries(rest)
    // Le chiavi restano in ordine di inserimento: la più vecchia esce per prima.
    const kept = entries.slice(Math.max(0, entries.length - MAX_INLINE_PREVIEWS + 1))
    attachmentPreviews = { ...Object.fromEntries(kept), [id]: dataUrl }
  }

  // Solo con mouse e tastiera fisica: su mobile il fuoco automatico apre la
  // tastiera di sistema (aprendo una chat, o al ritorno nell'app anche sopra
  // la schermata del PIN). Lì la tastiera si apre solo toccando il campo.
  async function focusComposer() {
    if (isMobile || appLocked || privacyCover) return
    await tick()
    if (appLocked || privacyCover) return
    if (messageEditor && !messageEditor.disabled) messageEditor.focus()
  }

  function openMobileChat() {
    if (mobileChatOpen) return
    mobileChatOpen = true
    if (isMobile && typeof history !== 'undefined') history.pushState({ msnnextChat: true }, '')
  }

  function closeMobileChat() {
    if (!mobileChatOpen) return
    blurActiveField()
    if (isMobile && history.state?.msnnextChat) history.back()
    else mobileChatOpen = false
  }

  function selectContact(id: string) {
    listPeek = false
    openMobileChat()
    selectedPeerId = id
    selectedGroupId = ''
    contactName = contacts.find((contact) => contact.peerId === id)?.name || ''
    contactNamePeer = id
    rosterOpen = false
    contacts = contacts.map((contact) =>
      contact.peerId === id ? { ...contact, unread: 0 } : contact
    )
    scrollMessages(true)
    void focusComposer()
    markRead(activeConversationKey())
  }

  function selectGroup(id: string) {
    listPeek = false
    openMobileChat()
    selectedGroupId = id
    selectedPeerId = ''
    detailsOpen = false
    rosterOpen = false
    chatGroups = chatGroups.map((group) => group.id === id ? { ...group, unread: 0 } : group)
    scrollMessages(true)
    void focusComposer()
    markRead(activeConversationKey())
  }

  function senderName(message: ChatMessage) {
    if (message.mine) return displayName
    if (!activeGroup) return activeContact?.name || $t('helper.contact')
    return knownName(message.senderPeerId || '') || `${message.senderPeerId?.slice(0, 8) || $t('helper.participant')}…`
  }

  /** Nome in rubrica, altrimenti quello indicato dal proprietario del gruppo. */
  function knownName(memberId: string, fallback = '') {
    return contacts.find((contact) => contact.peerId === memberId)?.name
      || activeGroup?.memberNames?.[memberId]
      || chatGroups.find((group) => group.memberNames?.[memberId])?.memberNames[memberId]
      || fallback
  }

  function isMe(memberId: string) {
    return memberId === peerId || memberId === activeSelf || linkedDevices.some((device) => device.peerId === memberId)
  }

  function memberName(memberId: string, fallback = '') {
    if (isMe(memberId)) return $t('helper.you', { name: displayName })
    return knownName(memberId, fallback) || `${memberId.slice(0, 8)}…`
  }

  function mentionsMe(text: string) {
    const name = displayName.trim().toLocaleLowerCase()
    return !!name && text.toLocaleLowerCase().includes(`@${name}`)
  }

  /** Testo di un avviso del gruppo (`tipo:valore`, vedi il core). */
  function noticeText(message: ChatMessage) {
    const [type, ...rest] = message.body.split(':')
    const actor = isMe(message.senderPeerId || '') ? $t('notice.you') : knownName(message.senderPeerId || '', $t('helper.participant'))
    // Con "tu" come soggetto il verbo cambia: chiavi `...You` dedicate.
    const byMe = isMe(message.senderPeerId || '')
    if (type === 'created' || type === 'renamed') return $t(`notice.${type}${byMe ? 'You' : ''}`, { actor, name: rest.join(':') })
    const target = rest[0] || ''
    const aboutMe = isMe(target)
    const name = aboutMe ? $t('notice.youLower') : knownName(target, rest.slice(1).join(':') || `${target.slice(0, 8)}…`)
    if (aboutMe && (type === 'left' || type === 'owner' || type === 'admin')) return $t(`notice.${type}Self`)
    return $t(`notice.${type}${byMe && (type === 'added' || type === 'removed') ? 'You' : ''}`, { actor, name })
  }

  function memberBan(group: GroupChat, memberId: string) {
    return group.bans.find((ban) => ban.peerId === memberId
      && (ban.expiresAtMs === null || ban.expiresAtMs > Date.now()))
  }

  function memberRole(group: GroupChat, memberId: string) {
    if (memberId === group.ownerPeerId) return $t('role.owner')
    if (group.admins.includes(memberId)) return $t('role.admin')
    return $t('role.member')
  }

  function canModerateMember(group: GroupChat, memberId: string) {
    if (!activeSelf || isMe(memberId) || memberId === group.ownerPeerId) return false
    if (activeSelf === group.ownerPeerId) return true
    return group.admins.includes(activeSelf) && !group.admins.includes(memberId)
  }

  function memberOnline(memberId: string) {
    return isMe(memberId) ? running : contacts.some((contact) => contact.peerId === memberId && contact.online)
  }

  function memberStatus(memberId: string) {
    if (!memberOnline(memberId)) return 'offline'
    return isMe(memberId) ? presenceStatus : contactStatuses[memberId] || 'online'
  }

  function banLabel(ban: GroupBan) {
    if (ban.expiresAtMs === null) return $t('ban.permanent')
    return $t('ban.until', { date: new Date(ban.expiresAtMs).toLocaleString($locale) })
  }

  async function revokeDevice(device: LinkedDevice) {
    if (!hasRecoveryCode) {
      showToast($t('recovery.needed'))
      return
    }
    if (!await askConfirm({
      title: $t('settings.devices.revokeTitle'),
      body: $t('settings.devices.revokeConfirm', { name: device.name }),
      confirmLabel: $t('settings.devices.revoke'),
      danger: true,
      askCode: true,
    })) return
    const recoveryCode = confirmCode
    confirmCode = ''
    await invoke('node_revoke_device', { peerId: device.peerId, recoveryCode }).catch((error) => showToast(String(error)))
  }

  async function createRecoveryCode(): Promise<boolean> {
    if (!await askConfirm({
      title: $t('recovery.create.title'),
      body: $t('recovery.create.body'),
      confirmLabel: $t('recovery.create.confirm'),
    })) return false
    try {
      await invoke('node_create_recovery_code')
      return true
    } catch (error) {
      showToast(String(error))
      return false
    }
  }

  async function recoverAccount() {
    if (!await askConfirm({
      title: $t('recovery.recover.title'),
      body: $t('recovery.recover.body'),
      confirmLabel: $t('recovery.recover.confirm'),
      danger: true,
      askCode: true,
    })) return
    const code = confirmCode
    confirmCode = ''
    await invoke('node_recover_account', { code }).catch((error) => showToast(String(error)))
  }

  async function copyRecoveryCode(code: string) {
    await navigator.clipboard.writeText(code).catch(() => {})
    showToast($t('recovery.copied'))
  }

  function deviceStatus(device: LinkedDevice) {
    if (device.online) return $t('device.syncing')
    if (!device.lastSeenMs) return $t('device.neverLinked')
    return $t('device.lastSeen', { date: new Date(device.lastSeenMs).toLocaleString($locale) })
  }

  async function moderateGroup(memberId: string, value: string) {
    if (!selectedGroupId || !value) return
    if (value === 'remove') {
      if (!await askConfirm({
        title: $t('confirm.removeMember', { name: memberName(memberId) }),
        body: $t('confirm.removeMemberBody'),
        confirmLabel: $t('confirm.remove'),
        danger: true,
      })) return
      await invoke('node_update_group', { groupId: selectedGroupId, name: null, add: [], remove: [memberId] })
        .catch((error) => showToast(String(error)))
      return
    }
    const [action, duration] = value.split(':')
    if (action === 'permaBan' && !await askConfirm({
      title: $t('confirm.permaBan', { name: memberName(memberId) }),
      body: $t('confirm.permaBanBody'),
      confirmLabel: $t('confirm.ban'),
      danger: true,
    })) return
    await invoke('node_moderate_group', {
      groupId: selectedGroupId,
      peerId: memberId,
      action,
      durationMs: duration ? Number(duration) : null,
    }).catch((error) => showToast(String(error)))
  }

  function openConversationDetails() {
    if (activeContact && contactNamePeer !== activeContact.peerId) {
      contactName = activeContact.name
      contactNamePeer = activeContact.peerId
    }
    detailsOpen = !detailsOpen
  }

  type RosterItem = {
    key: string
    kind: 'contact' | 'group'
    name: string
    preview: string
    lastMs: number
    unread: number
    muted: boolean
    online: boolean
    contact?: Contact
    group?: GroupChat
  }

  function messagePreview(last: ChatMessage | undefined, group: boolean): string {
    if (!last) return ''
    if (last.kind === 'notice') return noticeText(last)
    const prefix = last.mine ? `${$t('roster.you')}: ` : group && last.senderPeerId ? `${memberName(last.senderPeerId)}: ` : ''
    if (last.deleted) return prefix + (last.mine ? $t('msg.deletedByYou') : $t('msg.deletedMessage'))
    if (last.kind === 'nudge') return $t('subtitle.nudge')
    if (last.kind === 'file') return `${prefix}📎 ${last.body}`
    return prefix + markdownToPlain(last.body)
  }

  /** Tinta stabile per gli avatar con iniziale: ogni nome ha il suo colore. */
  function hue(seed: string | undefined): string {
    let h = 0
    for (const ch of seed || '') h = (h * 31 + ch.charCodeAt(0)) >>> 0
    return `--hue:${h % 360}`
  }

  function shortTime(ms: number): string {
    if (!ms) return ''
    const date = new Date(ms)
    const now = new Date()
    const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
    const diff = Math.round((day(now) - day(date)) / 86400000)
    if (diff === 0) return dateFormat($locale, { hour: '2-digit', minute: '2-digit' }).format(date)
    if (diff === 1) return $t('time.yesterday')
    if (diff < 7) return dateFormat($locale, { weekday: 'short' }).format(date)
    return dateFormat($locale, { day: '2-digit', month: '2-digit' }).format(date)
  }

  function dayLabel(ms: number): string {
    const date = new Date(ms)
    const now = new Date()
    const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
    const diff = Math.round((day(now) - day(date)) / 86400000)
    if (diff === 0) return $t('time.today')
    if (diff === 1) return $t('time.yesterday')
    return dateFormat($locale, { weekday: 'long', day: 'numeric', month: 'long', year: date.getFullYear() === now.getFullYear() ? undefined : 'numeric' }).format(date)
  }

  function sameDay(a?: number, b?: number) {
    if (!a || !b) return true
    return sameLocalDay(a, b)
  }

  function contactSubtitle(contact: Contact) {
    const last = conversations[contact.peerId]?.at(-1)
    if (last) {
    if (last.kind === 'nudge') return $t('subtitle.nudge')
      if (last.kind === 'file') return `📎 ${last.body}`
      return markdownToPlain(last.body)
    }
    return contact.secure ? $t('subtitle.protected') : contact.online ? $t('subtitle.connecting') : $t('subtitle.offline')
  }

  type RenderedMessage = {
    slots: PreparedMessage<ClientEmoticon>['slots']
    /** Testo semplice (con emoticon): niente markdown da mostrare. */
    plain?: string
    blocks?: Block[]
  }
  const renderedMessages = new WeakMap<ChatMessage, { emoticons: ClientEmoticon[]; result: RenderedMessage }>()

  // Markdown + emoticon. Il risultato si tiene per messaggio finché le
  // emoticon disponibili non cambiano.
  function renderMessage(message: ChatMessage, availableEmoticons: ClientEmoticon[]): RenderedMessage {
    const cached = renderedMessages.get(message)
    if (cached && cached.emoticons.length === availableEmoticons.length && cached.emoticons.every((item, index) => item === availableEmoticons[index])) return cached.result
    const prepared = prepareMessageText(message.body, message.emoticons || [], availableEmoticons)
    const result: RenderedMessage = looksLikeMarkdown(prepared.text)
      ? { slots: prepared.slots, blocks: parseMarkdown(prepared.text) }
      : { slots: prepared.slots, plain: prepared.text }
    renderedMessages.set(message, { emoticons: availableEmoticons, result })
    return result
  }

  function messageParts(text: string, slots: RenderedMessage['slots']): MessagePart[] {
    return textParts(text, slots)
  }

  // Un link nei messaggi non apre nulla nella finestra dell'app: si copia e il
  // toast mostra dove porta davvero (il testo del link potrebbe mentire).
  async function copyMessageLink(event: MouseEvent, href: string) {
    event.preventDefault()
    await navigator.clipboard.writeText(href).catch(() => {})
    let target = href
    try { target = new URL(href).host || href } catch { /* mailto & co. */ }
    showToast($t('msg.linkCopied', { target }))
  }

  // Campo di scrittura: una textarea semplice. Prima era un contenteditable con
  // le emoticon come nodi non modificabili, e su Android cancellarle faceva
  // chiudere la tastiera, il testo non si selezionava bene e comparivano spazi
  // in più. Ora le emoticon predefinite sono caratteri emoji veri (come su
  // WhatsApp) e quelle personalizzate la loro scorciatoia testuale, che diventa
  // immagine nel messaggio inviato.
  const MAX_DRAFT = 4000
  // Su mobile il pannello emoticon prende il posto della tastiera: finché è
  // aperto il campo non ha il fuoco (altrimenti la tastiera si riapre a ogni
  // tocco) e il cursore vive in `savedCaret`.
  let savedCaret: [number, number] | null = null
  // Tornando alla tastiera il pannello resta finché la tastiera non è su: si
  // restringe da solo (vedi --kb-h in nativeInsets.ts) e la barra di
  // scrittura non salta. Intanto il cursore è già quello vero del campo.
  let emojiClosing = false
  let emojiCloseTimer: ReturnType<typeof setTimeout> | undefined
  const emojiPanelMode = () => isMobile && emojiOpen && !emojiClosing

  function updateMentionQuery() {
    if (!activeGroup || !messageEditor) {
      mentionQuery = null
      return
    }
    const caret = messageEditor.selectionStart ?? messageText.length
    const match = /(?:^|\s)@([^\s@]{0,32})$/.exec(messageText.slice(0, caret))
    mentionQuery = match ? match[1] : null
  }

  /** Sostituisce `@parziale` prima del cursore con `@Nome `. */
  function insertMention(memberId: string) {
    if (!messageEditor) return
    const name = knownName(memberId) || memberId.slice(0, 8)
    const caret = messageEditor.selectionStart ?? messageText.length
    const before = messageText.slice(0, caret).replace(/@[^\s@]*$/, '')
    const after = messageText.slice(caret)
    const inserted = `@${name} `
    messageEditor.focus()
    setDraft(before + inserted + after, before.length + inserted.length)
    messageEditor.setSelectionRange(before.length + inserted.length, before.length + inserted.length)
    mentionQuery = null
  }

  function draftSelection(): [number, number] {
    const length = messageText.length
    if (emojiPanelMode() && savedCaret) return [Math.min(savedCaret[0], length), Math.min(savedCaret[1], length)]
    if (!messageEditor) return [length, length]
    return [messageEditor.selectionStart ?? length, messageEditor.selectionEnd ?? length]
  }

  function resizeEditor() {
    if (!messageEditor) return
    messageEditor.style.height = 'auto'
    messageEditor.style.height = `${messageEditor.scrollHeight}px`
  }

  // Una bozza per conversazione: il testo scritto in una chat non deve
  // restare nel campo (e partire per sbaglio) quando se ne apre un'altra.
  const drafts = new Map<string, string>()
  let draftKey = ''
  $: switchDraft(selectedGroupId ? `group:${selectedGroupId}` : selectedPeerId ? `peer:${selectedPeerId}` : '')

  function switchDraft(key: string) {
    if (key === draftKey) return
    if (draftKey) {
      if (messageText) drafts.set(draftKey, messageText)
      else drafts.delete(draftKey)
    }
    stopTyping()
    draftKey = key
    replyTarget = null
    editTarget = null
    const saved = drafts.get(key) ?? ''
    setDraft(saved, saved.length)
  }

  // Risposta a un messaggio, o modifica di un proprio messaggio: una sola
  // delle due alla volta, e solo nella conversazione aperta.
  let replyTarget: ChatMessage | null = null
  let blockedPeers: string[] = []
  let messageHits: SearchHit[] = []
  let searchTimer: ReturnType<typeof setTimeout> | undefined
  $: scheduleMessageSearch(searchQuery, running)
  let editTarget: ChatMessage | null = null
  let draftBeforeEdit = ''
  const quickReactions = ['👍', '❤️', '😂', '😮', '😢', '🙏']

  function canReply(message: ChatMessage) {
    return !!message.eventId && !message.deleted && canSend
      && (message.kind === 'incoming' || message.kind === 'outgoing' || message.kind === 'file')
  }

  function canEdit(message: ChatMessage) {
    return message.mine && message.kind === 'outgoing' && !!message.eventId && !message.deleted && canSend
      && (message.timestampMs === undefined || Date.now() - message.timestampMs < deleteEveryoneWindowMs)
  }

  function canReact(message: ChatMessage) {
    return !!message.eventId && !message.deleted && message.kind !== 'nudge' && message.kind !== 'notice'
  }

  function startReply(message: ChatMessage) {
    closeMessageMenu()
    if (editTarget) cancelCompose()
    replyTarget = message
    messageEditor?.focus()
  }

  function startEdit(message: ChatMessage) {
    closeMessageMenu()
    replyTarget = null
    if (!editTarget) draftBeforeEdit = messageText
    editTarget = message
    setDraft(message.body, message.body.length)
    messageEditor?.focus()
  }

  function cancelCompose() {
    if (editTarget) setDraft(draftBeforeEdit, draftBeforeEdit.length)
    replyTarget = null
    editTarget = null
    draftBeforeEdit = ''
  }

  /** Chi ha scritto il messaggio citato e cosa diceva: dal messaggio vero se
   *  è ancora in questa chat, altrimenti dall'estratto arrivato con la risposta. */
  function quoted(reply: MessageReply, list: ChatMessage[]) {
    const original = list.find((item) => item.eventId === reply.eventId)
    if (!original) return { author: '', text: reply.excerpt }
    return {
      author: original.mine ? $t('msg.you') : senderName(original),
      text: original.deleted ? $t('msg.deletedMessage') : markdownToPlain(original.body).slice(0, 140),
    }
  }

  // La ricerca nei messaggi parte poco dopo l'ultima lettera digitata.
  function scheduleMessageSearch(text: string, nodeRunning: boolean) {
    if (searchTimer) clearTimeout(searchTimer)
    const query = text.trim()
    if (query.length < 2 || !nodeRunning) {
      messageHits = []
      return
    }
    searchTimer = setTimeout(() => {
      void invoke('node_search_messages', { query }).catch(() => {})
    }, 250)
  }

  /** Divide l'estratto in pezzi, segnando dove compare il testo cercato
   *  (senza distinguere maiuscole e minuscole). */
  function highlightParts(text: string, query: string) {
    const needle = query.trim().toLocaleLowerCase()
    if (!needle) return [{ text, match: false }]
    const haystack = text.toLocaleLowerCase()
    // toLocaleLowerCase può cambiare la lunghezza di qualche carattere raro:
    // in quel caso niente evidenziazione piuttosto che pezzi sfasati.
    if (haystack.length !== text.length) return [{ text, match: false }]
    const parts: { text: string; match: boolean }[] = []
    let from = 0
    for (let at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + needle.length)) {
      if (at > from) parts.push({ text: text.slice(from, at), match: false })
      parts.push({ text: text.slice(at, at + needle.length), match: true })
      from = at + needle.length
    }
    if (from < text.length) parts.push({ text: text.slice(from), match: false })
    return parts
  }

  function hitTitle(hit: SearchHit) {
    if (hit.conversation.startsWith('group:')) {
      const group = chatGroups.find((item) => `group:${item.id}` === hit.conversation)
      const who = hit.mine ? $t('msg.you') : knownName(hit.senderPeerId || '') || $t('helper.participant')
      return `${group?.name || $t('helper.group')} · ${who}`
    }
    const name = contacts.find((item) => item.peerId === hit.conversation)?.name || $t('helper.participant')
    return hit.mine ? `${name} · ${$t('msg.you')}` : name
  }

  /** Apre la chat del risultato e scorre fino al messaggio, caricando le
   *  pagine più vecchie finché serve. */
  async function openSearchHit(hit: SearchHit) {
    const key = hit.conversation
    if (key.startsWith('group:')) {
      const id = key.slice('group:'.length)
      if (!chatGroups.some((group) => group.id === id)) return
      selectGroup(id)
    } else {
      if (!contacts.some((contact) => contact.peerId === key)) return
      selectContact(key)
    }
    for (let page = 0; page < 40; page += 1) {
      await tick()
      if (conversationKey !== key) return
      if ((conversations[key] || []).some((message) => message.eventId === hit.eventId)) {
        await tick()
        await jumpToMessage(hit.eventId)
        return
      }
      if (olderAvailable[key] === false) break
      await loadOlderMessages()
      for (let wait = 0; wait < 100 && loadingOlder === key; wait += 1) {
        await new Promise((resolve) => setTimeout(resolve, 30))
      }
    }
    showToast($t('search.notLoaded'))
  }

  async function jumpToMessage(eventId: string) {
    const selector = `[data-event-id="${CSS.escape(eventId)}"]`
    if (!document.querySelector(selector)) {
      // Messaggio in memoria ma fuori dalla finestra mostrata: la allarga.
      const index = messages.findIndex((message) => message.eventId === eventId)
      if (index < 0 || index >= hiddenOlder) return
      // Altrimenti chi segue il fondo riporterebbe giù la lista appena cresce.
      messagesPinned = false
      shownCounts = { ...shownCounts, [conversationKey]: messages.length - index + 20 }
      await tick()
    }
    const target = document.querySelector(selector)
    if (!target) return
    target.scrollIntoView({ block: 'center', behavior: 'smooth' })
    target.classList.add('jump-highlight')
    setTimeout(() => target.classList.remove('jump-highlight'), 1400)
  }

  /** Le reazioni di un messaggio raggruppate per emoji, nell'ordine di arrivo. */
  function reactionGroups(reactions: MessageReaction[] = []) {
    const groups: { emoji: string; count: number; mine: boolean; names: string }[] = []
    for (const reaction of reactions) {
      const mine = reaction.sender === 'self'
      const name = mine ? $t('msg.you') : knownName(reaction.sender) || activeContact?.name || $t('helper.participant')
      const group = groups.find((item) => item.emoji === reaction.emoji)
      if (group) {
        group.count += 1
        group.mine ||= mine
        group.names += `, ${name}`
      } else groups.push({ emoji: reaction.emoji, count: 1, mine, names: name })
    }
    return groups
  }

  async function react(message: ChatMessage, emoji: string) {
    closeMessageMenu()
    if (!message.eventId || !draftKey) return
    // Toccare la propria reazione la toglie.
    const current = message.reactions?.find((reaction) => reaction.sender === 'self')?.emoji
    try { await invoke('node_react', { conversation: draftKey, eventId: message.eventId, emoji: current === emoji ? '' : emoji }) }
    catch (error) { showToast(String(error)) }
  }

  function patchMessage(eventId: string, change: (message: ChatMessage) => ChatMessage) {
    const next: Record<string, ChatMessage[]> = {}
    for (const [key, list] of Object.entries(conversations)) {
      next[key] = list.some((message) => message.eventId === eventId)
        ? list.map((message) => message.eventId === eventId ? change(message) : message)
        : list
    }
    conversations = next
  }

  // "Sta scrivendo": chi scrive lo ripete ogni pochi secondi; qui l'avviso
  // sparisce da solo se non viene rinnovato.
  const TYPING_SHOWN_MS = 6000
  const TYPING_REPEAT_MS = 4000
  const typingKey = 'msnnext-typing-v1'
  let typingEnabled = typeof localStorage === 'undefined' || localStorage.getItem(typingKey) !== '0'
  $: if (typeof localStorage !== 'undefined') localStorage.setItem(typingKey, typingEnabled ? '1' : '0')
  let typingPeers: Record<string, number> = {}
  const typingTimers = new Map<string, ReturnType<typeof setTimeout>>()
  let typingSentAt = 0
  let typingSentTo = ''

  function setContactTyping(peer: string, active: boolean) {
    clearTimeout(typingTimers.get(peer))
    typingTimers.delete(peer)
    if (active) {
      typingPeers = { ...typingPeers, [peer]: Date.now() + TYPING_SHOWN_MS }
      typingTimers.set(peer, setTimeout(() => setContactTyping(peer, false), TYPING_SHOWN_MS))
    } else if (typingPeers[peer]) {
      const { [peer]: _gone, ...rest } = typingPeers
      typingPeers = rest
    }
  }

  function noteTyping() {
    if (!typingEnabled || !isTauri() || !ready || selectedGroupId || !selectedPeerId || editTarget) return
    if (!messageText.trim()) { stopTyping(); return }
    const now = Date.now()
    if (typingSentTo === selectedPeerId && now - typingSentAt < TYPING_REPEAT_MS) return
    typingSentAt = now
    typingSentTo = selectedPeerId
    void invoke('node_set_typing', { peerId: selectedPeerId, active: true }).catch(() => {})
  }

  function stopTyping() {
    if (!typingSentTo) return
    const peer = typingSentTo
    typingSentTo = ''
    typingSentAt = 0
    if (isTauri()) void invoke('node_set_typing', { peerId: peer, active: false }).catch(() => {})
  }

  function setDraft(text: string, caret: number) {
    messageText = text.slice(0, MAX_DRAFT)
    const at = Math.min(caret, messageText.length)
    if (!messageEditor) return
    messageEditor.value = messageText
    if (emojiPanelMode()) {
      savedCaret = [at, at]
    } else if (document.activeElement === messageEditor) {
      messageEditor.setSelectionRange(at, at)
    }
    resizeEditor()
  }

  function insertAtDraftCaret(text: string) {
    const [start, end] = draftSelection()
    if (!emojiPanelMode()) messageEditor?.focus()
    setDraft(messageText.slice(0, start) + text + messageText.slice(end), start + text.length)
    if (!emojiPanelMode()) messageEditor?.setSelectionRange(start + text.length, start + text.length)
  }

  const graphemes = typeof Intl !== 'undefined' && 'Segmenter' in Intl
    ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    : undefined

  // Backspace del pannello emoticon: toglie la selezione o l'ultimo carattere
  // "visibile" (un'emoji composta come 👍🏽 o ❤️ conta come uno solo).
  function deleteBeforeDraftCaret() {
    const [start, end] = draftSelection()
    if (start !== end) {
      setDraft(messageText.slice(0, start) + messageText.slice(end), start)
      return
    }
    if (start === 0) return
    const before = messageText.slice(0, start)
    let cut = start - 1
    if (graphemes) {
      const segments = [...graphemes.segment(before)]
      cut = segments.length ? segments[segments.length - 1].index : 0
    } else if (/[\uDC00-\uDFFF]/.test(before[start - 1])) {
      cut = start - 2
    }
    setDraft(before.slice(0, cut) + messageText.slice(start), cut)
  }

  let backspaceTimer: ReturnType<typeof setTimeout> | undefined
  function startPanelBackspace(event: PointerEvent) {
    event.preventDefault()
    deleteBeforeDraftCaret()
    const repeat = (delay: number) => {
      backspaceTimer = setTimeout(() => { deleteBeforeDraftCaret(); repeat(60) }, delay)
    }
    repeat(420)
  }
  function stopPanelBackspace() {
    if (backspaceTimer) clearTimeout(backspaceTimer)
    backspaceTimer = undefined
  }

  function toggleEmojiPicker() {
    if (!isMobile) {
      emojiOpen = !emojiOpen
      return
    }
    if (emojiOpen && !emojiClosing) {
      // Di nuovo la tastiera, con il cursore dov'era.
      const [start, end] = draftSelection()
      startEmojiPanelClose()
      messageEditor.focus()
      messageEditor.setSelectionRange(start, end)
      return
    }
    finishEmojiPanelClose()
    savedCaret = messageEditor
      ? [messageEditor.selectionStart ?? messageText.length, messageEditor.selectionEnd ?? messageText.length]
      : null
    // Prima il pannello (alto 0 finché c'è la tastiera), poi giù la tastiera:
    // il pannello cresce mentre lei scende e la barra resta ferma.
    setNativeBackdrop(emojiPanelBackground())
    emojiOpen = true
    blurActiveField()
  }

  function startEmojiPanelClose() {
    if (!emojiOpen || emojiClosing) return
    emojiClosing = true
    setNativeBackdrop(emojiPanelBackground())
    // Tastiera fisica, o la tastiera non si apre: si chiude comunque.
    emojiCloseTimer = setTimeout(finishEmojiPanelClose, 900)
  }

  function finishEmojiPanelClose() {
    if (emojiCloseTimer) clearTimeout(emojiCloseTimer)
    emojiCloseTimer = undefined
    if (emojiClosing) emojiOpen = false
    emojiClosing = false
  }

  function emojiPanelBackground() {
    const value = getComputedStyle(document.documentElement).getPropertyValue('--surface-raised').trim()
    return value || '#ffffff'
  }

  // Su desktop ":)" scritto a mano diventa subito 🙂 (solo a inizio parola, e
  // mai cancellando). Su mobile no: cambiare il testo mentre la tastiera
  // compone la confonde; chi riceve vede comunque l'emoticon.
  function convertTypedShortcut() {
    if (isMobile || !messageEditor) return
    const caret = messageEditor.selectionStart ?? 0
    if (caret !== messageEditor.selectionEnd) return
    const before = messageText.slice(0, caret)
    const match = [...BUILTIN_EMOTICONS]
      .sort((a, b) => b.shortcut.length - a.shortcut.length)
      .find((item) => before.endsWith(item.shortcut) && /(^|\s)$/.test(before.slice(0, -item.shortcut.length)))
    if (!match) return
    const start = caret - match.shortcut.length
    setDraft(messageText.slice(0, start) + match.glyph + messageText.slice(caret), start + match.glyph.length)
    messageEditor.setSelectionRange(start + match.glyph.length, start + match.glyph.length)
  }

  function syncDraft(event?: Event) {
    if (!messageEditor) return
    messageText = messageEditor.value.slice(0, MAX_DRAFT)
    resizeEditor()
    updateMentionQuery()
    noteTyping()
    const inputType = event instanceof InputEvent ? event.inputType : ''
    if (inputType === 'insertText' && !composing && !(event as InputEvent).isComposing) convertTypedShortcut()
  }

  // Ultime emoticon usate, in cima al pannello come su WhatsApp.
  const RECENT_EMOTICONS_KEY = 'msnnext-recent-emoticons-v1'
  let recentEmoticonKeys: string[] = (() => {
    try { return JSON.parse(localStorage.getItem(RECENT_EMOTICONS_KEY) || '[]').filter((key: unknown) => typeof key === 'string').slice(0, 16) }
    catch { return [] }
  })()
  function rememberEmoticon(key: string) {
    recentEmoticonKeys = [key, ...recentEmoticonKeys.filter((item) => item !== key)].slice(0, 16)
    try { localStorage.setItem(RECENT_EMOTICONS_KEY, JSON.stringify(recentEmoticonKeys)) } catch { /* storage non disponibile */ }
  }
  $: recentEmoticons = recentEmoticonKeys
    .map((key) => key.startsWith('c:')
      ? customEmoticons.find((item) => item.assetId === key.slice(2))
      : key.startsWith('u:')
        ? { glyph: key.slice(2), shortcut: '', label: key.slice(2) }
        : BUILTIN_EMOTICONS.find((item) => item.shortcut === key.slice(2)))
    .filter((item): item is Emoticon | ClientEmoticon => !!item)
  function insertAnyEmoticon(item: Emoticon | ClientEmoticon) {
    if ('glyph' in item) insertEmoticon(item)
    else insertCustomEmoticon(item)
  }

  function insertEmoticon(item: Emoticon) {
    if (!canSend) return
    // Carattere emoji vero, senza spazi intorno: si cancella con un tocco.
    insertAtDraftCaret(item.glyph)
    rememberEmoticon(item.shortcut ? `b:${item.shortcut}` : `u:${item.glyph}`)
  }

  // Emoji Unicode standard: un solo handler per griglia invece di uno per
  // bottone (sono quasi duemila).
  function insertStandardEmoji(event: MouseEvent) {
    const glyph = (event.target as HTMLElement).closest<HTMLElement>('[data-emoji]')?.dataset.emoji
    if (glyph) insertEmoticon({ glyph, shortcut: '', label: glyph })
  }

  let emojiPickerEl: HTMLDivElement | undefined
  let emojiSection = 'msn'
  function emojiSectionTop(key: string) {
    const section = emojiPickerEl?.querySelector<HTMLElement>(`[data-emoji-section="${key}"]`)
    const header = emojiPickerEl?.querySelector<HTMLElement>(':scope > header')
    if (!section || !emojiPickerEl) return 0
    // Non offsetTop: su mobile il pannello non è posizionato e offsetTop
    // sarebbe relativo a un antenato.
    const offset = section.getBoundingClientRect().top - emojiPickerEl.getBoundingClientRect().top
    return emojiPickerEl.scrollTop + offset - (header?.offsetHeight ?? 0)
  }
  function showEmojiSection(key: string) {
    if (!emojiPickerEl) return
    emojiPickerEl.scrollTop = emojiSectionTop(key)
    emojiSection = key
  }
  function trackEmojiSection() {
    if (!emojiPickerEl) return
    const top = emojiPickerEl.scrollTop + 2
    let current = 'msn'
    for (const group of standardEmojiGroups) if (emojiSectionTop(group.key) <= top) current = group.key
    emojiSection = current
  }

  function insertCustomEmoticon(item: ClientEmoticon) {
    if (!canSend) return
    // La scorciatoia deve restare una parola a sé per essere riconosciuta.
    const [start, end] = draftSelection()
    const before = messageText.slice(0, start)
    const after = messageText.slice(end)
    insertAtDraftCaret(`${before && !/\s$/.test(before) ? ' ' : ''}${item.trigger}${after && !/^\s/.test(after) ? ' ' : ''}`)
    rememberEmoticon(`c:${item.assetId}`)
  }

  async function loadOlderMessages() {
    const key = conversationKey
    if (hiddenOlder > 0) {
      showMoreMessages(key, Math.min(RENDER_STEP, hiddenOlder))
      return
    }
    const before = messages.find((message) => message.eventId)?.eventId
    if (!key || !before || loadingOlder) {
      olderAvailable = { ...olderAvailable, [key]: false }
      return
    }
    loadingOlder = key
    try {
      if (key.startsWith('group:')) {
        await invoke('node_load_older_group_messages', { groupId: key.slice('group:'.length), beforeEventId: before })
      } else {
        await invoke('node_load_older_messages', { peerId: key, beforeEventId: before })
      }
    } catch (error) {
      loadingOlder = ''
      showToast(String(error))
    }
  }

  function isFresh(message: ChatMessage) {
    return !!message.arrivedAt && Date.now() - message.arrivedAt < 1500
  }

  function prependOlder(key: string, older: ChatMessage[], hasMore: boolean) {
    const previousHeight = messageList?.scrollHeight ?? 0
    // I messaggi appena chiesti si vedono subito.
    if (key === conversationKey) shownCounts = { ...shownCounts, [key]: shownCount + older.length }
    conversations = {
      ...conversations,
      [key]: prependOlderMessages(conversations[key] || [], older),
    }
    olderAvailable = { ...olderAvailable, [key]: hasMore }
    if (loadingOlder === key) loadingOlder = ''
    // Resta sullo stesso messaggio invece di saltare in cima.
    if (key === conversationKey) {
      void tick().then(() => {
        if (messageList) messageList.scrollTop += messageList.scrollHeight - previousHeight
      })
    }
  }

  // In fondo alla conversazione aperta: sempre se `force` (chat appena
  // aperta, messaggio mio), altrimenti solo se l'utente era già sugli ultimi
  // messaggi. Prima scattava a ogni messaggio o caricamento, anche di altre
  // chat, e riportava giù chi stava scorrendo verso l'alto.
  function scrollMessages(force = false, key?: string) {
    // Chiave calcolata qui: `conversationKey` è reattiva e resta indietro
    // quando più eventi arrivano nello stesso tick (avvio, primo contatto).
    const openKey = selectedGroupId ? `group:${selectedGroupId}` : selectedPeerId
    if (key !== undefined && key !== openKey) return
    if (!force && !messagesPinned) return
    messagesPinned = true
    void tick().then(() => {
      if (!messageList || (!force && !messagesPinned)) return
      messageList.scrollTo({ top: messageList.scrollHeight, behavior: force ? 'auto' : 'smooth' })
    })
  }

  async function startNode(saveProfile = true) {
    if (!displayName.trim()) return
    starting = true
    try {
      if (saveProfile) {
        const profile = await invoke<Profile>('profile_save', {
          name: displayName.trim(), avatarPath: null, clearAvatar: false,
          previewSentImages, previewReceivedImages, nudgeSound, fontScale,
          relayAddress, startMinimized,
        })
        avatarDataUrl = profile.avatarDataUrl || ''
      }
      await invoke('node_start', {
        config: {
          name: displayName.trim(),
          connect: directAddress.trim() || null,
          relay: relayAddress.trim() || null,
          hideIp,
        },
      })
      await syncNotificationMutes()
      localStorage.setItem('msnnext-name', displayName.trim())
    } catch (error) {
      showToast(String(error))
    } finally {
      starting = false
    }
  }

  async function stopNode() {
    try {
      await invoke('node_stop')
      running = false
      if (effectsSounds) sounds.signOut()
      contacts = contacts.map((contact) => ({ ...contact, online: false, secure: false }))
    } catch (error) {
      showToast(String(error))
    }
  }

  async function sendMessage() {
    // Gli a capo restano: servono a liste e blocchi markdown.
    const text = messageText.trim()
    if (!text || !canSend || (!selectedPeerId && !selectedGroupId)) return
    // Stesso limite del protocollo (MAX_TEXT_BYTES): il testo resta nel
    // composer così l'utente può accorciarlo.
    if (new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
      showToast($t('toast.messageTooLong', { max: MAX_TEXT_BYTES / 1024 }))
      return
    }
    try {
      if (editTarget) {
        const edited = editTarget
        if (edited.body !== text) await invoke('node_edit_message', { conversation: draftKey, eventId: edited.eventId, text })
        cancelCompose()
        emojiOpen = false
        return
      }
      const replyTo = replyTarget?.eventId ?? null
      if (selectedGroupId) await invoke('node_send_group_text', { groupId: selectedGroupId, text, replyTo })
      else await invoke('node_send_text', { peerId: selectedPeerId, text, replyTo })
      if (effectsSounds) sounds.messageOut()
      replyTarget = null
      stopTyping()
      setDraft('', 0)
      emojiOpen = false
    } catch (error) {
      showToast(String(error))
    }
  }

  async function sendNudge() {
    if (!ready || contactBlocked || !selectedPeerId || selectedGroupId) return
    try {
      await invoke('node_send_nudge', { peerId: selectedPeerId })
    } catch (error) {
      showToast(String(error))
    }
  }

  type DialogFilter = { name: string, extensions: string[] }

  // I dialog passano dal backend, che accetta solo i percorsi scelti qui o trascinati.
  async function pickFile(filters: DialogFilter[] = []) {
    const [path] = await invoke<string[]>('dialog_open', { multiple: false, filters })
    return path ?? null
  }

  async function pickSavePath(defaultPath: string, filters: DialogFilter[] = []) {
    return invoke<string | null>('dialog_save', { defaultPath, filters })
  }

  async function chooseFile() {
    if (!canSend || (!selectedPeerId && !selectedGroupId)) return
    const selected = await pickFile()
    if (!selected) return
    await sendFiles([selected])
  }

  async function cancelFileTransfers() {
    await invoke('node_cancel_file_transfers', { conversation: conversationKey || null }).catch((error) => showToast(String(error)))
  }

  async function answerAttachmentOffer(offer: IncomingAttachmentOffer, accept: boolean) {
    try {
      await invoke(accept ? 'node_accept_attachment' : 'node_reject_attachment', {
        offerId: offer.offerId,
      })
      incomingAttachmentOffers = incomingAttachmentOffers.filter((item) => item.offerId !== offer.offerId)
    } catch (error) {
      showToast(String(error))
    }
  }

  // Incolla dagli appunti: un'immagine diventa un allegato, dopo conferma.
  async function pasteImage(event: ClipboardEvent) {
    const item = Array.from(event.clipboardData?.items || [])
      .find((entry) => entry.kind === 'file' && /^image\/(png|jpeg|gif|webp)$/.test(entry.type))
    const file = item?.getAsFile()
    if (!file) return
    event.preventDefault()
    if (!canSend || (!selectedPeerId && !selectedGroupId)) return
    if (file.size > 25 * 1024 * 1024) {
      showToast($t('toast.pastedImageTooLarge'))
      return
    }
    const targetPeer = selectedPeerId
    const targetGroup = selectedGroupId
    if (!await askConfirm({
      title: $t('confirm.pasteImageTitle'),
      body: $t('confirm.pasteImageBody', { name: activeGroup?.name || activeContact?.name || '', size: Math.max(1, Math.round(file.size / 1024)) }),
      confirmLabel: $t('confirm.send'),
    })) return
    // La chat può essere cambiata mentre la conferma era aperta.
    if (targetPeer !== selectedPeerId || targetGroup !== selectedGroupId) return
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      let binary = ''
      for (let index = 0; index < bytes.length; index += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000))
      }
      const path = await invoke<string>('clipboard_image_save', { data: btoa(binary) })
      await sendFiles([path])
    } catch (error) { showToast(String(error)) }
  }

  async function sendFiles(paths: string[]) {
    if (!canSend || (!selectedPeerId && !selectedGroupId) || !paths.length) return
    const targetPeer = selectedPeerId
    const targetGroup = selectedGroupId
    const targetCount = targetGroup ? Math.max(1, groupOnline) : 1
    pendingFileCount += paths.length * targetCount
    fileSending = true
    for (const path of paths) {
      try {
        if (targetGroup) await invoke('node_send_group_file', { groupId: targetGroup, path })
        else await invoke('node_send_file', { peerId: targetPeer, path })
      } catch (error) {
        pendingFileCount = Math.max(0, pendingFileCount - targetCount)
        fileSending = pendingFileCount > 0
        showToast(String(error))
      }
    }
  }


  function showContactMenu(event: MouseEvent, contact: Contact) {
    event.preventDefault()
    contextPeerId = contact.peerId
    contextGroupId = ''
    contextX = Math.min(event.clientX, window.innerWidth - 230)
    contextY = Math.min(event.clientY, window.innerHeight - 320)
  }

  function showGroupMenu(event: MouseEvent, group: GroupChat) {
    event.preventDefault()
    contextGroupId = group.id
    contextPeerId = ''
    contextX = Math.min(event.clientX, window.innerWidth - 230)
    contextY = Math.min(event.clientY, window.innerHeight - 255)
  }

  function closeContextMenu() {
    contextPeerId = ''
    contextGroupId = ''
  }

  function manageContact(peerId: string) {
    selectContact(peerId)
    contactName = contacts.find((contact) => contact.peerId === peerId)?.name || ''
    contactNamePeer = peerId
    detailsOpen = true
    closeContextMenu()
  }

  function openGroupCreation() {
    groupName = ''
    groupMemberIds = []
    groupAddMode = false
    groupPickerQuery = ''
    groupCreateOpen = true
  }

  function openGroupAdd() {
    groupMemberIds = []
    groupAddMode = true
    groupPickerQuery = ''
    groupCreateOpen = true
  }

  async function addGroupMembers() {
    if (!selectedGroupId || !groupMemberIds.length) return
    try {
      await invoke('node_update_group', { groupId: selectedGroupId, name: null, add: groupMemberIds, remove: [] })
      groupCreateOpen = false
      showToast($t('toast.membersAdded', { count: groupMemberIds.length }))
    } catch (error) {
      showToast(String(error))
    }
  }

  async function renameGroup() {
    const name = groupNameDraft.trim()
    editingGroupName = false
    if (!selectedGroupId || !name || name === activeGroup?.name) return
    await invoke('node_update_group', { groupId: selectedGroupId, name, add: [], remove: [] })
      .catch((error) => showToast(String(error)))
  }

  async function leaveGroup(id = selectedGroupId) {
    const group = chatGroups.find((item) => item.id === id)
    if (!group || !await askConfirm({
      title: $t('confirm.leaveGroupTitle', { name: group.name }),
      body: group.ownerPeerId === group.members.find(isMe) && group.members.length > 1 ? $t('confirm.leaveGroupOwnerBody') : $t('confirm.leaveGroupBody'),
      confirmLabel: $t('confirm.leave'),
      danger: true,
    })) return
    closeContextMenu()
    await invoke('node_leave_group', { groupId: id }).catch((error) => showToast(String(error)))
  }

  function toggleGroupMember(peerId: string) {
    groupMemberIds = groupMemberIds.includes(peerId)
      ? groupMemberIds.filter((id) => id !== peerId)
      : [...groupMemberIds, peerId]
  }

  async function createChatGroup() {
    if (!groupName.trim() || groupMemberIds.length < 2) return
    try {
      pendingGroupCreation = true
      await invoke('node_create_chat_group', { name: groupName.trim(), members: groupMemberIds })
    } catch (error) {
      pendingGroupCreation = false
      showToast(String(error))
    }
  }

  async function clearGroupConversation() {
    if (!selectedGroupId || !await askConfirm({
      title: $t('confirm.clearGroupTitle'),
      body: $t('confirm.clearBody'),
      confirmLabel: $t('confirm.delete'),
      danger: true,
    })) return
    await invoke('node_clear_group_conversation', { groupId: selectedGroupId })
      .catch((error) => showToast(String(error)))
  }

  async function deleteChatGroup() {
    if (!selectedGroupId || !await askConfirm({
      title: $t('confirm.deleteGroupTitle'),
      body: $t('confirm.deleteGroupBody'),
      confirmLabel: $t('confirm.remove'),
      danger: true,
    })) return
    const id = selectedGroupId
    selectedGroupId = ''
    await invoke('node_delete_chat_group', { groupId: id })
      .catch((error) => showToast(String(error)))
  }

  async function openAttachment(message: ChatMessage) {
    if (!message.attachmentId || !message.attachmentMime) {
      showToast($t('toast.oldFileNoArchive'))
      return
    }
    // I video ricevuti non vengono riprodotti nella WebView con i byte del
    // mittente: si esportano e si aprono con il player di sistema.
    if (message.attachmentMime.startsWith('image/') || (message.mine && message.attachmentMime.startsWith('video/'))) {
      await invoke('node_read_attachment', {
        id: message.attachmentId, mime: message.attachmentMime, thumbnail: false,
      }).catch((error) => showToast(String(error)))
      return
    }
    const path = await pickSavePath(message.body)
    if (path) await invoke('node_export_attachment', {
      id: message.attachmentId, path,
    }).catch((error) => showToast(String(error)))
  }

  async function chooseEmoticonFile() {
    const selected = await pickFile([{ name: 'Emoticon', extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp'] }])
    if (!selected) return
    emoticonPath = selected
    emoticonTrigger = ''
    emoticonCreateOpen = true
  }

  async function createCustomEmoticon() {
    if (!emoticonPath || !emoticonTrigger.trim()) return
    try {
      pendingEmoticonAction = $t('emo.created')
      await invoke('node_create_emoticon', {
        path: emoticonPath,
        trigger: emoticonTrigger.trim(),
      })
    } catch (error) {
      pendingEmoticonAction = ''
      showToast(String(error))
    }
  }

  function openSaveEmoticon(emoticon: ClientEmoticon) {
    emoticonToSave = emoticon
    emoticonTrigger = emoticon.trigger
    emoticonSaveOpen = true
  }

  async function saveReceivedEmoticon() {
    if (!emoticonToSave || !emoticonTrigger.trim()) return
    try {
      pendingEmoticonAction = emoticonToSave.saved ? $t('emo.shortcutUpdated') : $t('emo.saved')
      await invoke(emoticonToSave.saved ? 'node_update_emoticon' : 'node_save_emoticon', {
        assetId: emoticonToSave.assetId,
        trigger: emoticonTrigger.trim(),
      })
    } catch (error) {
      pendingEmoticonAction = ''
      showToast(String(error))
    }
  }

  async function deleteEmoticon() {
    if (!emoticonToSave?.saved || !await askConfirm({
      title: $t('confirm.deleteEmoticonTitle'),
      body: $t('confirm.deleteEmoticonBody', { trigger: emoticonToSave.trigger }),
      confirmLabel: $t('confirm.delete'),
      danger: true,
    })) return
    pendingEmoticonAction = $t('emo.deleting')
    try {
      await invoke('node_delete_emoticon', { assetId: emoticonToSave.assetId })
    } catch (error) {
      pendingEmoticonAction = ''
      showToast(String(error))
    }
  }

  async function setAutostart(enabled: boolean) {
    try {
      await invoke('autostart_set', { enabled })
      autostartEnabled = enabled
    } catch (error) {
      autostartEnabled = !enabled
      showToast(String(error))
    }
  }

  async function saveProfile(
    avatarPath: string | null = null,
    clearAvatar = false,
    closeAfterSave = true,
  ) {
    if (!displayName.trim()) return
    try {
      const profile = await invoke<Profile>('profile_save', {
        name: displayName.trim(), avatarPath, clearAvatar,
        previewSentImages, previewReceivedImages, nudgeSound, fontScale,
        relayAddress, startMinimized,
      })
      displayName = profile.name
      avatarDataUrl = profile.avatarDataUrl || ''
      localStorage.setItem('msnnext-name', profile.name)
      if (profileOpen) snapshotSettings()
      if (closeAfterSave) profileOpen = false
      showToast(closeAfterSave ? $t('toast.settingsSaved') : $t('toast.avatarUpdated'))
    } catch (error) {
      showToast(String(error))
    }
  }

  async function chooseAvatar() {
    const selected = await pickFile([{ name: 'Profile image', extensions: ['png', 'jpg', 'jpeg', 'webp'] }])
    if (selected) await saveProfile(selected, false, false)
  }

  async function renameContact() {
    if (!selectedPeerId || !contactName.trim()) return
    try {
      await invoke('node_rename_contact', { peerId: selectedPeerId, name: contactName.trim() })
    } catch (error) { showToast(String(error)) }
  }

  async function clearConversation() {
    if (!selectedPeerId || !await askConfirm({
      title: $t('confirm.clearChatTitle'),
      body: $t('confirm.clearBody'),
      confirmLabel: $t('confirm.delete'),
      danger: true,
    })) return
    try { await invoke('node_clear_conversation', { peerId: selectedPeerId }) }
    catch (error) { showToast(String(error)) }
  }

  async function toggleContactBlocked() {
    if (!selectedPeerId || !activeContact) return
    const blocked = !contactBlocked
    if (blocked && !await askConfirm({
      title: $t('confirm.blockContactTitle', { name: activeContact.name }),
      body: $t('confirm.blockContactBody'),
      confirmLabel: $t('details.blockContact'),
      danger: true,
    })) return
    try { await invoke('node_set_contact_blocked', { peerId: selectedPeerId, blocked }) }
    catch (error) { showToast(String(error)) }
  }

  async function deleteContact() {
    if (!selectedPeerId || !await askConfirm({
      title: $t('confirm.deleteContactTitle', { name: activeContact?.name || '' }),
      body: $t('confirm.deleteContactBody'),
      confirmLabel: $t('confirm.delete'),
      danger: true,
    })) return
    try { await invoke('node_delete_contact', { peerId: selectedPeerId }) }
    catch (error) { showToast(String(error)) }
  }

  async function importContact() {
    if (!contactLink.trim().startsWith('msnnext://add/')) {
      showToast($t('toast.contactLinkInvalid'))
      return
    }
    try {
      await invoke('node_import_contact', { link: contactLink.trim() })
      contactLink = ''
      showToast($t('toast.contactAdded'))
    } catch (error) {
      showToast(String(error))
    }
  }

  // Link aperto da fuori (fotocamera, browser): chiede conferma, perché
  // qualunque pagina può aprire un msnnext://add/.
  let pendingContactLink = ''

  function handleOpenUrls(urls: string[]) {
    // QR del dispositivo letto con la fotocamera di sistema: apre il
    // collegamento con il codice già inserito (dal setup serve prima il nome).
    const deviceLink = urls.find((url) => url.startsWith('msnnext://device/'))
    if (deviceLink) {
      if (running && !setupOpen) {
        pendingDeviceLink = deviceLink
        joinDevicePairing()
      } else if (devicePairingOpen && devicePairingMode === 'join') {
        devicePairingLink = deviceLink
      } else {
        pendingDeviceLink = deviceLink
        showToast($t('toast.deviceLinkPending'))
      }
      return
    }
    const link = urls.find((url) => url.startsWith('msnnext://add/'))
    if (!link) return
    pendingContactLink = link
    if (running) void addContactFromLink()
  }

  async function addContactFromLink() {
    const link = pendingContactLink
    pendingContactLink = ''
    const accepted = await askConfirm({
      title: $t('deepLink.addTitle'),
      body: $t('deepLink.addBody'),
      confirmLabel: $t('connect.addToList'),
    })
    if (!accepted) return
    contactLink = link
    await importContact()
  }

  async function scanContactQr() {
    const selected = await pickFile([{ name: 'QR images', extensions: ['png', 'jpg', 'jpeg', 'webp', 'gif'] }])
    if (!selected) return
    try {
      contactLink = await invoke<string>('scan_contact_qr', { path: selected })
      await importContact()
    } catch (error) {
      showToast(String(error))
    }
  }

  function resetInvite() {
    inviteCode = ''
    inviteExpiresAt = 0
    inviteRequested = false
    joinCode = ''
    joiningInvite = false
  }

  async function createInvite() {
    if (!running) return
    inviteRequested = true
    try {
      await invoke('node_create_invite')
    } catch (error) {
      inviteRequested = false
      showToast(String(error))
    }
  }

  async function cancelInvite() {
    inviteCode = ''
    try { await invoke('node_cancel_invite') } catch (error) { showToast(String(error)) }
  }

  async function copyInviteCode() {
    if (!inviteCode) return
    await navigator.clipboard.writeText(inviteCode)
    showToast($t('toast.inviteCopied'))
  }

  async function joinInvite() {
    const code = joinCode.trim()
    if (!running || !code || joiningInvite) return
    joiningInvite = true
    try {
      await invoke('node_join_invite', { code })
    } catch (error) {
      joiningInvite = false
      showToast(String(error))
    }
  }

  async function scanContactCamera() {
    try {
      const result = await scan({ windowed: false, formats: [Format.QRCode] })
      const content = typeof result === 'string' ? result : result?.content
      if (!content) return
      contactLink = content
      await importContact()
    } catch (error) {
      showToast(String(error))
    }
  }

  async function createContactLink() {
    if (!running) return
    linkRequested = true
    try {
      await invoke('node_request_contact_link')
    } catch (error) {
      linkRequested = false
      showToast(String(error))
    }
  }

  async function openContacts() {
    connectOpen = true
    if (!ownContactLink && running) await createContactLink()
  }

  async function copyOwnLink() {
    if (!ownContactLink) return
    await navigator.clipboard.writeText(ownContactLink)
    showToast($t('toast.contactLinkCopied'))
  }

  async function saveContactQr() {
    if (!ownContactQr) return
    const path = await pickSavePath('msnnext-contact.png', [{ name: 'PNG image', extensions: ['png'] }])
    if (!path) return
    await invoke('save_contact_qr', { path, dataUrl: ownContactQr })
      .then(() => showToast($t('toast.qrSaved')))
      .catch((error) => showToast(String(error)))
  }

  async function shareDevicePairing() {
    if (!running) {
      showToast($t('toast.goOnlineLinkDevice'))
      return
    }
    if (!hasRecoveryCode) {
      // Senza chiave principale non si certifica nessun dispositivo: la si
      // crea e, chiusa la finestra del codice, si mostra subito il QR.
      shareAfterRecoveryCode = await createRecoveryCode()
      return
    }
    devicePairingMode = 'share'
    devicePairingOpen = true
    devicePairingLink = ''
    devicePairingQr = ''
    devicePairingBusy = true
    try {
      await invoke('node_request_device_link')
    } catch (error) {
      devicePairingBusy = false
      showToast(String(error))
    }
  }

  function joinDevicePairing(fromSetup = false) {
    if (!running) {
      showToast($t('toast.goOnlineLinkThis'))
      return
    }
    devicePairingFromSetup = fromSetup
    devicePairingMode = 'join'
    devicePairingLink = pendingDeviceLink
    pendingDeviceLink = ''
    devicePairingQr = ''
    devicePairingBusy = false
    devicePairingOpen = true
  }

  // Dal setup iniziale: collega questo dispositivo a un account esistente
  // scansionando/incollando il codice dal PC. Serve prima essere online (crea
  // l'identità locale che diventa un dispositivo collegato).
  async function linkDeviceFromSetup() {
    if (!displayName.trim()) {
      showToast($t('setup.nameFirst'))
      return
    }
    // node_start ritorna prima che il nodo sia partito: `running` arriva con
    // l'evento `started`. Senza aspettarlo il pairing non si apriva e
    // `started` chiudeva il setup, lasciando un account vuoto.
    if (!running) {
      await startNode()
      starting = true
      try {
        await waitForStart(60_000)
      } catch (error) {
        showToast(String(error))
        return
      } finally {
        starting = false
      }
    }
    setupOpen = false
    joinDevicePairing(true)
  }

  // Chiuso il pairing aperto dal setup senza collegarsi: l'account vuoto
  // creato per l'occasione si scarta e si torna al setup.
  async function closeDevicePairing() {
    devicePairingOpen = false
    if (!devicePairingFromSetup) return
    devicePairingFromSetup = false
    try {
      await eraseAccount(true)
    } catch (error) {
      showToast(String(error))
    }
    setupOpen = true
  }

  // Questo dispositivo ha già un suo account in uso: chat, contatti o altri
  // dispositivi. Collegarlo a un altro account li cancellerebbe da qui.
  function accountInUse() {
    return contacts.length > 0
      || chatGroups.length > 0
      || linkedDevices.length > 0
      || Object.values(conversations).some((messages) => messages.length > 0)
  }

  async function importDevicePairing() {
    const link = devicePairingLink.trim()
    if (!link || devicePairingBusy) return
    let target: DeviceLinkPreview
    try {
      target = await invoke<DeviceLinkPreview>('device_link_preview', { link })
    } catch (error) {
      showToast(String(error))
      return
    }
    // Il codice di un contatto è di un'altra persona: mai unire gli account.
    if (contacts.some((contact) => contact.peerId === target.peerId)) {
      showToast($t('pairing.contactBlocked', { name: target.name }))
      return
    }
    if (!devicePairingFromSetup && accountInUse()) {
      const accepted = await askConfirm({
        title: $t('pairing.switchTitle', { name: target.name }),
        body: $t('pairing.switchBody', { me: displayName, name: target.name }),
        warning: otherDevicesLine() ?? $t('logout.lastDevice'),
        confirmLabel: $t('pairing.switchConfirm'),
        danger: true,
      })
      if (!accepted) return
      devicePairingBusy = true
      try {
        // Esce dall'account attuale e riparte vuoto, con lo stesso nome del
        // dispositivo: riceverà solo i dati dell'account a cui si collega.
        await eraseAccount(true)
        await startNode()
        if (!running) await waitForStart()
      } catch (error) {
        devicePairingBusy = false
        showToast(String(error))
        setupOpen = true
        return
      }
    }
    devicePairingBusy = true
    try {
      await invoke('node_import_device_link', { link })
    } catch (error) {
      devicePairingBusy = false
      showToast(String(error))
    }
  }

  function waitForStart(timeoutMs = 15_000): Promise<void> {
    return new Promise((resolve, reject) => {
      const started = Date.now()
      const poll = () => {
        if (running) resolve()
        else if (Date.now() - started > timeoutMs) reject(new Error($t('pairing.startTimeout')))
        else setTimeout(poll, 100)
      }
      poll()
    })
  }

  async function scanDevicePairingCamera() {
    if (devicePairingBusy) return
    try {
      const result = await scan({ windowed: false, formats: [Format.QRCode] })
      const content = typeof result === 'string' ? result : result?.content
      if (content) {
        devicePairingLink = content
        await importDevicePairing()
      }
    } catch (error) {
      showToast(String(error))
    }
  }

  async function scanDevicePairingQr() {
    const selected = await pickFile([{ name: 'QR images', extensions: ['png', 'jpg', 'jpeg', 'webp', 'gif'] }])
    if (!selected) return
    try {
      devicePairingLink = await invoke<string>('scan_contact_qr', { path: selected })
      await importDevicePairing()
    } catch (error) {
      showToast(String(error))
    }
  }

  async function copyDevicePairingLink() {
    if (!devicePairingLink) return
    await navigator.clipboard.writeText(devicePairingLink)
    showToast($t('toast.deviceCodeCopied'))
  }

  async function saveDevicePairingQr() {
    if (!devicePairingQr) return
    const path = await pickSavePath('msnnext-device.png', [{ name: 'PNG image', extensions: ['png'] }])
    if (!path) return
    await invoke('save_contact_qr', { path, dataUrl: devicePairingQr })
      .then(() => showToast($t('toast.deviceQrSaved')))
      .catch((error) => showToast(String(error)))
  }

  async function prepareAccountBackupExport() {
    if (running) {
      showToast($t('toast.goOfflineBackup'))
      return
    }
    const path = await pickSavePath('msnnext-account.msnnext-account', [{ name: 'msnnext account backup', extensions: ['msnnext-account'] }])
    if (!path) return
    accountBackupMode = 'export'
    accountBackupPath = path
    accountBackupPassword = ''
    accountBackupOpen = true
  }

  async function prepareAccountBackupImport() {
    if (running) {
      showToast($t('toast.goOfflineRestore'))
      return
    }
    const path = await pickFile([{ name: 'msnnext account backup', extensions: ['msnnext-account'] }])
    if (!path) return
    accountBackupMode = 'import'
    accountBackupPath = path
    accountBackupPassword = ''
    accountBackupOpen = true
  }

  async function submitAccountBackup() {
    if (accountBackupPassword.length < 12 || accountBackupBusy) return
    accountBackupBusy = true
    try {
      await invoke(accountBackupMode === 'export' ? 'account_backup_export' : 'account_backup_import', {
        password: accountBackupPassword,
        path: accountBackupPath,
      })
      accountBackupOpen = false
      accountBackupPassword = ''
      if (accountBackupMode === 'export') {
        showToast($t('toast.accountSaved'))
        return
      }
      peerId = ''
      ownFingerprint = ''
      ownContactLink = ''
      ownContactQr = ''
      resetInvite()
      contacts = []
      conversations = {}
      selectedPeerId = ''
      selectedGroupId = ''
      profileOpen = false
      showToast($t('toast.accountRestored'))
      await startNode()
    } catch (error) {
      showToast(String(error))
    } finally {
      accountBackupBusy = false
    }
  }

  async function shakeWindow() {
    if (appWindow) {
      try {
        const origin = await appWindow.outerPosition()
        for (const offset of [-14, 14, -11, 11, -7, 7, 0]) {
          await appWindow.setPosition(new PhysicalPosition(origin.x + offset, origin.y))
          await new Promise((resolve) => window.setTimeout(resolve, 45))
        }
        return
      } catch {
        // La webview resta il fallback quando il window manager vieta lo spostamento.
      }
    }
    const frame = document.querySelector('.app-frame')
    frame?.classList.add('shake')
    window.setTimeout(() => frame?.classList.remove('shake'), 700)
  }

  function playNudgeSound() {
    if (!nudgeSound) return
    sounds.nudge()
  }

  function showToast(text: string) {
    toastText = text
    clearTimeout(toastTimer)
    toastTimer = setTimeout(() => toastText = '', 3200)
  }

  function openMessageMenu(event: MouseEvent, message: ChatMessage) {
    if (message.deleted || message.kind === 'nudge') return
    event.preventDefault()
    messageMenu = {
      message,
      x: Math.min(event.clientX, window.innerWidth - 230),
      y: Math.max(8, Math.min(event.clientY, window.innerHeight - 20 - 46 * Number(canReact(message)) - 35 * (1 + Number(canDeleteForEveryone(message)) + Number(canCopyMessage(message)) + Number(canReply(message)) + Number(canEdit(message))))),
    }
  }

  // Nel campo di scrittura un nome lungo verrebbe tagliato a metà parola:
  // basta il primo nome.
  function composerName(name: string) {
    return name.length > 18 ? name.split(/\s+/)[0] : name
  }

  function canCopyMessage(message: ChatMessage) {
    return (message.kind === 'incoming' || message.kind === 'outgoing') && !!message.body.trim()
  }

  async function copyMessageText(message: ChatMessage) {
    closeMessageMenu()
    try {
      await navigator.clipboard.writeText(message.body)
      showToast($t('msg.copied'))
    } catch (error) {
      showToast(String(error))
    }
  }

  function closeMessageMenu() {
    messageMenu = null
  }

  function canDeleteForEveryone(message: ChatMessage) {
    return message.mine && !!message.eventId && !message.deleted
      && (message.timestampMs === undefined || Date.now() - message.timestampMs < deleteEveryoneWindowMs)
  }

  // Testi inviati che aspettano ancora la conferma del destinatario (in coda
  // se è offline). La conferma è quella che il protocollo manda già.
  let pendingIds = new Set<string>()

  function setPending(ids: string[], pending: boolean) {
    const next = new Set(pendingIds)
    for (const id of ids) {
      if (pending) next.add(id)
      else next.delete(id)
    }
    pendingIds = next
  }

  function markMessageFailed(eventId: string) {
    const next: Record<string, ChatMessage[]> = {}
    for (const [key, list] of Object.entries(conversations)) {
      next[key] = list.map((message) => message.eventId === eventId ? { ...message, failed: true } : message)
    }
    conversations = next
  }

  function markMessageDeleted(eventId: string) {
    const next: Record<string, ChatMessage[]> = {}
    for (const [key, list] of Object.entries(conversations)) {
      next[key] = list.map((message) => message.eventId === eventId
        ? { ...message, deleted: true, body: '', emoticons: [], attachmentId: undefined }
        : message)
    }
    conversations = next
  }

  async function deleteMessageForMe(message: ChatMessage) {
    closeMessageMenu()
    const next: Record<string, ChatMessage[]> = {}
    for (const [key, list] of Object.entries(conversations)) {
      next[key] = list.filter((item) => item.id !== message.id)
    }
    conversations = next
    if (!message.eventId) return
    try { await invoke('node_delete_message_for_me', { eventId: message.eventId }) }
    catch (error) { showToast(String(error)) }
  }

  async function deleteMessageForEveryone(message: ChatMessage) {
    closeMessageMenu()
    if (!message.eventId || !(selectedPeerId || selectedGroupId)) return
    markMessageDeleted(message.eventId)
    try {
      if (selectedGroupId) await invoke('node_delete_group_message_for_everyone', { groupId: selectedGroupId, eventId: message.eventId })
      else await invoke('node_delete_message_for_everyone', { peerId: selectedPeerId, eventId: message.eventId })
    } catch (error) { showToast(String(error)) }
  }

  async function setPresenceStatus(status: string) {
    presenceStatus = status
    statusMenuOpen = false
    if (!isTauri() || !running) return
    try { await invoke('node_set_presence_status', { status }) }
    catch (error) { showToast(String(error)) }
  }

  async function acceptContactRequest(peerId: string) {
    contactRequests = contactRequests.filter((request) => request.peerId !== peerId)
    try { await invoke('node_accept_contact_request', { peerId }) }
    catch (error) { showToast(String(error)) }
  }

  async function requestPendingContactRequests() {
    if (!isTauri() || !running) return
    try { await invoke('node_request_pending_contact_requests') }
    catch (error) { console.warn('Richieste contatto non recuperabili', error) }
  }

  async function rejectContactRequest(peerId: string) {
    contactRequests = contactRequests.filter((request) => request.peerId !== peerId)
    try { await invoke('node_reject_contact_request', { peerId }) }
    catch (error) { showToast(String(error)) }
  }
</script>

<svelte:window bind:innerWidth={windowWidth} />

<main inert={appLocked || privacyCover} class:details-open={detailsOpen} class:roster-open={rosterOpen} class:mobile-chat-open={mobileChatOpen} class:list-resizing={listResizing} class="app-frame">
  <!-- svelte-ignore a11y_no_static_element_interactions -- native window drag has keyboard-accessible controls beside it -->
  <header class="app-titlebar" onmousedown={dragWindow} ondblclick={maximizeWindow}>
    <div class="wordmark" aria-label="msnnext">
      <span class="wordmark-people" aria-hidden="true"><i></i><i></i></span>
      <strong>msnnext</strong>
      <small>messenger</small>
    </div>
    <div class="titlebar-tools">
      {#if updateCandidate}
        <button
          class="titlebar-update"
          disabled={updateStatus === 'downloading' || updateStatus === 'installing'}
          title={$t('update.install', { version: updateCandidate.version })}
          onclick={installUpdate}
        >
          <Download size={14} />
          <span>{updateStatus === 'downloading' ? `${updateProgress || '…'}%` : updateStatus === 'installing' ? $t('update.restarting') : $t('update.updateTo', { version: updateCandidate.version })}</span>
        </button>
      {/if}
      <div class="window-controls">
        <button aria-label={$t('window.minimize')} title={$t('window.minimize')} onclick={() => void appWindow?.minimize()}><Minus size={15} /></button>
        <button aria-label={$t('window.maximize')} title={$t('window.maximize')} onclick={() => void appWindow?.toggleMaximize()}><Square size={12} /></button>
        <button class="window-close" aria-label={$t('window.close')} title={$t('window.close')} onclick={() => void appWindow?.close()}><X size={16} /></button>
      </div>
    </div>
  </header>

  <div class="workspace">
    <nav class="app-nav" aria-label={$t('nav.label')}>
      <button class:active={view === 'chats'} aria-current={view === 'chats' ? 'page' : undefined} onclick={() => goTo('chats')}>
        <span class="nav-icon"><MessageCircleMore size={22} />{#if totalUnread}<b class="nav-badge">{totalUnread > 99 ? '99+' : totalUnread}</b>{/if}</span>
        <small>{$t('nav.chats')}</small>
      </button>
      <button class:active={view === 'contacts'} aria-current={view === 'contacts' ? 'page' : undefined} onclick={() => goTo('contacts')}>
        <span class="nav-icon"><UsersRound size={22} />{#if contactRequests.length}<b class="nav-badge">{contactRequests.length}</b>{/if}</span>
        <small>{$t('nav.contacts')}</small>
      </button>
      <button class:active={view === 'settings'} aria-current={view === 'settings' ? 'page' : undefined} onclick={() => goTo('settings')}>
        <span class="nav-icon"><Settings size={22} />{#if updateCandidate}<b class="nav-badge dot"></b>{/if}</span>
        <small>{$t('nav.settings')}</small>
      </button>
      <span class="nav-spacer"></span>
      <button class="nav-me avatar-shell me" style={hue(peerId)} aria-haspopup="menu" aria-expanded={statusMenuOpen} title={`${displayName} · ${running ? $t(`status.${presenceStatus}`) : $t('profile.offline')}`} onclick={() => statusMenuOpen = !statusMenuOpen}>
        {#if avatarDataUrl}<img src={avatarDataUrl} alt="" />{:else}<span>{displayName.slice(0, 1).toUpperCase()}</span>{/if}
        <i class:online={running} data-status={running ? presenceStatus : 'offline'}></i>
      </button>
    </nav>

    <aside class="contacts-pane" aria-hidden={listHidden || undefined}>
      <header class="pane-header">
        <button class="pane-me avatar-shell me" style={hue(peerId)} aria-haspopup="menu" aria-expanded={statusMenuOpen} title={$t('status.change')} onclick={() => statusMenuOpen = !statusMenuOpen}>
          {#if avatarDataUrl}<img src={avatarDataUrl} alt="" />{:else}<span>{displayName.slice(0, 1).toUpperCase()}</span>{/if}
          <i class:online={running} data-status={running ? presenceStatus : 'offline'}></i>
        </button>
        <h1>{listView === 'contacts' ? $t('nav.contacts') : $t('nav.chats')}</h1>
        {#if updateCandidate}
          {@const updateBusy = updateStatus === 'downloading' || updateStatus === 'installing'}
          {@const updateLabel = updateBusy ? (updateStatus === 'installing' ? $t('update.restarting') : $t('settings.updates.progress', { percent: updateProgress })) : $t('update.install', { version: updateCandidate.version })}
          <button
            class="roster-update pane-action"
            class:busy={updateBusy}
            class:determinate={updateStatus === 'downloading' && updateProgress > 0}
            aria-label={updateLabel}
            aria-busy={updateBusy || undefined}
            title={updateLabel}
            disabled={updateBusy}
            onclick={installUpdate}
          >
            {#if updateBusy}
              <svg class="update-ring" viewBox="0 0 40 40" aria-hidden="true">
                <circle class="update-ring-track" cx="20" cy="20" r="17" />
                <circle class="update-ring-bar" cx="20" cy="20" r="17" pathLength="100" style={`stroke-dashoffset: ${updateStatus === 'downloading' && updateProgress > 0 ? 100 - updateProgress : 72}`} />
              </svg>
              {#if updateStatus === 'downloading' && updateProgress > 0}
                <span class="update-percent">{updateProgress}<small>%</small></span>
              {:else}
                <span class="update-arrow"><Download size={16} /></span>
              {/if}
            {:else}
              <span class="update-arrow"><Download size={18} /></span>
            {/if}
          </button>
        {/if}
        {#if listView === 'contacts'}
          <button class="pane-action" aria-label={$t('roster.footer.newGroup')} title={$t('roster.footer.newGroup')} onclick={openGroupCreation}><UsersRound size={18} /></button>
          <button class="pane-action accent" aria-label={$t('contacts.addFriend')} title={$t('contacts.addFriend')} onclick={openContacts}><UserRoundPlus size={18} /></button>
        {:else}
          <button class="pane-action accent new-chat-button" aria-label={$t('roster.newChat')} title={$t('roster.newChat')} aria-haspopup="menu" aria-expanded={newChatMenuOpen} onclick={() => newChatMenuOpen = !newChatMenuOpen}><SquarePen size={18} /></button>
        {/if}
        {#if newChatMenuOpen}
          <button class="context-scrim" aria-label={$t('ctx.close')} onclick={() => newChatMenuOpen = false}></button>
          <div class="popup-menu new-chat-menu" role="menu">
            <button role="menuitem" onclick={() => { newChatMenuOpen = false; goTo('contacts') }}><MessageCircleMore size={15} />{$t('chats.pickContact')}</button>
            <button role="menuitem" onclick={() => { newChatMenuOpen = false; openContacts() }}><UserRoundPlus size={15} />{$t('contacts.addFriend')}</button>
            <button role="menuitem" onclick={() => { newChatMenuOpen = false; openGroupCreation() }}><UsersRound size={15} />{$t('roster.footer.newGroup')}</button>
          </div>
        {/if}
      </header>

      <div class="roster-actions">
        <label class="search-field">
          <span>{$t('roster.search')}</span>
          <input bind:value={searchQuery} aria-label={$t('roster.search')} placeholder={$t('roster.searchPlaceholder')} />
        </label>
      </div>

      {#if listView === 'chats'}
      <div class="roster-filters" role="tablist" aria-label={$t('roster.filter')}>
        <button role="tab" aria-selected={rosterFilter === 'all'} class:active={rosterFilter === 'all'} onclick={() => rosterFilter = 'all'}>{$t('roster.filter.all')}</button>
        <button role="tab" aria-selected={rosterFilter === 'unread'} class:active={rosterFilter === 'unread'} onclick={() => rosterFilter = 'unread'}>{$t('roster.filter.unread')}{#if totalUnread}<small>{totalUnread}</small>{/if}</button>
        {#if chatGroups.length}<button role="tab" aria-selected={rosterFilter === 'groups'} class:active={rosterFilter === 'groups'} onclick={() => rosterFilter = 'groups'}>{$t('roster.filter.groups')}</button>{/if}
      </div>

      <section class="contact-list" aria-label={$t('roster.contacts')}>
        {#each chatItems as item (item.key)}
          {#if item.group}
            {@const group = item.group}
            <button class:active={group.id === selectedGroupId} class:has-unread={item.unread > 0} class="contact-row group-chat-row" oncontextmenu={(event) => showGroupMenu(event, group)} onclick={() => selectGroup(group.id)}>
              <span class="avatar-shell contact-avatar group-chat-avatar" style={hue(group.id)}><UsersRound size={20} /></span>
              <span class="contact-copy">
                <span class="row-top"><strong>{item.name}</strong><time>{shortTime(item.lastMs)}</time></span>
                <span class="row-bottom"><small>{item.preview}</small><span class="roster-indicators">{#if item.muted}<BellOff class="muted-conversation" size={13} />{/if}{#if item.unread}<b class="unread">{item.unread}</b>{/if}</span></span>
              </span>
            </button>
          {:else if item.contact}
            {@const contact = item.contact}
            <button
              class:active={contact.peerId === selectedPeerId}
              class:has-unread={item.unread > 0}
              class="contact-row"
              oncontextmenu={(event) => showContactMenu(event, contact)}
              onclick={() => selectContact(contact.peerId)}
            >
              <span class:offline={peerStatus[contact.peerId] === 'offline'} class="avatar-shell contact-avatar" style={hue(contact.peerId)}>
                {#if contactAvatars[contact.peerId]}<img src={contactAvatars[contact.peerId]} alt="" />{:else}<span>{contact.name.slice(0, 1).toUpperCase()}</span>{/if}
                <i class:online={peerStatus[contact.peerId] !== 'offline'} data-status={peerStatus[contact.peerId]}></i>
              </span>
              <span class="contact-copy">
                <span class="row-top"><strong>{contact.name}{#if contactBots[contact.peerId]}<span class="bot-badge" title={$t('contact.botHint')}>{$t('contact.bot')}</span>{/if}</strong><time>{shortTime(item.lastMs)}</time></span>
                <span class="row-bottom">{#if typingPeers[contact.peerId] && !blockedPeers.includes(contact.peerId)}<small class="row-typing">{$t('roster.typing')}</small>{:else}<small>{item.preview}</small>{/if}<span class="roster-indicators">{#if blockedPeers.includes(contact.peerId)}<Ban class="blocked-conversation" size={13} aria-label={$t('conv.blocked')} />{/if}{#if item.muted}<BellOff class="muted-conversation" size={13} />{/if}{#if item.unread}<b class="unread">{item.unread}</b>{/if}</span></span>
              </span>
            </button>
          {/if}
        {:else}
          {#if !rosterLoaded}
            <!-- lista in caricamento: niente stato vuoto per un istante -->
          {:else if messageHits.length}
            <!-- nessuna chat con quel nome, ma ci sono messaggi: li mostra sotto -->
          {:else if searchQuery.trim() || rosterFilter !== 'all'}
            <div class="empty-contacts compact">
              {#if !searchQuery.trim() && rosterFilter === 'unread'}
                <strong>{$t('roster.noUnread.title')}</strong>
                <p>{$t('roster.noUnread.body')}</p>
              {:else}
                <strong>{$t('roster.noResults.title')}</strong>
                <p>{$t('roster.noResults.body')}</p>
              {/if}
            </div>
          {:else if contacts.length || chatGroups.length}
            <div class="empty-contacts">
              <span class="empty-people" aria-hidden="true"><i></i><i></i></span>
              <strong>{$t('chats.empty.title')}</strong>
              <p>{$t('chats.empty.body')}</p>
              <button onclick={() => goTo('contacts')}><MessageCircleMore size={15} /> {$t('chats.pickContact')}</button>
            </div>
          {:else}
            <div class="empty-contacts">
              <span class="empty-people" aria-hidden="true"><i></i><i></i></span>
              <strong>{$t('roster.empty.title')}</strong>
              <p>{$t('roster.empty.body')}</p>
              <button onclick={openContacts}><Plus size={15} /> {$t('contacts.addFriend')}</button>
            </div>
          {/if}
        {/each}
        {#if messageHits.length}
          <h3 class="search-heading">{$t('search.messages')}</h3>
          {#each messageHits as hit (hit.conversation + hit.eventId)}
            {@const hitGroup = hit.conversation.startsWith('group:') ? hit.conversation.slice('group:'.length) : ''}
            <button class="contact-row search-hit" onclick={() => openSearchHit(hit)}>
              {#if hitGroup}
                <span class="avatar-shell contact-avatar group-chat-avatar" style={hue(hitGroup)}><UsersRound size={18} /></span>
              {:else}
                <span class="avatar-shell contact-avatar" style={hue(hit.conversation)}>{#if contactAvatars[hit.conversation]}<img src={contactAvatars[hit.conversation]} alt="" />{:else}<span>{(contacts.find((item) => item.peerId === hit.conversation)?.name || '?').slice(0, 1).toUpperCase()}</span>{/if}</span>
              {/if}
              <span class="contact-copy">
                <span class="row-top"><strong>{hitTitle(hit)}</strong><time>{shortTime(hit.timestampMs)}</time></span>
                <span class="row-bottom"><small>{#each highlightParts(hit.snippet, searchQuery) as part}{#if part.match}<mark>{part.text}</mark>{:else}{part.text}{/if}{/each}</small></span>
              </span>
            </button>
          {/each}
        {/if}
      </section>
      {:else}
      <section class="contact-list directory" aria-label={$t('nav.contacts')}>
        <div class="directory-actions">
          <button class="directory-card accent" onclick={openContacts}>
            <span><UserRoundPlus size={20} /></span>
            <span><strong>{$t('contacts.addFriend')}</strong><small>{$t('contacts.addFriendHint')}</small></span>
          </button>
          <button class="directory-card" onclick={openGroupCreation}>
            <span><UsersRound size={20} /></span>
            <span><strong>{$t('roster.footer.newGroup')}</strong><small>{$t('contacts.newGroupHint')}</small></span>
          </button>
        </div>
        {#if contactRequests.length}
          <div class="roster-section-label">{$t('contacts.requests')} <b class="unread">{contactRequests.length}</b></div>
          {#each contactRequests as request (request.peerId)}
            <div class="request-row">
              <span class="avatar-shell contact-avatar" style={hue(request.peerId)}><span>{request.name.slice(0, 1).toUpperCase()}</span></span>
              <span class="contact-copy">
                <strong>{request.name}</strong>
                <small>{$t(request.viaInvite ? 'contactRequest.usedInvite' : 'contactRequest.wants', { name: request.name })}</small>
                {#if request.fingerprint}<small class="contact-request-fingerprint">{$t('contactRequest.fingerprint', { fingerprint: request.fingerprint })}</small>{/if}
              </span>
              <span class="request-actions">
                <button class="secondary-button" onclick={() => rejectContactRequest(request.peerId)}>{$t('offer.decline')}</button>
                <button class="primary-button" onclick={() => acceptContactRequest(request.peerId)}>{$t('offer.accept')}</button>
              </span>
            </div>
          {/each}
        {/if}
        {#if directoryGroups.length}
          <div class="roster-section-label">{$t('roster.groupChats')}</div>
          {#each directoryGroups as group (group.id)}
            <div class="directory-row">
              <button class="contact-row" onclick={() => { selectGroup(group.id); view = listView = 'chats' }} oncontextmenu={(event) => showGroupMenu(event, group)}>
                <span class="avatar-shell contact-avatar group-chat-avatar" style={hue(group.id)}><UsersRound size={20} /></span>
                <span class="contact-copy"><strong>{group.name}</strong><small>{$t('roster.participants', { count: group.members.length })}</small></span>
              </button>
              <button class="row-more" aria-label={$t('conv.more')} title={$t('conv.more')} onclick={(event) => openMenuAt(event, undefined, group)}><Ellipsis size={18} /></button>
            </div>
          {/each}
        {/if}
        {#if directoryContacts.length}
          <div class="roster-section-label">{$t('contacts.all')} · {$t('roster.online', { count: onlineContacts.length })}</div>
          {#each directoryContacts as contact (contact.peerId)}
            <div class="directory-row">
              <button class="contact-row" onclick={() => { selectContact(contact.peerId); view = listView = 'chats' }} oncontextmenu={(event) => showContactMenu(event, contact)}>
                <span class:offline={peerStatus[contact.peerId] === 'offline'} class="avatar-shell contact-avatar" style={hue(contact.peerId)}>
                  {#if contactAvatars[contact.peerId]}<img src={contactAvatars[contact.peerId]} alt="" />{:else}<span>{contact.name.slice(0, 1).toUpperCase()}</span>{/if}
                  <i class:online={peerStatus[contact.peerId] !== 'offline'} data-status={peerStatus[contact.peerId]}></i>
                </span>
                <span class="contact-copy"><strong>{contact.name}{#if contactBots[contact.peerId]}<span class="bot-badge" title={$t('contact.botHint')}>{$t('contact.bot')}</span>{/if}</strong><small class="presence" data-status={peerStatus[contact.peerId]}>{blockedPeers.includes(contact.peerId) ? $t('conv.blocked') : contact.online ? $t(`status.${contactStatuses[contact.peerId] || 'online'}`) : $t('profile.offline')}</small></span>
              </button>
              <button class="row-more" aria-label={$t('conv.more')} title={$t('conv.more')} onclick={(event) => openMenuAt(event, contact)}><Ellipsis size={18} /></button>
            </div>
          {/each}
        {:else if !contactRequests.length && rosterLoaded}
          <div class="empty-contacts compact">
            <strong>{searchQuery.trim() ? $t('roster.noResults.title') : $t('roster.empty.title')}</strong>
            <p>{searchQuery.trim() ? $t('roster.noResults.body') : $t('roster.empty.body')}</p>
          </div>
        {/if}
      </section>
      {/if}

      {#if listView === 'chats'}<button class="new-chat-fab" aria-label={$t('roster.newChat')} title={$t('roster.newChat')} onclick={() => newChatMenuOpen = !newChatMenuOpen}><SquarePen size={20} /></button>{/if}
      {#if !isMobile}
        <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -- a focusable separator is the ARIA pattern for a resizable splitter -->
        <div
          class="list-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label={$t('conv.resizeList')}
          aria-valuemin={LIST_MIN_W}
          aria-valuemax={LIST_MAX_W}
          aria-valuenow={listWidth}
          title={$t('conv.resizeListHint')}
          tabindex="0"
          onpointerdown={startListResize}
          ondblclick={() => { listWidth = LIST_DEFAULT_W; saveListWidth() }}
          onkeydown={resizeListWithKeys}
        ></div>
      {/if}
    </aside>

    <button class="roster-scrim" aria-label={$t('conv.closeList')} onclick={() => rosterOpen = false}></button>

    <!-- svelte-ignore a11y_no_static_element_interactions -- chiude solo la lista sovrapposta -->
    <section class="conversation" onpointerdown={() => { if (listPeek) listPeek = false }}>
      <header class="conversation-header">
        <div class="conversation-person">
          <button class="mobile-roster-button" aria-label={$t('conv.openList')} onclick={closeMobileChat}>
            <ArrowLeft size={20} />
          </button>
          {#if !isMobile}
            <button class="list-toggle" aria-label={listHidden ? $t('conv.showList') : $t('conv.hideList')} aria-pressed={!listHidden} title={`${listHidden ? $t('conv.showList') : $t('conv.hideList')} (${navigator.platform.startsWith('Mac') ? '⌘' : 'Ctrl+'}B)`} onclick={toggleList}>
              {#if listHidden}<PanelLeftOpen size={19} />{:else}<PanelLeftClose size={19} />{/if}
            </button>
          {/if}
          <button class="conversation-person-open" disabled={!activeContact && !activeGroup} title={$t('conv.details')} onclick={openConversationDetails}>
          <div class="avatar-shell large" class:group-avatar={!!activeGroup} style={hue(activeGroup?.id || activeContact?.peerId)}>
            {#if activeGroup}<UsersRound size={20} />{:else if activeContact && contactAvatars[activeContact.peerId]}<img src={contactAvatars[activeContact.peerId]} alt="" />{:else}<span>{activeContact?.name.slice(0, 1).toUpperCase() || '?'}</span>{/if}
            {#if activeContact}<i class:online={peerStatus[activeContact.peerId] !== 'offline'} data-status={peerStatus[activeContact.peerId]}></i>{/if}
          </div>
          <span>
            <strong>{activeGroup?.name || activeContact?.name || 'msnnext'}</strong>
            <small>
              {activeGroup ? (groupLeft ? $t('conv.groupLeft') : $t('conv.groupStatus', { count: activeGroup.members.length, online: groupOnline })) : contactBlocked ? $t('conv.blocked') : ready ? $t('conv.statusProtected', { status: $t(`status.${(activeContact && contactStatuses[activeContact.peerId]) || 'online'}`) }) : activeContact?.online ? $t('conv.preparing') : activeContact ? $t('conv.offline') : $t('conv.choose')}
            </small>
          </span>
          </button>
        </div>
        <div class="header-actions">
          <span
            class:secure={ready}
            class:waiting={!ready && (activeContact?.online || !!activeGroup)}
            class="security-badge"
            title={ready ? $t('conv.protectedHint') : (activeContact?.online || activeGroup) ? $t('conv.waitingHint') : $t('conv.offlineHint')}
            aria-label={ready ? $t('conv.protected') : (activeContact?.online || activeGroup) ? $t('conv.waiting') : $t('conv.offline')}
          >
            {#if ready}<ShieldCheck size={16} />{:else if activeContact?.online || activeGroup}<ShieldAlert size={16} />{:else}<ShieldOff size={16} />{/if}
          </span>
          <button class:active={detailsOpen} class="header-tool" aria-label={$t('conv.details')} title={$t('conv.details')} onclick={openConversationDetails}>
            <Info size={17} />
          </button>
          {#if activeContact || activeGroup}
            <button class="header-tool" aria-label={$t('conv.more')} title={$t('conv.more')} onclick={(event) => openMenuAt(event, activeContact, activeGroup)}><EllipsisVertical size={18} /></button>
          {/if}
        </div>
      </header>

      <div class="conversation-stage">
        <div class="messages" bind:this={messageList} onscroll={trackMessagesScroll} aria-live="polite">
          {#if !activeContact && !activeGroup}
            <div class="welcome">
              <div class="welcome-illustration" aria-hidden="true">
                <span class="person one"></span>
                <span class="person two"></span>
                <i class="orbit one"></i>
                <i class="orbit two"></i>
              </div>
              <p class="welcome-kicker">{$t('welcome.kicker')}</p>
              <h1>{$t('welcome.title1')}<br />{$t('welcome.title2')}</h1>
              <p>{$t('welcome.body')}</p>
              {#if running || rosterLoaded}
                <button class="primary-button" onclick={running ? openContacts : () => setupOpen = true}>
                  {running ? $t('welcome.addContact') : $t('welcome.goOnline')}
                </button>
              {/if}
            </div>
          {:else if messages.length === 0}
            <div class="conversation-empty">
              <div class="avatar-shell hero-avatar" class:group-avatar={!!activeGroup} style={hue(activeGroup?.id || activeContact?.peerId)}>
                {#if activeGroup}<UsersRound size={30} />{:else}{#if activeContact && contactAvatars[activeContact.peerId]}<img src={contactAvatars[activeContact.peerId]} alt="" />{:else}<span>{activeContact?.name.slice(0, 1).toUpperCase()}</span>{/if}<i class:online={!!activeContact && peerStatus[activeContact.peerId] !== 'offline'} data-status={activeContact ? peerStatus[activeContact.peerId] : 'offline'}></i>{/if}
              </div>
              <h2>{activeGroup?.name || activeContact?.name}{#if activeContact && contactBots[activeContact.peerId]}<span class="bot-badge" title={$t('contact.botHint')}>{$t('contact.bot')}</span>{/if}</h2>
              <p>{activeGroup ? (ready ? $t('convEmpty.groupReady') : $t('convEmpty.groupWait')) : ready ? $t('convEmpty.ready') : $t('convEmpty.offline')}</p>
            </div>
          {:else}
            {#if hiddenOlder > 0 || olderAvailable[conversationKey]}
              <button class="load-older" disabled={loadingOlder === conversationKey} onclick={loadOlderMessages}>{$t('msg.loadOlder')}</button>
            {:else}
              <div class="session-start"><span>{$t('msg.sessionStart')}</span></div>
            {/if}
            {#each shownMessages as message, index (message.id)}
              {@const prev = index ? shownMessages[index - 1] : messages[hiddenOlder - 1]}
              {#if message.timestampMs && (!prev || !sameDay(prev.timestampMs, message.timestampMs))}
                <div class="day-separator"><span>{dayLabel(message.timestampMs)}</span></div>
              {/if}
              {#if message.kind === 'notice'}
                <div class="group-notice"><span>{noticeText(message)}</span></div>
              {:else if message.kind === 'nudge'}
                <div class="nudge-message" class:mine={message.mine} class:fresh={isFresh(message)}>
                  <span><Zap size={16} /></span>
                  <p><strong>{message.mine ? $t('msg.youNudged') : $t('msg.contactNudged', { name: activeContact?.name || $t('msg.aContact') })}</strong><small>{$t('msg.nudgeShake')}</small></p>
                  <time>{message.time}</time>
                </div>
              {:else}
                {@const sameSender = !!prev && prev.kind !== 'nudge' && prev.kind !== 'notice' && prev.mine === message.mine && (prev.senderPeerId || '') === (message.senderPeerId || '') && sameDay(prev.timestampMs, message.timestampMs)}
                {@const next = shownMessages[index + 1]}
                {@const lastOfRun = !next || next.kind === 'nudge' || next.kind === 'notice' || next.mine !== message.mine || (next.senderPeerId || '') !== (message.senderPeerId || '') || !sameDay(next.timestampMs, message.timestampMs)}
                <article class:mine={message.mine} class:file-message={message.kind === 'file'} class:deleted={message.deleted} class:continued={sameSender} class:last-of-run={lastOfRun} class:mentioned={!!activeGroup && !message.mine && !message.deleted && message.kind !== 'file' && mentionsMe(message.body)} class:fresh={isFresh(message)} class="message-line" data-event-id={message.eventId} oncontextmenu={(event) => openMessageMenu(event, message)}>
                  {#if activeGroup && !message.mine && !sameSender}<strong class="message-sender" style={hue(message.senderPeerId)}>{senderName(message)}</strong>{/if}
                  <div class="bubble">
                    {#if message.reply && !message.deleted}
                      {@const quote = quoted(message.reply, messages)}
                      {@const quotedId = message.reply.eventId}
                      <button type="button" class="reply-quote" onclick={() => void jumpToMessage(quotedId)}>
                        {#if quote.author}<strong>{quote.author}</strong>{/if}
                        <span>{quote.text || $t('msg.quotedMessage')}</span>
                      </button>
                    {/if}
                    {#if message.deleted}
                      <p class="deleted-message"><Trash2 size={13} /> {message.mine ? $t('msg.deletedByYou') : $t('msg.deletedMessage')}</p>
                    {:else if message.kind === 'file'}
                      {@const transfer = message.mine || !message.attachmentId ? undefined : attachmentStates[message.attachmentId]}
                      <button class="file-line" class:receiving={transfer === 'receiving'} class:has-preview={!!(message.attachmentId && attachmentPreviews[message.attachmentId])} disabled={!message.attachmentId || transfer === 'receiving' || transfer === 'failed'} onclick={() => openAttachment(message)}>
                        {#if message.attachmentId && attachmentPreviews[message.attachmentId]}
                          <img src={attachmentPreviews[message.attachmentId]} alt={message.body} />
                        {:else}<span class="file-icon"><Paperclip size={17} /></span>{/if}
                        <span><b>{transfer === 'receiving' ? $t('msg.fileReceiving') : transfer === 'failed' ? $t('msg.fileNotReceived') : message.attachmentMime?.startsWith('image/') ? (message.mine ? $t('msg.imageSent') : $t('msg.imageReceived')) : (message.mine ? $t('msg.fileSent') : $t('msg.fileReceived'))}</b><small>{message.body}</small></span>
                        {#if message.attachmentId && transfer !== 'receiving' && transfer !== 'failed'}<ExternalLink size={14} />{/if}
                      </button>
                    {:else}
                      {@const rendered = renderMessage(message, availableInlineEmoticons)}
                      {#if rendered.plain !== undefined}
                        <p>{@render textRun(rendered.plain, rendered.slots)}</p>
                      {:else if rendered.blocks?.length === 1 && rendered.blocks[0].type === 'p'}
                        <p>{@render inlineNodes(rendered.blocks[0].children, rendered.slots)}</p>
                      {:else}
                        <div class="message-md">{@render markdownBlocks(rendered.blocks || [], rendered.slots)}</div>
                      {/if}
                    {/if}
                    <span class="message-meta">
                      {#if message.relayed}<span class="relayed-badge" title={$t('msg.relayedHint')}><Share2 size={11} /></span>{/if}
                      {#if message.edited && !message.deleted}<span class="edited-mark">{$t('msg.edited')}</span>{/if}
                      <time>{message.time}</time>
                      {#if message.mine && !message.failed && !message.deleted}{#if message.eventId && pendingIds.has(message.eventId)}<span class="pending-check" title={$t('msg.queuedHint')}><Check size={13} /></span>{:else}<span class="delivered-check" title={$t('msg.deliveredHint')}><CheckCheck class="sent-check" size={13} /></span>{/if}{/if}
                    </span>
                  </div>
                  {#if message.reactions?.length && !message.deleted}
                    <div class="reaction-row">
                      {#each reactionGroups(message.reactions) as group}
                        <button type="button" class="reaction-chip" class:mine={group.mine} title={group.names} onclick={() => react(message, group.emoji)}>{group.emoji}{#if group.count > 1}<span>{group.count}</span>{/if}</button>
                      {/each}
                    </div>
                  {/if}
                  {#if message.failed}<span class="failed-badge" title={$t('msg.notDeliveredHint')}><TriangleAlert size={11} /> {$t('msg.notDelivered')}</span>{/if}
                </article>
              {/if}
            {/each}
          {/if}
        </div>

        {#if detailsOpen}
          <aside class="details-pane">
            <header><strong>{$t('details.title')}</strong><button aria-label={$t('details.close')} onclick={() => detailsOpen = false}><X size={17} /></button></header>
            <div class="detail-profile">
              <div class="avatar-shell profile-avatar" class:group-avatar={!!activeGroup} style={hue(activeGroup?.id || activeContact?.peerId || peerId)}>
                {#if activeGroup}<UsersRound size={30} />{:else}{#if activeContact && contactAvatars[activeContact.peerId]}<img src={contactAvatars[activeContact.peerId]} alt="" />{:else}<span>{activeContact?.name.slice(0, 1).toUpperCase() || '?'}</span>{/if}<i class:online={!!activeContact && peerStatus[activeContact.peerId] !== 'offline'} data-status={activeContact ? peerStatus[activeContact.peerId] : 'offline'}></i>{/if}
              </div>
              {#if activeContact && editingContactName}
                <form class="detail-name-edit" onsubmit={(event) => { event.preventDefault(); void renameContact().then(() => editingContactName = false) }}>
                  <!-- svelte-ignore a11y_autofocus -->
                  <input bind:value={contactName} maxlength="64" placeholder={activeContact.name} aria-label={$t('details.displayName')} autofocus />
                  <button type="submit" class="primary-button">{$t('details.save')}</button>
                  <button type="button" class="secondary-button" onclick={() => { editingContactName = false; contactName = activeContact?.name || '' }}>{$t('settings.footer.cancel')}</button>
                </form>
              {:else if activeGroup && editingGroupName}
                <form class="detail-name-edit" onsubmit={(event) => { event.preventDefault(); void renameGroup() }}>
                  <!-- svelte-ignore a11y_autofocus -->
                  <input bind:value={groupNameDraft} maxlength="64" placeholder={activeGroup.name} aria-label={$t('details.groupName')} autofocus={!isMobile} />
                  <button type="submit" class="primary-button">{$t('details.save')}</button>
                  <button type="button" class="secondary-button" onclick={() => editingGroupName = false}>{$t('settings.footer.cancel')}</button>
                </form>
              {:else}
                <strong class="detail-name">
                  {activeGroup?.name || activeContact?.name}
                  {#if activeGroup && (groupRole === 'owner' || groupRole === 'admin')}<button class="detail-name-pencil" aria-label={$t('details.renameGroup')} title={$t('details.renameGroup')} onclick={() => { groupNameDraft = activeGroup?.name || ''; editingGroupName = true }}><Pencil size={14} /></button>{/if}
                  {#if activeContact && contactBots[activeContact.peerId]}<span class="bot-badge" title={$t('contact.botHint')}>{$t('contact.bot')}</span>{/if}
                  {#if activeContact}<button class="detail-name-pencil" aria-label={$t('details.rename')} title={$t('details.rename')} onclick={() => { contactName = activeContact?.name || ''; editingContactName = true }}><Pencil size={14} /></button>{/if}
                </strong>
              {/if}
              <small class="presence" data-status={activeGroup ? '' : activeContact ? peerStatus[activeContact.peerId] : 'offline'}>
                {activeGroup ? $t('roster.participants', { count: activeGroup.members.length }) : contactBlocked ? $t('conv.blocked') : activeContact?.online ? $t(`status.${contactStatuses[activeContact.peerId] || 'online'}`) : $t('profile.offline')}
              </small>
              {#if activeContact}
                {@const muteKey = peerConversationKey(activeContact.peerId)}
                <div class="detail-actions">
                  <button disabled={!ready || contactBlocked} onclick={sendNudge}><span><Zap size={18} /></span>{$t('composer.nudge')}</button>
                  {#if isConversationMuted(muteKey)}
                    <button class="on" onclick={() => unmuteConversation(muteKey)}><span><BellOff size={18} /></span>{$t('details.unmuteNotif')}</button>
                  {:else}
                    <button onclick={() => profileMuteMenu = !profileMuteMenu}><span><Bell size={18} /></span>{$t('details.muteNotif')}</button>
                  {/if}
                  <button onclick={() => document.querySelector('.detail-files')?.scrollIntoView({ behavior: 'smooth' })} disabled={!sharedFiles.length}><span><Paperclip size={18} /></span>{sharedFiles.length ? `${$t('details.files')} · ${sharedFiles.length}` : $t('details.files')}</button>
                </div>
                {#if profileMuteMenu}
                  <div class="detail-mute-options">
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, 3600000) }}>{$t('details.mute1h')}</button>
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, 28800000) }}>{$t('details.mute8h')}</button>
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, null) }}>{$t('details.muteAlways')}</button>
                  </div>
                {/if}
              {/if}
              {#if activeGroup}
                {@const muteKey = groupConversationKey(activeGroup.id)}
                <div class="detail-actions">
                  {#if groupRole === 'owner'}
                    <button onclick={openGroupAdd} disabled={activeGroup.members.length >= 32}><span><UserRoundPlus size={18} /></span>{$t('details.addMembers')}</button>
                  {/if}
                  {#if isConversationMuted(muteKey)}
                    <button class="on" onclick={() => unmuteConversation(muteKey)}><span><BellOff size={18} /></span>{$t('details.unmuteNotif')}</button>
                  {:else}
                    <button onclick={() => profileMuteMenu = !profileMuteMenu}><span><Bell size={18} /></span>{$t('details.muteNotif')}</button>
                  {/if}
                  <button onclick={() => document.querySelector('.detail-files')?.scrollIntoView({ behavior: 'smooth' })} disabled={!sharedFiles.length}><span><Paperclip size={18} /></span>{sharedFiles.length ? `${$t('details.files')} · ${sharedFiles.length}` : $t('details.files')}</button>
                </div>
                {#if profileMuteMenu}
                  <div class="detail-mute-options">
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, 3600000) }}>{$t('details.mute1h')}</button>
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, 28800000) }}>{$t('details.mute8h')}</button>
                    <button onclick={() => { profileMuteMenu = false; void muteConversation(muteKey, null) }}>{$t('details.muteAlways')}</button>
                  </div>
                  <p class="detail-mute-hint">{$t('details.mentionHint')}</p>
                {/if}
              {/if}
            </div>
            {#if activeContact}
              <section class="detail-section">
                <h3>{$t('details.security')}</h3>
                <div class="detail-row">
                  <span class:ok={ready}><ShieldCheck size={18} /></span>
                  <p><strong>{ready ? $t('details.e2eOn') : $t('details.e2eWaiting')}</strong><small>{ready ? $t('details.e2eOnHint') : $t('details.e2eWaitingHint', { name: activeContact.name })}</small></p>
                </div>
                <div class="identity-codes">
                  <div><small>{$t('details.theirCode', { name: activeContact.name })}</small><code>{activeContact.fingerprint}</code></div>
                  <div><small>{$t('details.yourCode')}</small><code>{ownFingerprint || $t('details.identityAfterStart')}</code></div>
                </div>
                <p class="identity-hint">{$t('details.compareHint', { name: activeContact.name })}</p>
                <details class="technical-details">
                  <summary>{$t('details.technical')}</summary>
                  <p>{$t('details.crypto')}</p>
                </details>
              </section>
              {#if sharedFiles.length}
                <section class="detail-section detail-files">
                  <h3>{$t('details.sharedFiles')}</h3>
                  {#each sharedFiles.slice(0, 8) as file (file.id)}
                    <button class="detail-file" onclick={() => openAttachment(file)}>
                      {#if file.attachmentId && attachmentPreviews[file.attachmentId]}<img src={attachmentPreviews[file.attachmentId]} alt="" />{:else}<span><Paperclip size={15} /></span>{/if}
                      <span><strong>{file.body}</strong><small>{file.mine ? $t('details.fileSent') : $t('details.fileReceived')} · {file.timestampMs ? shortTime(file.timestampMs) : file.time}</small></span>
                    </button>
                  {/each}
                </section>
              {/if}
              <section class="detail-section detail-danger">
                <button onclick={clearConversation}><Trash2 size={16} />{$t('details.clearHistory')}</button>
                <button onclick={toggleContactBlocked}><Ban size={16} />{contactBlocked ? $t('details.unblockContact') : $t('details.blockContact')}</button>
                <button class="danger" onclick={deleteContact}><UserRoundX size={16} />{$t('details.removeContact')}</button>
              </section>
            {/if}
            {#if activeGroup}
              {#if groupLeft}
                <p class="group-left-note">{$t('details.groupLeftNote')}</p>
              {/if}
              <section class="detail-section group-management">
                <h3>{$t('details.participantsCount', { count: activeGroup.members.length })}</h3>
                <ul>
                  {#each [...activeGroup.members].sort((a, b) => Number(isMe(b)) - Number(isMe(a)) || Number(b === activeGroup.ownerPeerId) - Number(a === activeGroup.ownerPeerId) || memberName(a).localeCompare(memberName(b))) as member (member)}
                    {@const ban = memberBan(activeGroup, member)}
                    <li class="group-member-row">
                      <span class="avatar-shell small group-member-avatar" style={hue(member)}>
                        {#if contactAvatars[member]}<img src={contactAvatars[member]} alt="" />{:else}<span>{(isMe(member) ? displayName : knownName(member, '?')).slice(0, 1).toUpperCase()}</span>{/if}
                        <i class:online={memberOnline(member)} data-status={memberStatus(member)}></i>
                      </span>
                      <span class="group-member-copy">
                        <strong>{memberName(member)}</strong>
                        <small>
                          {#if member === activeGroup.ownerPeerId || activeGroup.admins.includes(member)}<b>{memberRole(activeGroup, member)}</b>{/if}
                          {#if !isMe(member) && !contacts.some((contact) => contact.peerId === member)}<i>{$t('details.notInContacts')}</i>{/if}
                          {#if activeGroup.silenced.includes(member)}<i>{$t('details.muted')}</i>{/if}
                          {#if ban}<i class="ban-status">{banLabel(ban)}</i>{/if}
                        </small>
                      </span>
                      {#if canModerateMember(activeGroup, member)}
                        <select aria-label={$t('details.manage', { name: memberName(member) })} value="" onchange={(event) => { const value = event.currentTarget.value; event.currentTarget.value = ''; void moderateGroup(member, value) }}>
                          <option value="">{$t('details.manageOpt')}</option>
                          {#if activeSelf === activeGroup.ownerPeerId}
                            <option value={activeGroup.admins.includes(member) ? 'member' : 'admin'}>{activeGroup.admins.includes(member) ? $t('details.makeMember') : $t('details.makeAdmin')}</option>
                          {/if}
                          {#if !activeGroup.admins.includes(member)}
                            {#if ban}
                              <option value="unban">{$t('details.removeBan')}</option>
                            {:else}
                              <option value={activeGroup.silenced.includes(member) ? 'unsilence' : 'silence'}>{activeGroup.silenced.includes(member) ? $t('details.unmute') : $t('details.mute')}</option>
                              <option value="tempBan:3600000">{$t('details.ban1h')}</option>
                              <option value="tempBan:86400000">{$t('details.ban24h')}</option>
                              <option value="tempBan:604800000">{$t('details.ban7d')}</option>
                              <option value="permaBan">{$t('details.banPerma')}</option>
                            {/if}
                          {/if}
                          {#if activeSelf === activeGroup.ownerPeerId}
                            <option value="remove">{$t('details.removeMember')}</option>
                          {/if}
                        </select>
                      {/if}
                    </li>
                  {/each}
                </ul>
              </section>
            {/if}
            {#if activeGroup && sharedFiles.length}
              <section class="detail-section detail-files">
                <h3>{$t('details.sharedFiles')}</h3>
                {#each sharedFiles.slice(0, 8) as file (file.id)}
                  <button class="detail-file" onclick={() => openAttachment(file)}>
                    {#if file.attachmentId && attachmentPreviews[file.attachmentId]}<img src={attachmentPreviews[file.attachmentId]} alt="" />{:else}<span><Paperclip size={15} /></span>{/if}
                    <span><strong>{file.body}</strong><small>{file.mine ? $t('details.fileSent') : $t('details.fileReceived')} · {file.timestampMs ? shortTime(file.timestampMs) : file.time}</small></span>
                  </button>
                {/each}
              </section>
            {/if}
            {#if activeGroup}
              <section class="detail-section detail-danger">
                <button onclick={clearGroupConversation}><Trash2 size={16} />{$t('details.deleteHistory')}</button>
                {#if groupLeft}
                  <button class="danger" onclick={deleteChatGroup}><Trash2 size={16} />{$t('details.removeGroup')}</button>
                {:else}
                  <button class="danger" onclick={() => leaveGroup()}><LogOut size={16} />{$t('details.leaveGroup')}</button>
                {/if}
              </section>
            {/if}
          </aside>
        {/if}
      </div>

      <footer class="composer-wrap">
        {#if mentionOptions.length}
          <div class="mention-menu" role="listbox" aria-label={$t('composer.mention')}>
            {#each mentionOptions as option (option.id)}
              <!-- mousedown senza fuoco: la tastiera resta aperta su mobile -->
              <button role="option" aria-selected="false" onmousedown={(event) => event.preventDefault()} onpointerdown={(event) => event.preventDefault()} onclick={() => insertMention(option.id)}>
                <span class="avatar-shell mini" style={hue(option.id)}>{#if contactAvatars[option.id]}<img src={contactAvatars[option.id]} alt="" />{:else}<span>{option.name.slice(0, 1).toUpperCase()}</span>{/if}</span>
                {option.name}
              </button>
            {/each}
          </div>
        {/if}
        {#if emojiOpen}
          <!-- svelte-ignore a11y_no_static_element_interactions -- blocca solo il furto del fuoco al campo -->
          <div class="emoji-picker" class:emoji-panel={isMobile} bind:this={emojiPickerEl} onscroll={trackEmojiSection} onmousedown={(event) => { if ((event.target as HTMLElement).closest('.emoji-grid, .emoji-panel-keys, .emoji-tabs')) event.preventDefault() }}>
            <header>
              <span><strong>{$t('emoji.title')}</strong></span>
              <span class="emoji-header-actions">
                <button class="create-emoticon-button" onclick={chooseEmoticonFile}><Plus size={14} /> {$t('emoji.create')}</button>
                <button aria-label={$t('emoji.close')} onclick={() => emojiOpen = false}><X size={15} /></button>
              </span>
              <nav class="emoji-tabs" aria-label={$t('emoji.categories')}>
                <button class:active={emojiSection === 'msn'} title={$t('emoji.group.msn')} aria-label={$t('emoji.group.msn')} onclick={() => showEmojiSection('msn')}>⭐</button>
                {#each standardEmojiGroups as group (group.key)}
                  <button class:active={emojiSection === group.key} title={$t(`emoji.group.${group.key}`)} aria-label={$t(`emoji.group.${group.key}`)} onclick={() => showEmojiSection(group.key)}>{group.icon}</button>
                {/each}
              </nav>
            </header>
            {#if recentEmoticons.length}
              <small class="emoji-section-label">{$t('emoji.recent')}</small>
              <div class="emoji-grid recent-emoji-grid">
                {#each recentEmoticons as item ('glyph' in item ? `b:${item.shortcut || item.glyph}` : `c:${item.assetId}`)}
                  {#if 'glyph' in item}
                    <button aria-label={$t('emoji.insert', { name: item.label })} title={item.shortcut ? `${item.label} · ${item.shortcut}` : item.label} onclick={() => insertAnyEmoticon(item)}><span>{item.glyph}</span>{#if item.shortcut}<small>{item.shortcut}</small>{/if}</button>
                  {:else}
                    <button aria-label={$t('emoji.insert', { name: item.name })} title={`${item.name} · ${item.trigger}`} onclick={() => insertAnyEmoticon(item)}><img src={item.dataUrl} alt="" /><small>{item.trigger}</small></button>
                  {/if}
                {/each}
              </div>
            {/if}
            {#if customEmoticons.length}
              <small class="emoji-section-label">{$t('emoji.yours')}</small>
              <div class="emoji-grid custom-emoji-grid">
                {#each customEmoticons as item (item.assetId)}
                  <div class="custom-emoji-item">
                    <button aria-label={$t('emoji.insert', { name: item.name })} title={`${item.name} · ${item.trigger}`} onclick={() => insertCustomEmoticon(item)}>
                      <img src={item.dataUrl} alt="" /><small>{item.trigger}</small>
                    </button>
                    <button class="edit-emoticon" aria-label={$t('emoji.edit', { name: item.name })} title={$t('emoji.editOrDelete')} onclick={() => openSaveEmoticon(item)}><Pencil size={11} /></button>
                  </div>
                {/each}
              </div>
            {/if}
            {#if offeredEmoticons.length}
              <small class="emoji-section-label">{$t('emoji.received')}</small>
              <div class="received-emoji-list">
                {#each offeredEmoticons as item (item.assetId)}
                  <div><img src={item.dataUrl} alt={item.name} /><span><strong>{item.name}</strong><small>{item.trigger}</small></span><button onclick={() => openSaveEmoticon(item)}>{$t('emoji.saveShort')}</button></div>
                {/each}
              </div>
            {/if}
            <small class="emoji-section-label">{$t('emoji.classic')}</small>
            <div class="emoji-grid classic-emoji-grid">
              {#each emoticons as item}
                <button aria-label={$t('emoji.insert', { name: item.label })} title={`${item.label} · ${item.shortcut}`} onclick={() => insertEmoticon(item)}>
                  <span>{item.glyph}</span><small>{item.shortcut}</small>
                </button>
              {/each}
            </div>
            {#each standardEmojiGroups as group (group.key)}
              <small class="emoji-section-label" data-emoji-section={group.key}>{$t(`emoji.group.${group.key}`)}</small>
              <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -- i bottoni dentro gestiscono già la tastiera -->
              <div class="emoji-grid standard-emoji-grid" onclick={insertStandardEmoji}>
                {#each group.emojis as glyph}<button data-emoji={glyph}>{glyph}</button>{/each}
              </div>
            {/each}
            {#if isMobile}
              <!-- Come su WhatsApp: si cancella senza riaprire la tastiera. -->
              <div class="emoji-panel-keys">
                <button type="button" aria-label={$t('emoji.keyboard')} onclick={toggleEmojiPicker}><Keyboard size={20} /></button>
                <button type="button" aria-label={$t('lock.delete')} disabled={!messageText} onpointerdown={startPanelBackspace} onpointerup={stopPanelBackspace} onpointerleave={stopPanelBackspace} onpointercancel={stopPanelBackspace} oncontextmenu={(event) => event.preventDefault()}><Delete size={22} /></button>
              </div>
            {/if}
          </div>
        {/if}

        {#if fileSending}
          <div class="transfer-progress">
            <span>{transferFilename || $t('composer.sending')}</span>
            <progress max="100" value={transferProgress}></progress><strong>{transferProgress}%</strong>
            <button class="transfer-cancel" aria-label={$t('composer.cancel')} title={$t('composer.cancel')} onclick={cancelFileTransfers}><X size={15} /></button>
          </div>
        {/if}
        {#if activeContact && !activeGroup && !contactBlocked && typingPeers[activeContact.peerId]}
          <div class="typing-line" aria-live="polite"><span class="typing-dots"><i></i><i></i><i></i></span>{$t('chat.typing', { name: composerName(activeContact.name) })}</div>
        {/if}
        {#if replyTarget || editTarget}
          {@const target = editTarget || replyTarget}
          <div class="compose-context">
            {#if editTarget}<Pencil size={15} />{:else}<Reply size={15} />{/if}
            <p><strong>{editTarget ? $t('composer.editing') : $t('composer.replyingTo', { name: target?.mine ? $t('msg.you') : target ? composerName(senderName(target)) : '' })}</strong><span>{markdownToPlain(target?.body || '').slice(0, 140)}</span></p>
            <button type="button" aria-label={$t('composer.cancel')} title={$t('composer.cancel')} onclick={cancelCompose}><X size={15} /></button>
          </div>
        {/if}
        <form class="composer" onsubmit={(event) => { event.preventDefault(); void sendMessage() }}>
          <div class="composer-field" class:disabled={!canSend}>
            <button type="button" class="composer-tool" class:active={emojiOpen && !emojiClosing} disabled={!canSend} aria-label={$t('toolbar.emoticon')} title={$t('toolbar.emoticon')} onclick={toggleEmojiPicker}>{#if isMobile && emojiOpen && !emojiClosing}<Keyboard size={20} />{:else}<Smile size={20} />{/if}</button>
            <textarea
              bind:this={messageEditor}
              class="message-editor"
              class:disabled={!canSend}
              rows="1"
              maxlength={MAX_DRAFT}
              disabled={!canSend}
              enterkeyhint="send"
              aria-label={$t('composer.message')}
              placeholder={contactBlocked ? $t('composer.blocked') : groupLeft ? $t('composer.leftGroup') : !groupCanSend ? $t('composer.cantWrite') : ready ? $t('composer.writeTo', { name: composerName(activeGroup?.name || activeContact?.name || '') }) : relayAvailable ? $t('composer.relayHint') : activeGroup ? $t('composer.noParticipants') : activeContact ? $t('composer.contactUnavailable') : $t('composer.chooseConv')}
              oninput={syncDraft}
              onpaste={pasteImage}
              onfocus={() => { if (isMobile && emojiOpen) startEmojiPanelClose() }}
              oncompositionstart={() => composing = true}
              oncompositionend={() => { composing = false; syncDraft() }}
              onkeydown={(event) => {
                // Invio spedisce, Maiusc+Invio va a capo (lo fa la textarea).
                if (mentionOptions.length && (event.key === 'Tab' || (event.key === 'Enter' && !event.shiftKey))) {
                  event.preventDefault()
                  insertMention(mentionOptions[0].id)
                  return
                }
                if (event.key === 'Escape' && mentionQuery !== null) {
                  mentionQuery = null
                  return
                }
                if (event.key === 'Escape' && (replyTarget || editTarget)) {
                  cancelCompose()
                  return
                }
                if (event.key === 'Enter' && !event.shiftKey && !composing && !event.isComposing) {
                  event.preventDefault()
                  void sendMessage()
                }
              }}
            ></textarea>
            {#if !activeGroup}<button type="button" class="composer-tool nudge-tool" disabled={!ready || contactBlocked || !!editTarget} aria-label={$t('composer.nudge')} title={$t('composer.nudge')} onclick={sendNudge}><Zap size={19} /></button>{/if}
            <button type="button" class="composer-tool" disabled={!canSend || fileSending || !!editTarget} aria-label={$t('composer.sendFile')} title={$t('composer.sendFile')} onclick={chooseFile}><Paperclip size={19} /></button>
          </div>
          <!-- mousedown/pointerdown senza fuoco: su mobile il campo resta attivo
               e la tastiera non si chiude a ogni messaggio inviato. -->
          <button type="submit" class="send-button" onpointerdown={(event) => event.preventDefault()} onmousedown={(event) => event.preventDefault()} disabled={!canSend || !messageText.trim()} aria-label={editTarget ? $t('composer.saveEdit') : $t('composer.send')} title={editTarget ? $t('composer.saveEdit') : $t('composer.send')}>{#if editTarget}<Check size={19} />{:else}<Send size={18} />{/if}</button>
        </form>
        <small class="composer-hint">{$t('composer.hint')}</small>
      </footer>
      {#if fileDropActive && canSend}
        <div class="file-drop-overlay"><Paperclip size={28} /><strong>{$t('composer.dropToSend')}</strong><small>{$t('composer.dropHint')}</small></div>
      {/if}
    </section>
  </div>
</main>

{#if statusMenuOpen}
  <button class="context-scrim" aria-label={$t('ctx.close')} onclick={() => statusMenuOpen = false}></button>
  <div class="popup-menu status-menu" role="menu">
    <div class="status-menu-head">
      <strong>{displayName}</strong>
      <small>{running ? $t(`status.${presenceStatus}`) : $t('profile.offline')}</small>
    </div>
    <div class="menu-separator" role="separator"></div>
    {#if running}
      <button role="menuitem" class:current={presenceStatus === 'online'} onclick={() => setPresenceStatus('online')}><i class="status-dot" data-status="online"></i>{$t('status.online')}</button>
      <button role="menuitem" class:current={presenceStatus === 'busy'} onclick={() => setPresenceStatus('busy')}><i class="status-dot" data-status="busy"></i>{$t('status.busy')}</button>
      <button role="menuitem" class:current={presenceStatus === 'away'} onclick={() => setPresenceStatus('away')}><i class="status-dot" data-status="away"></i>{$t('status.away')}</button>
      <button role="menuitem" onclick={() => { statusMenuOpen = false; void stopNode() }}><WifiOff size={14} />{$t('action.goOffline')}</button>
    {:else}
      <button role="menuitem" onclick={() => { statusMenuOpen = false; void startNode(false) }}>{$t('action.connect')}</button>
    {/if}
    <div class="menu-separator" role="separator"></div>
    <button role="menuitem" onclick={() => { statusMenuOpen = false; openSettings('profile') }}><UserRound size={14} />{$t('status.editProfile')}</button>
    {#if lockStatus.enabled}<button role="menuitem" onclick={() => { statusMenuOpen = false; void lockNow() }}><LockKeyhole size={14} />{$t('lock.lockNow')}</button>{/if}
    <button role="menuitem" class="danger-item" disabled={loggingOut} onclick={() => void logout()}><LogOut size={14} />{$t('action.disconnect')}</button>
  </div>
{/if}

{#if contextPeerId || contextGroupId}
  {@const contextConversation = contextGroupId ? groupConversationKey(contextGroupId) : peerConversationKey(contextPeerId)}
  <button class="context-scrim" aria-label={$t('ctx.close')} onclick={closeContextMenu}></button>
  <div class="popup-menu contact-context-menu" style={`left:${contextX}px;top:${contextY}px`} role="menu">
    <!-- dal menu ⋮ della chat già aperta, "Apri conversazione" non serve -->
    {#if (contextGroupId ? contextGroupId !== selectedGroupId : contextPeerId !== selectedPeerId || !!selectedGroupId) || (isMobile && !mobileChatOpen)}<button role="menuitem" onclick={() => { contextGroupId ? selectGroup(contextGroupId) : selectContact(contextPeerId); closeContextMenu() }}>{$t('ctx.open')}</button>{/if}
    {#if contextPeerId}<button role="menuitem" onclick={() => manageContact(contextPeerId)}>{$t('ctx.rename')}</button>{/if}
    <div class="menu-separator" role="separator"></div>
    <small class="menu-label">{$t('ctx.notifications')}</small>
    {#if isConversationMuted(contextConversation)}
      <button role="menuitem" onclick={() => unmuteConversation(contextConversation)}>{$t('ctx.unmute')}</button>
    {:else}
      <button role="menuitem" onclick={() => muteConversation(contextConversation, 60 * 60 * 1000)}>{$t('ctx.mute1h')}</button>
      <button role="menuitem" onclick={() => muteConversation(contextConversation, 8 * 60 * 60 * 1000)}>{$t('ctx.mute8h')}</button>
      <button role="menuitem" onclick={() => muteConversation(contextConversation, null)}>{$t('ctx.muteAlways')}</button>
    {/if}
    {#if contextPeerId}
    <div class="menu-separator" role="separator"></div>
    <button role="menuitem" onclick={() => { selectContact(contextPeerId); closeContextMenu(); void toggleContactBlocked() }}>{blockedPeers.includes(contextPeerId) ? $t('details.unblockContact') : $t('details.blockContact')}</button>
    <button role="menuitem" class="danger-item" onclick={() => { selectContact(contextPeerId); closeContextMenu(); void deleteContact() }}>{$t('ctx.deleteContact')}</button>
    {/if}
    {#if contextGroupId}
      {@const contextGroup = chatGroups.find((group) => group.id === contextGroupId)}
      <div class="menu-separator" role="separator"></div>
      <button role="menuitem" onclick={() => { const id = contextGroupId; closeContextMenu(); selectGroup(id); detailsOpen = true }}>{$t('ctx.groupDetails')}</button>
      {#if contextGroup && contextGroup.members.some((id) => isMe(id))}
        <button role="menuitem" class="danger-item" onclick={() => { const id = contextGroupId; closeContextMenu(); void leaveGroup(id) }}>{$t('ctx.leaveGroup')}</button>
      {/if}
    {/if}
  </div>
{/if}

{#if mediaPreview}
  <div class="modal-backdrop image-viewer" role="dialog" aria-modal="true" aria-label={$t('media.previewLabel')} tabindex="-1">
    <button aria-label={$t('media.close')} onclick={() => mediaPreview = ''}><X size={20} /></button>
    {#if mediaPreview.startsWith('data:video/')}
      <!-- svelte-ignore a11y_media_has_caption i file ricevuti non includono una traccia sottotitoli separata -->
      <video src={mediaPreview} controls autoplay aria-label={$t('media.video')}></video>
    {:else}
      <img src={mediaPreview} alt={$t('media.image')} />
    {/if}
  </div>
{/if}

{#if incomingAttachmentOffers.length}
  <!-- Non modale: l'utente può continuare a usare l'app e decidere dopo. -->
  {#if offersMinimized}
    <button class="file-offers-pill" onclick={() => offersMinimized = false}>
      <Paperclip size={14} /> {$t('offer.waiting', { count: incomingAttachmentOffers.length })}
    </button>
  {:else}
    <div class="file-offers" role="region" aria-label={$t('offer.incoming')}>
      {#each incomingAttachmentOffers as offer (offer.offerId)}
        <div class="contact-request-card file-offer-card">
          <span class="file-offer-icon"><Paperclip size={17} /></span>
          <div class="contact-request-copy">
            <strong>{$t('offer.question', { filename: offer.filename })}</strong>
            <small>{$t('offer.body', { name: contacts.find((contact) => contact.peerId === offer.peerId)?.name || $t('offer.aContact'), size: formatBytes(offer.size) })}</small>
          </div>
          <div class="contact-request-actions">
            <button class="secondary-button" onclick={() => answerAttachmentOffer(offer, false)}>{$t('offer.decline')}</button>
            <button class="primary-button" onclick={() => answerAttachmentOffer(offer, true)}>{$t('offer.accept')}</button>
          </div>
        </div>
      {/each}
      <button class="file-offers-later" onclick={() => offersMinimized = true}>{$t('offer.later')}</button>
    </div>
  {/if}
{/if}

{#if setupOpen}
  <div class="modal-backdrop">
    <div class="modal setup-modal" role="dialog" aria-modal="true" aria-labelledby="setup-title">
      {#if running}<button class="modal-close" aria-label={$t('window.close')} onclick={() => setupOpen = false}><X size={18} /></button>{/if}
      <div class="modal-sky">
        <span class="modal-people" aria-hidden="true"><i></i><i></i></span>
        <div><strong>msnnext</strong><small>messenger</small></div>
      </div>
      <div class="modal-body">
        <p class="step-label">{$t('setup.step')}</p>
        <h2 id="setup-title">{$t('setup.title')}</h2>
        <p>{$t('setup.body')}</p>
        <label>{$t('setup.yourName')}<input bind:value={displayName} maxlength="64" placeholder={$t('setup.namePlaceholder')} /></label>
        <details>
          <summary>{$t('setup.advanced')}</summary>
          <label>{$t('setup.peerAddress')} <small>{$t('setup.optional')}</small><input bind:value={directAddress} placeholder="/ip4/…/udp/…/quic-v1/p2p/…" /></label>
          <label>{$t('setup.customRelay')} <small>{$t('setup.optional')}</small><input bind:value={relayAddress} maxlength="1024" placeholder={$t('setup.relayPlaceholder')} /></label>
        </details>
        <button class="primary-button wide" disabled={starting || !displayName.trim()} onclick={() => startNode()}>
          {starting ? $t('setup.connecting') : $t('setup.goOnline')}
        </button>
        <button class="secondary-button wide" disabled={starting} onclick={linkDeviceFromSetup}><Link2 size={14} /> {$t('setup.linkDevice')}</button>
        <button class="secondary-button wide" onclick={prepareAccountBackupImport}><Upload size={14} /> {$t('setup.restore')}</button>
        <small class="modal-foot">{$t('setup.foot')}</small>
      </div>
    </div>
  </div>
{/if}

{#if connectOpen}
  <div class="modal-backdrop">
    <div class="modal connect-modal" role="dialog" aria-modal="true" aria-labelledby="connect-title">
      <button class="modal-close" aria-label={$t('window.close')} onclick={() => connectOpen = false}><X size={18} /></button>
      <div class="modal-heading">
        <span><UserRoundPlus size={23} /></span>
        <div><p class="step-label">{$t('connect.step')}</p><h2 id="connect-title">{$t('connect.title')}</h2></div>
      </div>
      <p>{$t('connect.body')}</p>

      <section class="share-section invite-section">
        <header><span><strong>{$t('connect.inviteTitle')}</strong><small>{$t('connect.inviteHint')}</small></span><Sparkles size={19} /></header>
        {#if inviteCode && inviteExpiresAt > Date.now()}
          <output class="invite-code" aria-live="polite">{inviteCode}</output>
          <small class="invite-expiry">{$t('connect.inviteWaiting', { time: new Date(inviteExpiresAt).toLocaleTimeString($locale, { hour: '2-digit', minute: '2-digit' }) })}</small>
          <div class="contact-share-actions">
            <button class="copy-link" onclick={copyInviteCode}><Copy size={15} /> {$t('connect.inviteCopy')}</button>
            <button class="copy-link" onclick={cancelInvite}><X size={15} /> {$t('connect.inviteCancel')}</button>
          </div>
        {:else}
          <button class="secondary-button" disabled={!running || inviteRequested} onclick={createInvite}>{$t('connect.inviteCreate')}</button>
        {/if}
      </section>

      <label>{$t('connect.inviteReceived')}<input bind:value={joinCode} placeholder="1234-parola-parola-parola" autocomplete="off" autocapitalize="off" spellcheck="false" onkeydown={(event) => event.key === 'Enter' && joinInvite()} /></label>
      <button class="primary-button wide" disabled={!running || !joinCode.trim() || joiningInvite} onclick={joinInvite}>
        <UserRoundPlus size={16} /> {joiningInvite ? $t('connect.inviteJoining') : $t('connect.inviteJoin')}
      </button>

      <details class="connect-more">
        <summary>{$t('connect.otherMethods')}</summary>
      <section class="share-section">
        <header><span><strong>{$t('connect.yourContact')}</strong><small>{$t('connect.yourContactHint')}</small></span><QrCode size={19} /></header>
        {#if ownContactQr}
          <img class="contact-qr" src={ownContactQr} alt={$t('connect.qrAlt')} />
        {:else}
          <button class="secondary-button" disabled={linkRequested} onclick={createContactLink}>{linkRequested ? $t('connect.preparingQr') : $t('connect.createQr')}</button>
        {/if}
        {#if ownContactLink}
          <div class="contact-share-actions">
            <button class="copy-link" onclick={copyOwnLink}><Copy size={15} /> {$t('connect.copyLink')}</button>
            <button class="copy-link" onclick={saveContactQr}><QrCode size={15} /> {$t('connect.saveQr')}</button>
          </div>
        {/if}
      </section>

      <div class="or-divider"><span>{$t('connect.orAdd')}</span></div>
      <label>{$t('connect.receivedLink')}<input bind:value={contactLink} placeholder="msnnext://add/…" /></label>
      {#if isMobile}<button class="scan-button" onclick={scanContactCamera}><Camera size={16} /> {$t('connect.scanCamera')}</button>{/if}
      <button class="scan-button" onclick={scanContactQr}><QrCode size={16} /> {$t('connect.scanQr')}</button>
      <button class="primary-button wide" disabled={!running || !contactLink.trim()} onclick={importContact}>
        <Link2 size={16} /> {$t('connect.addToList')}
      </button>
      </details>
    </div>
  </div>
{/if}

{#if groupCreateOpen}
  {@const pickable = contacts
    .filter((contact) => !groupAddMode || !activeGroup?.members.includes(contact.peerId))
    .filter((contact) => contact.name.toLocaleLowerCase().includes(groupPickerQuery.trim().toLocaleLowerCase()))
    .sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name))}
  <div class="modal-backdrop">
    <div class="modal group-create-modal" role="dialog" aria-modal="true" aria-labelledby="group-create-title">
      <button class="modal-close" aria-label={$t('window.close')} onclick={() => groupCreateOpen = false}><X size={18} /></button>
      <div class="modal-heading">
        <span>{#if groupAddMode}<UserRoundPlus size={23} />{:else}<UsersRound size={23} />{/if}</span>
        <div><p class="step-label">{groupAddMode ? activeGroup?.name : $t('group.step')}</p><h2 id="group-create-title">{groupAddMode ? $t('group.addTitle') : $t('group.title')}</h2></div>
      </div>
      {#if !groupAddMode}
        <label>{$t('group.name')}<input bind:value={groupName} maxlength="64" placeholder={$t('group.namePlaceholder')} /></label>
      {/if}
      {#if groupMemberIds.length}
        <div class="group-picked">
          {#each groupMemberIds as id (id)}
            <button type="button" onclick={() => toggleGroupMember(id)} title={$t('group.unpick')}>{contacts.find((contact) => contact.peerId === id)?.name || id.slice(0, 8)} <X size={12} /></button>
          {/each}
        </div>
      {/if}
      <fieldset class="group-member-picker">
        <legend>{groupAddMode ? $t('group.pickToAdd') : $t('group.pickPeople')}</legend>
        {#if contacts.length > 6}
          <input class="group-picker-search" type="search" bind:value={groupPickerQuery} placeholder={$t('group.searchPeople')} aria-label={$t('group.searchPeople')} />
        {/if}
        {#each pickable as contact (contact.peerId)}
          <label>
            <input type="checkbox" checked={groupMemberIds.includes(contact.peerId)} onchange={() => toggleGroupMember(contact.peerId)} />
            <span class="avatar-shell small" style={hue(contact.peerId)}>{#if contactAvatars[contact.peerId]}<img src={contactAvatars[contact.peerId]} alt="" />{:else}<span>{contact.name.slice(0, 1).toUpperCase()}</span>{/if}<i class:online={peerStatus[contact.peerId] !== 'offline'} data-status={peerStatus[contact.peerId]}></i></span>
            <span><strong>{contact.name}</strong><small>{contact.online ? $t('group.online') : $t('group.offlineQueued')}</small></span>
          </label>
        {:else}
          <p class="group-picker-empty">{groupAddMode ? $t('group.allAdded') : $t('group.noContacts')}</p>
        {/each}
      </fieldset>
      {#if groupAddMode}
        <button class="primary-button wide" disabled={!groupMemberIds.length} onclick={addGroupMembers}>{$t('group.addCount', { count: groupMemberIds.length })}</button>
      {:else}
        <button class="primary-button wide" disabled={!groupName.trim() || groupMemberIds.length < 2 || pendingGroupCreation} onclick={createChatGroup}>{pendingGroupCreation ? $t('group.creating') : groupMemberIds.length < 2 ? $t('group.pickAtLeast') : $t('group.createWith', { count: groupMemberIds.length + 1 })}</button>
      {/if}
    </div>
  </div>
{/if}

{#if emoticonCreateOpen}
  <div class="modal-backdrop">
    <div class="modal emoticon-modal" role="dialog" aria-modal="true" aria-labelledby="create-emoticon-title">
      <button class="modal-close" aria-label={$t('window.close')} onclick={() => emoticonCreateOpen = false}><X size={18} /></button>
      <div class="modal-heading">
        <span><Smile size={23} /></span>
        <div><p class="step-label">{$t('emoCreate.step')}</p><h2 id="create-emoticon-title">{$t('emoCreate.title')}</h2></div>
      </div>
      <p>{$t('emoCreate.body')} <b>:ciao:</b>.</p>
      <label>{$t('emoCreate.shortcut')}<input bind:value={emoticonTrigger} maxlength="32" placeholder=":mia:" /></label>
      <button class="primary-button wide" disabled={!emoticonTrigger.trim()} onclick={createCustomEmoticon}>{$t('emoCreate.create')}</button>
    </div>
  </div>
{/if}

{#if emoticonSaveOpen && emoticonToSave}
  <div class="modal-backdrop">
    <div class="modal emoticon-modal" role="dialog" aria-modal="true" aria-labelledby="save-emoticon-title">
      <button class="modal-close" aria-label={$t('window.close')} onclick={() => emoticonSaveOpen = false}><X size={18} /></button>
      <div class="received-emoticon-preview"><img src={emoticonToSave.dataUrl} alt={emoticonToSave.name} /></div>
      <p class="step-label">{emoticonToSave.saved ? $t('emoSave.yours') : $t('emoSave.received')}</p>
      <h2 id="save-emoticon-title">{emoticonToSave.saved ? $t('emoSave.edit', { name: emoticonToSave.name }) : $t('emoSave.save', { name: emoticonToSave.name })}</h2>
      <p>{emoticonToSave.saved ? $t('emoSave.changeHint') : $t('emoSave.keepHint')}</p>
      <label>{$t('emoCreate.shortcut')}<input bind:value={emoticonTrigger} maxlength="32" placeholder=":emoticon:" /></label>
      <button class="primary-button wide" disabled={!emoticonTrigger.trim() || !!pendingEmoticonAction} onclick={saveReceivedEmoticon}>{emoticonToSave.saved ? $t('emoSave.saveEdit') : $t('emoSave.saveToMine')}</button>
      {#if emoticonToSave.saved}<button class="danger-button wide" disabled={!!pendingEmoticonAction} onclick={deleteEmoticon}><Trash2 size={15} /> {$t('emoSave.delete')}</button>{/if}
    </div>
  </div>
{/if}

{#if profileOpen}
  <div class="modal-backdrop settings-page">
    <div class="modal settings-modal" class:no-footer={!settingsNeedSave} role="dialog" aria-modal="true" aria-labelledby="settings-title">
      <button class="modal-close" aria-label={$t('window.close')} onclick={() => profileOpen = false}><X size={18} /></button>
      <header class="settings-header">
        <h2 id="settings-title">{$t('settings.title')}</h2>
      </header>

      <div class="settings-shell" class:show-list={settingsListOpen}>
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -- i pulsanti interni sono già accessibili; qui si chiude solo l'elenco su mobile -->
        <nav class="settings-navigation" aria-label={$t('settings.sections')} onclick={() => settingsListOpen = false}>
          <button class:active={settingsSection === 'profile'} aria-current={settingsSection === 'profile' ? 'page' : undefined} onclick={() => settingsSection = 'profile'}><UserRound size={17} /><span>{$t('settings.nav.profile')}</span></button>
          <button class:active={settingsSection === 'appearance'} aria-current={settingsSection === 'appearance' ? 'page' : undefined} onclick={() => settingsSection = 'appearance'}><Palette size={17} /><span>{$t('settings.nav.appearance')}</span></button>
          <button class:active={settingsSection === 'security'} aria-current={settingsSection === 'security' ? 'page' : undefined} onclick={() => settingsSection = 'security'}><LockKeyhole size={17} /><span>{$t('settings.nav.security')}</span></button>
          <button class:active={settingsSection === 'devices'} aria-current={settingsSection === 'devices' ? 'page' : undefined} onclick={() => settingsSection = 'devices'}><Monitor size={17} /><span>{$t('settings.nav.devices')}</span></button>
          <button class:active={settingsSection === 'data'} aria-current={settingsSection === 'data' ? 'page' : undefined} onclick={() => settingsSection = 'data'}><Database size={17} /><span>{$t('settings.nav.data')}</span></button>
          <button class:active={settingsSection === 'updates'} aria-current={settingsSection === 'updates' ? 'page' : undefined} onclick={() => settingsSection = 'updates'}>
            <RefreshCw size={17} /><span>{$t('settings.nav.updates')}</span>{#if updateCandidate}<i aria-label={$t('settings.updateAvailable')}></i>{/if}
          </button>
          <button class:active={settingsSection === 'network'} aria-current={settingsSection === 'network' ? 'page' : undefined} onclick={() => settingsSection = 'network'}><Radio size={17} /><span>{$t('settings.nav.network')}</span></button>
        </nav>

        <div class="settings-content">
          <button class="settings-back" onclick={() => settingsListOpen = true}><ArrowLeft size={18} /> {$t('nav.settings')}</button>
          {#if settingsSection === 'profile'}
            <section class="settings-panel" aria-labelledby="profile-panel-title">
              <header class="settings-panel-heading">
                <h3 id="profile-panel-title">{$t('settings.profile.title')}</h3>
                <p>{$t('settings.profile.body')}</p>
              </header>
              <div class="profile-settings-editor">
                <div class="profile-editor-avatar avatar-shell" style={hue(peerId)}>
                  {#if avatarDataUrl}<img src={avatarDataUrl} alt={$t('settings.profile.picture')} />{:else}<span>{displayName.slice(0, 1).toUpperCase()}</span>{/if}
                </div>
                <div class="profile-avatar-copy">
                  <strong>{$t('settings.profile.picture')}</strong>
                  <small>{$t('settings.profile.formats')}</small>
                  <div class="profile-avatar-actions">
                    <button class="secondary-button" onclick={chooseAvatar}>{$t('settings.profile.choose')}</button>
                    {#if avatarDataUrl}<button class="secondary-button" onclick={() => saveProfile(null, true, false)}>{$t('settings.profile.remove')}</button>{/if}
                  </div>
                </div>
              </div>
              <label class="settings-field">{$t('settings.profile.displayName')}<input bind:value={displayName} maxlength="64" /></label>
            </section>
          {:else if settingsSection === 'appearance'}
            <section class="settings-panel" aria-labelledby="appearance-panel-title">
              <header class="settings-panel-heading">
                <h3 id="appearance-panel-title">{$t('settings.appearance.title')}</h3>
                <p>{$t('settings.appearance.body')}</p>
              </header>
              <div class="settings-theme-control" role="group" aria-label={$t('settings.appearance.appTheme')}>
                <button class:active={theme === 'light'} onclick={() => setTheme('light')}><Sun size={16} /> {$t('theme.light')}</button>
                <button class:active={theme === 'dark'} onclick={() => setTheme('dark')}><Moon size={16} /> {$t('theme.dark')}</button>
                <button class:active={theme === 'system'} onclick={() => setTheme('system')}><Monitor size={16} /> {$t('theme.system')}</button>
              </div>
              <div class="settings-list">
                <label class="settings-row"><span class="settings-row-lead"><span class="palette-swatch" data-palette={palette} aria-hidden="true"></span><span><strong>{$t('theme.styleGroup')}</strong><small>{$t('theme.styleHint')}</small></span></span><select value={palette} onchange={(e) => setPalette(e.currentTarget.value as Palette)} aria-label={$t('theme.styleGroup')}>{#each palettes as p (p)}<option value={p}>{$t(`theme.palette.${p}`)}</option>{/each}</select></label>
                <label class="settings-row"><span><strong>{$t('settings.textSize.title')}</strong><small>{$t('settings.textSize.hint')}</small></span><select bind:value={fontScale} aria-label={$t('settings.textSize.title')}><option value={100}>{$t('settings.textSize.original')}</option><option value={115}>{$t('settings.textSize.comfortable')}</option><option value={125}>{$t('settings.textSize.large')}</option><option value={140}>{$t('settings.textSize.xlarge')}</option></select></label>
                <label class="settings-row"><span><strong>{$t('settings.sentImages.title')}</strong><small>{$t('settings.sentImages.desc')}</small></span><input type="checkbox" bind:checked={previewSentImages} /></label>
                <label class="settings-row"><span><strong>{$t('settings.recvImages.title')}</strong><small>{$t('settings.recvImages.desc')}</small></span><input type="checkbox" bind:checked={previewReceivedImages} /></label>
                <label class="settings-row"><span><strong>{$t('settings.nudgeSound.title')}</strong><small>{$t('settings.nudgeSound.desc')}</small></span><input type="checkbox" bind:checked={nudgeSound} /></label>
                <label class="settings-row"><span><strong>{$t('settings.effectsSounds.title')}</strong><small>{$t('settings.effectsSounds.desc')}</small></span><input type="checkbox" bind:checked={effectsSounds} /></label>
                <label class="settings-row"><span><strong>{$t('settings.notifications.title')}</strong><small>{$t('settings.notifications.desc')}</small></span><input type="checkbox" bind:checked={notificationsEnabled} onchange={() => { if (notificationsEnabled) void ensureNotifPermission() }} /></label>
                <label class="settings-row"><span><strong>{$t('settings.typing.title')}</strong><small>{$t('settings.typing.desc')}</small></span><input type="checkbox" bind:checked={typingEnabled} /></label>
                {#if notificationsEnabled}<label class="settings-row"><span><strong>{$t('settings.notificationContent.title')}</strong><small>{$t('settings.notificationContent.desc')}</small></span><input type="checkbox" bind:checked={notificationShowContent} /></label>{/if}
                <label class="settings-row"><span><strong>{$t('settings.autostart.title')}</strong><small>{$t('settings.autostart.desc')}</small></span><input type="checkbox" checked={autostartEnabled} onchange={(e) => void setAutostart(e.currentTarget.checked)} /></label>
                <label class="settings-row"><span><strong>{$t('settings.startMinimized.title')}</strong><small>{$t('settings.startMinimized.desc')}</small></span><input type="checkbox" bind:checked={startMinimized} /></label>
                <label class="settings-row"><span><strong>{$t('settings.language.title')}</strong><small>{$t('settings.language.desc')}</small></span>
                  <select bind:value={$locale}>
                    {#each availableLocales as lang (lang.code)}<option value={lang.code}>{lang.label}</option>{/each}
                  </select>
                </label>
              </div>
            </section>
          {:else if settingsSection === 'security'}
            <AppLockSettings status={lockStatus} onchange={refreshLock} startWithSetup={lockSetupFromIntro} />
          {:else if settingsSection === 'devices'}
            <section class="settings-panel" aria-labelledby="linked-devices-title">
              <header class="settings-panel-heading">
                <h3 id="linked-devices-title">{$t('settings.devices.title')}</h3>
                <p>{$t('settings.devices.body')}</p>
              </header>
              {#if linkedDevices.length}
                <div class="linked-device-list settings-list">
                  {#each linkedDevices as device (device.peerId)}
                    <div class="linked-device-row settings-row">
                      <span class:online={device.online} class="device-status-dot"></span>
                      <span><strong>{device.name}</strong><small>{deviceStatus(device)}</small></span>
                      <button class="danger-button" disabled={!running} onclick={() => revokeDevice(device)}>{$t('settings.devices.revoke')}</button>
                    </div>
                  {/each}
                </div>
              {:else}
                <div class="settings-empty"><Monitor size={22} /><strong>{$t('settings.devices.onlyThis.title')}</strong><small>{$t('settings.devices.onlyThis.desc')}</small></div>
              {/if}
              <div class="settings-action-row">
                <button class="secondary-button" disabled={!running} onclick={shareDevicePairing}><QrCode size={14} /> {$t('settings.devices.showCode')}</button>
                <button class="secondary-button" disabled={!running} onclick={() => joinDevicePairing()}><Link2 size={14} /> {$t('settings.devices.useCode')}</button>
              </div>
              <div class="settings-subsection">
                <div class="settings-subsection-heading"><span><strong>{$t('recovery.title')}</strong><small>{hasRecoveryCode ? (deviceCertified ? $t('recovery.active') : $t('recovery.revokedHere')) : $t('recovery.missing')}</small></span><ShieldCheck size={18} /></div>
                <div class="settings-action-row">
                  {#if !hasRecoveryCode}<button class="secondary-button" disabled={!running} onclick={createRecoveryCode}><ShieldCheck size={14} /> {$t('recovery.create.confirm')}</button>{/if}
                  <button class="secondary-button" disabled={!running} onclick={recoverAccount}><Link2 size={14} /> {$t('recovery.recover.action')}</button>
                </div>
              </div>
            </section>
          {:else if settingsSection === 'data'}
            <section class="settings-panel" aria-labelledby="data-panel-title">
              <header class="settings-panel-heading">
                <h3 id="data-panel-title">{$t('settings.data.title')}</h3>
                <p>{$t('settings.data.body')}</p>
              </header>
              <div class="settings-subsection">
                <div class="settings-subsection-heading"><span><strong>{$t('settings.data.backup.title')}</strong><small>{$t('settings.data.backup.desc')}</small></span><ShieldCheck size={18} /></div>
                <div class="settings-action-row">
                  <button class="secondary-button" disabled={running} onclick={prepareAccountBackupExport}><Download size={14} /> {$t('settings.data.export')}</button>
                  <button class="secondary-button" disabled={running} onclick={prepareAccountBackupImport}><Upload size={14} /> {$t('settings.data.import')}</button>
                </div>
                {#if running}<p class="settings-note">{$t('settings.data.offlineNote')}</p>{/if}
              </div>
              <div class="settings-subsection">
                <div class="settings-subsection-heading"><span><strong>{$t('settings.autoAccept.title')}</strong><small>{$t('settings.autoAccept.desc')}</small></span><Download size={18} /></div>
                <label class="settings-row"><span><strong>{$t('settings.autoAccept.all')}</strong><small>{$t('settings.autoAccept.allDesc')}</small></span><input type="checkbox" bind:checked={autoAcceptAll} /></label>
                <label class="settings-field">{$t('settings.autoAccept.label')}<input bind:value={autoAcceptExtensions} placeholder="jpg, png, gif, webp, mp4" disabled={autoAcceptAll} /><small>{$t('settings.autoAccept.hint')}</small></label>
              </div>
              <div class="settings-subsection settings-emoticons-flat">
                <div class="settings-subsection-heading">
                  <span><strong>{$t('settings.data.emoticons.title')}</strong><small>{$t('settings.data.emoticons.desc')}</small></span>
                  <button class="secondary-button" onclick={chooseEmoticonFile}><Plus size={14} /> {$t('emoji.create')}</button>
                </div>
                {#if customEmoticons.length}
                  <div class="emoji-grid custom-emoji-grid">
                    {#each customEmoticons as item (item.assetId)}
                      <button aria-label={$t('emoji.edit', { name: item.name })} title={$t('emoji.editOrDelete')} onclick={() => openSaveEmoticon(item)}><img src={item.dataUrl} alt="" /><small>{item.trigger}</small></button>
                    {/each}
                  </div>
                {:else}
                  <div class="settings-empty compact"><Smile size={20} /><strong>{$t('settings.data.emoticons.none')}</strong></div>
                {/if}
                {#if offeredEmoticons.length}
                  <small class="emoji-section-label">{$t('emoji.received')}</small>
                  <div class="received-emoji-list">
                    {#each offeredEmoticons as item (item.assetId)}
                      <div><img src={item.dataUrl} alt={item.name} /><span><strong>{item.name}</strong><small>{item.trigger}</small></span><button onclick={() => openSaveEmoticon(item)}>{$t('emoji.saveShort')}</button></div>
                    {/each}
                  </div>
                {/if}
              </div>
            </section>
          {:else if settingsSection === 'updates'}
            <section class="settings-panel" aria-labelledby="updates-panel-title">
              <header class="settings-panel-heading">
                <h3 id="updates-panel-title">{$t('settings.updates.title')}</h3>
                <p>{$t('settings.updates.body')}</p>
              </header>
              <div class:available={!!updateCandidate} class:error={updateStatus === 'error'} class="update-status-panel">
                <span class:spinning={updateStatus === 'checking'}>
                  {#if updateCandidate}<Download size={22} />{:else if updateStatus === 'current'}<CheckCircle2 size={22} />{:else}<RefreshCw size={22} />{/if}
                </span>
                <div><strong>{updateCandidate ? $t('settings.updates.available', { version: updateCandidate.version }) : `msnnext ${appVersion}`}</strong><small>{updateMessage || $t('settings.updates.autoActive')}</small></div>
              </div>
              {#if updateStatus === 'downloading' || updateStatus === 'installing'}
                <div class="update-progress" aria-label={$t('settings.updates.progress', { percent: updateProgress })}><i style={`width: ${updateProgress}%`}></i></div>
              {/if}
              <div class="update-meta"><span>{$t('settings.updates.installed')}<strong>{appVersion}</strong></span><span>{$t('settings.updates.lastCheck')}<strong>{lastUpdateCheckLabel()}</strong></span></div>
              <div class="settings-action-row update-actions">
                <button class="secondary-button" disabled={updateStatus === 'checking' || updateStatus === 'downloading' || updateStatus === 'installing'} onclick={() => checkForUpdates(true)}><RefreshCw size={14} /> {$t('settings.updates.checkNow')}</button>
                {#if updateCandidate}<button class="primary-button" disabled={updateStatus === 'downloading' || updateStatus === 'installing'} onclick={installUpdate}><Download size={14} /> {updateStatus === 'downloading' ? $t('settings.updates.download', { percent: updateProgress || '…' }) : $t('settings.updates.downloadInstall')}</button>{/if}
              </div>
            </section>
          {:else}
            <section class="settings-panel" aria-labelledby="network-panel-title">
              <header class="settings-panel-heading">
                <h3 id="network-panel-title">{$t('settings.network.title')}</h3>
                <p>{$t('settings.network.body')}</p>
              </header>
              <label class="settings-field">{$t('settings.network.relay')}<input bind:value={relayAddress} maxlength="1024" placeholder={$t('settings.network.relayPlaceholder')} /><small>{$t('settings.network.relayHint')}</small></label>
              <div class="settings-list">
                <label class="settings-row"><span><strong>{$t('settings.network.hideIp.title')}</strong><small>{$t('settings.network.hideIp.desc')}</small></span><input type="checkbox" bind:checked={hideIp} /></label>
                {#if backgroundSupported}
                  <label class="settings-row"><span><strong>{$t('settings.network.background.title')}</strong><small>{$t('settings.network.background.desc')}</small></span><input type="checkbox" bind:checked={stayConnected} onchange={setStayConnected} /></label>
                {/if}
              </div>
              <button class="security-settings-row" onclick={() => securityIntroOpen = true}><ShieldCheck size={19} /><span><strong>{$t('settings.network.security.title')}</strong><small>{$t('settings.network.security.desc')}</small></span><ExternalLink size={15} /></button>
            </section>
          {/if}
        </div>
      </div>

      {#if settingsNeedSave}
      <footer class="settings-footer">
        <small>{$t('settings.footer.note')}</small>
        <div><button class="secondary-button" onclick={() => profileOpen = false}>{$t('settings.footer.cancel')}</button><button class="primary-button" disabled={!displayName.trim()} onclick={() => saveProfile()}>{$t('settings.footer.save')}</button></div>
      </footer>
      {/if}
    </div>
  </div>
{/if}

{#if devicePairingOpen}
  <div class="modal-backdrop">
    <div class="modal device-pairing-modal" role="dialog" aria-modal="true" aria-labelledby="device-pairing-title">
      <button type="button" class="modal-close" aria-label={$t('window.close')} onclick={() => void closeDevicePairing()}><X size={18} /></button>
      <div class="modal-heading">
        <span>{#if devicePairingMode === 'share'}<QrCode size={22} />{:else}<Link2 size={22} />{/if}</span>
        <div><p class="step-label">{$t('pairing.step')}</p><h2 id="device-pairing-title">{devicePairingMode === 'share' ? $t('pairing.shareTitle') : $t('pairing.joinTitle')}</h2></div>
      </div>
      {#if devicePairingMode === 'share'}
        <p>{$t('pairing.shareBody')}</p>
        {#if devicePairingQr}
          <button class="device-pairing-qr" aria-label={$t('pairing.saveQrLabel')} title={$t('pairing.saveQr')} onclick={saveDevicePairingQr}><img src={devicePairingQr} alt={$t('pairing.qrAlt')} /></button>
          <div class="device-pairing-actions">
            <button class="secondary-button" onclick={copyDevicePairingLink}><Copy size={14} /> {$t('pairing.copyCode')}</button>
            <button class="secondary-button" onclick={saveDevicePairingQr}><Download size={14} /> {$t('pairing.saveQr')}</button>
          </div>
          <small>{$t('pairing.expires', { time: new Date(devicePairingExpiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) })}</small>
        {:else}
          <div class="device-pairing-loading">{$t('pairing.preparing')}</div>
        {/if}
      {:else}
        <p>{$t('pairing.joinBody')}</p>
        <label>{$t('pairing.deviceCode')}<textarea bind:value={devicePairingLink} rows="4" spellcheck="false" placeholder="msnnext://device/…"></textarea></label>
        <div class="device-pairing-actions">
          {#if isMobile}<button class="secondary-button" disabled={devicePairingBusy} onclick={scanDevicePairingCamera}><Camera size={14} /> {$t('pairing.scanCamera')}</button>{/if}
          <button class="secondary-button" disabled={devicePairingBusy} onclick={scanDevicePairingQr}><QrCode size={14} /> {$t('pairing.openQr')}</button>
          <button class="primary-button" disabled={!devicePairingLink.trim() || devicePairingBusy} onclick={importDevicePairing}>{devicePairingBusy ? $t('pairing.linking') : $t('pairing.link')}</button>
        </div>
      {/if}
    </div>
  </div>
{/if}

{#if accountBackupOpen}
  <div class="modal-backdrop">
    <div class="modal account-backup-modal" role="dialog" aria-modal="true" aria-labelledby="account-backup-title">
      <button type="button" class="modal-close" aria-label={$t('window.close')} onclick={() => accountBackupOpen = false}><X size={18} /></button>
      <form onsubmit={(event) => { event.preventDefault(); void submitAccountBackup() }}>
        <div class="modal-heading">
          <span>{#if accountBackupMode === 'export'}<Download size={22} />{:else}<Upload size={22} />{/if}</span>
          <div><p class="step-label">{$t('backup.step')}</p><h2 id="account-backup-title">{accountBackupMode === 'export' ? $t('backup.exportTitle') : $t('backup.importTitle')}</h2></div>
        </div>
        <p>{accountBackupMode === 'export' ? $t('backup.exportBody') : $t('backup.importBody')}</p>
        <label>{$t('backup.password')}<input type="password" bind:value={accountBackupPassword} minlength="12" autocomplete={accountBackupMode === 'export' ? 'new-password' : 'current-password'} /></label>
        <small>{$t('backup.passwordHint')}</small>
        <button class="primary-button wide" disabled={accountBackupPassword.length < 12 || accountBackupBusy}>
          {accountBackupBusy ? $t('backup.wait') : accountBackupMode === 'export' ? $t('backup.createEncrypted') : $t('backup.restore')}
        </button>
      </form>
    </div>
  </div>
{/if}

{#if securityIntroOpen && !setupOpen}
  <div class="modal-backdrop security-intro-backdrop">
    <div class="modal security-intro-modal" role="dialog" aria-modal="true" aria-labelledby="security-intro-title">
      <div class="modal-heading">
        <span><ShieldCheck size={24} /></span>
        <div><p class="step-label">{$t('security.step')}</p><h2 id="security-intro-title">{$t('security.title')}</h2></div>
      </div>
      <p class="security-intro-lead">{$t('security.lead')}</p>
      <ul class="security-intro-list">
        <li><LockKeyhole size={18} /><span><strong>{$t('security.item1.title')}</strong><small>{$t('security.item1.desc')}</small></span></li>
        <li><Sparkles size={18} /><span><strong>{$t('security.item2.title')}</strong><small>{$t('security.item2.desc')}</small></span></li>
        <li><ShieldCheck size={18} /><span><strong>{$t('security.item3.title')}</strong><small>{$t('security.item3.desc')}</small></span></li>
      </ul>
      <div class="security-caveat"><Info size={16} /><p><strong>{$t('security.caveatTitle')}</strong> {$t('security.caveatBody')}</p></div>
      <button class="primary-button wide" onclick={closeSecurityIntro}>{$t('security.gotIt')}</button>
    </div>
  </div>
{/if}

{#if messageMenu}
  {@const menu = messageMenu}
  <button class="context-scrim" aria-label={$t('ctx.close')} onclick={closeMessageMenu}></button>
  <div class="popup-menu contact-context-menu" style={`left:${menu.x}px;top:${menu.y}px`} role="menu">
    {#if canReact(menu.message)}
      <div class="reaction-picker" role="group" aria-label={$t('msg.react')}>
        {#each quickReactions as emoji}
          <button role="menuitem" class:chosen={menu.message.reactions?.some((reaction) => reaction.sender === 'self' && reaction.emoji === emoji)} onclick={() => react(menu.message, emoji)}>{emoji}</button>
        {/each}
      </div>
    {/if}
    {#if canReply(menu.message)}
      <button role="menuitem" onclick={() => startReply(menu.message)}>{$t('msg.reply')}</button>
    {/if}
    {#if canEdit(menu.message)}
      <button role="menuitem" onclick={() => startEdit(menu.message)}>{$t('msg.edit')}</button>
    {/if}
    {#if canCopyMessage(menu.message)}
      <button role="menuitem" onclick={() => copyMessageText(menu.message)}>{$t('msg.copy')}</button>
    {/if}
    <button role="menuitem" onclick={() => deleteMessageForMe(menu.message)}>{$t('msg.deleteForMe')}</button>
    {#if canDeleteForEveryone(menu.message)}
      <button role="menuitem" class="danger-item" onclick={() => deleteMessageForEveryone(menu.message)}>{$t('msg.deleteForEveryone')}</button>
    {/if}
  </div>
{/if}

{#if contactRequests.length && view === 'chats'}
  {@const request = contactRequests[0]}
  <div class="contact-requests" role="region" aria-label={$t('contactRequest.title')}>
    <button class="request-banner" onclick={() => { goTo('contacts'); mobileChatOpen = false }}>
      <span class="avatar-shell contact-avatar" style={hue(request.peerId)}><span>{request.name.slice(0, 1).toUpperCase()}</span></span>
      <span class="contact-request-copy">
        <strong>{$t('contactRequest.title')}{#if contactRequests.length > 1} · +{contactRequests.length - 1}{/if}</strong>
        <small>{$t(request.viaInvite ? 'contactRequest.usedInvite' : 'contactRequest.wants', { name: request.name })}</small>
      </span>
      <b>{$t('requests.view')}</b>
    </button>
  </div>
{/if}

{#if confirmRequest}
  {@const request = confirmRequest}
  <div class="modal-backdrop confirm-backdrop">
    <div class="modal confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-body">
      <div class="modal-heading">
        <span class:danger={request.danger}>{#if request.danger}<TriangleAlert size={22} />{:else}<Info size={22} />{/if}</span>
        <div><h2 id="confirm-title">{request.title}</h2></div>
      </div>
      <p id="confirm-body">{request.body}</p>
      {#if request.showCode}
        <div class="recovery-code" aria-label={$t('recovery.title')}>{#each request.showCode.split(' ') as word, index (index)}<span><small>{index + 1}</small>{word}</span>{/each}</div>
      {/if}
      {#if request.askCode}
        <textarea class="recovery-code-input" rows="2" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder={$t('recovery.placeholder')} aria-label={$t('recovery.title')} bind:value={confirmCode}></textarea>
      {/if}
      {#if request.warning}<div class="security-caveat"><Info size={16} /><p>{request.warning}</p></div>{/if}
      <div class="confirm-actions">
        {#if request.showCode}
          <button class="secondary-button" onclick={() => void copyRecoveryCode(request.showCode ?? '')}>{$t('recovery.copy')}</button>
        {:else}
          <button class="secondary-button" onclick={() => answerConfirm(false)}>{$t('confirm.cancel')}</button>
        {/if}
        <button class={request.danger ? 'danger-button' : 'primary-button'} disabled={request.askCode && confirmCode.trim().split(/\s+/).length < 12} onclick={() => answerConfirm(true)}>{request.confirmLabel}</button>
      </div>
    </div>
  </div>
{/if}

{#if lockIntroOpen && !appLocked && !setupOpen}
  <div class="modal-backdrop security-intro-backdrop">
    <div class="modal security-intro-modal" role="dialog" aria-modal="true" aria-labelledby="lock-intro-title">
      <div class="modal-heading">
        <span><LockKeyhole size={24} /></span>
        <div><p class="step-label">{$t('lock.intro.step')}</p><h2 id="lock-intro-title">{$t('lock.intro.title')}</h2></div>
      </div>
      <p class="security-intro-lead">{$t(lockStatus.biometricAvailable ? 'lock.intro.bodyFingerprint' : 'lock.intro.body')}</p>
      <div class="confirm-actions">
        <button class="secondary-button" onclick={() => closeLockIntro(false)}>{$t('lock.intro.later')}</button>
        <button class="primary-button" onclick={() => closeLockIntro(true)}>{$t('lock.intro.setup')}</button>
      </div>
    </div>
  </div>
{/if}

{#if appLocked}
  <AppLock status={lockStatus} name={displayName} avatar={avatarDataUrl} onunlock={handleUnlock} />
{:else if !lockChecked || privacyCover}
  <div class="app-lock-cover" aria-hidden="true"></div>
{/if}
{#if appWindow && !isMobile && (appLocked || !lockChecked || privacyCover)}
  <LockWindowBar {appWindow} />
{/if}

{#if toastText}
  <div class="toast" role="status"><MessageCircleMore size={16} />{toastText}</div>
{/if}

{#snippet textRun(text: string, slots: RenderedMessage['slots'])}
  {#each messageParts(text, slots) as part}
    {#if part.custom}
      <img class="custom-inline-emoticon" src={part.custom.dataUrl} alt={part.custom.name} title={`${part.custom.name} (${part.custom.trigger})`} />
    {:else if part.emoticon}
      <span class="inline-emoticon" title={`${part.emoticon.label} (${part.emoticon.shortcut})`}>{part.emoticon.glyph}</span>
    {:else}{part.text}{/if}
  {/each}
{/snippet}

{#snippet inlineNodes(nodes: Inline[], slots: RenderedMessage['slots'])}
  {#each nodes as node}
    {#if node.type === 'text'}{@render textRun(node.text, slots)}
    {:else if node.type === 'br'}<br />
    {:else if node.type === 'code'}<code class="md-code">{restoreSlots(node.text, slots)}</code>
    {:else if node.type === 'strong'}<strong>{@render inlineNodes(node.children, slots)}</strong>
    {:else if node.type === 'em'}<em>{@render inlineNodes(node.children, slots)}</em>
    {:else if node.type === 'del'}<del>{@render inlineNodes(node.children, slots)}</del>
    {:else if node.type === 'link'}{@const href = restoreSlots(node.href, slots)}<a class="md-link" {href} title={href} onclick={(event) => copyMessageLink(event, href)}>{@render inlineNodes(node.children, slots)}</a>
    {/if}
  {/each}
{/snippet}

{#snippet markdownBlocks(blocks: Block[], slots: RenderedMessage['slots'])}
  {#each blocks as block}
    {#if block.type === 'p'}<p>{@render inlineNodes(block.children, slots)}</p>
    {:else if block.type === 'h'}<p class="md-heading md-h{block.level}">{@render inlineNodes(block.children, slots)}</p>
    {:else if block.type === 'code'}<pre class="md-pre"><code>{restoreSlots(block.text, slots)}</code></pre>
    {:else if block.type === 'quote'}<blockquote>{@render markdownBlocks(block.children, slots)}</blockquote>
    {:else if block.type === 'ul'}<ul>{#each block.items as item}<li>{@render inlineNodes(item, slots)}</li>{/each}</ul>
    {:else if block.type === 'ol'}<ol start={block.start}>{#each block.items as item}<li>{@render inlineNodes(item, slots)}</li>{/each}</ol>
    {:else if block.type === 'hr'}<hr />
    {/if}
  {/each}
{/snippet}
