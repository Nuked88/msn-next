// Tipi condivisi dell'interfaccia: eventi del core, messaggi, contatti, impostazioni.
import type { Update } from '@tauri-apps/plugin-updater'
import type { MessagePart as MessagePartOf } from './messages'

export type Contact = {
  peerId: string
  name: string
  online: boolean
  secure: boolean
  unread: number
  fingerprint: string
}

export type DeviceLinkPreview = {
  name: string
  peerId: string
  expiresAtMs: number
}
export type LinkedDevice = {
  peerId: string
  name: string
  online: boolean
  lastSeenMs: number
}

export type ClientMessage = {
  peerId: string
  direction: 'in' | 'out'
  kind: string
  body: string
  timestampMs: number
  emoticons: ClientEmoticonSpan[]
  attachmentId?: string
  attachmentMime?: string
  eventId?: string
  relayed?: boolean
  pending?: boolean
} & ClientExtras

// Risposta, reazioni e modifica: uguali per chat a due e gruppi.
export type MessageReply = { eventId: string; excerpt: string }
export type MessageReaction = { sender: string; emoji: string }
export type ClientExtras = { reply?: MessageReply | null; reactions?: MessageReaction[]; edited?: boolean }

export type ClientEmoticonSpan = { start: number; end: number; assetId: string }
export type ClientEmoticon = {
  assetId: string
  name: string
  trigger: string
  mime: string
  dataUrl: string
  animated: boolean
  saved: boolean
  /** Id originale di un'emoticon ricevuta e poi salvata (usato nei messaggi di chi l'ha mandata). */
  aliases?: string[]
}

export type ChatMessage = {
  id: string
  kind: 'incoming' | 'outgoing' | 'nudge' | 'file' | 'notice'
  body: string
  time: string
  mine: boolean
  emoticons: ClientEmoticonSpan[]
  attachmentId?: string
  attachmentMime?: string
  senderPeerId?: string
  eventId?: string
  deleted?: boolean
  timestampMs?: number
  relayed?: boolean
  failed?: boolean
  // Quando è arrivato mentre l'app era aperta: solo questi messaggi
  // entrano con l'animazione, non tutta la cronologia a ogni cambio chat.
  arrivedAt?: number
  reply?: MessageReply
  reactions?: MessageReaction[]
  edited?: boolean
}

export type GroupChat = {
  id: string
  name: string
  ownerPeerId: string
  members: string[]
  admins: string[]
  silenced: string[]
  bans: GroupBan[]
  memberNames: Record<string, string>
  unread: number
}

export type GroupBan = { peerId: string; expiresAtMs: number | null }

export type IncomingAttachmentOffer = {
  offerId: number
  peerId: string
  filename: string
  mime: string
  size: number
  groupId?: string
}

export type ClientGroupMessage = {
  groupId: string
  senderPeerId: string
  direction: 'in' | 'out'
  kind: string
  body: string
  timestampMs: number
  emoticons: ClientEmoticonSpan[]
  attachmentId?: string
  attachmentMime?: string
  eventId?: string
} & ClientExtras

export type ClientEvent =
  | { type: 'started'; peerId: string; displayName: string; fingerprint: string }
  | { type: 'contactUpdated'; contact: Omit<Contact, 'unread'> }
  | { type: 'contactRequest'; peerId: string; name: string; fingerprint: string; viaInvite: boolean }
  | { type: 'messageDeleted'; peerId: string; eventId: string }
  | { type: 'messageEdited'; peerId: string; eventId: string; body: string; emoticons: ClientEmoticonSpan[] }
  | { type: 'messageReactions'; peerId: string; eventId: string; reactions: MessageReaction[] }
  | { type: 'contactTyping'; peerId: string; active: boolean }
  | { type: 'contactStatus'; peerId: string; status: string }
  | { type: 'contactKind'; peerId: string; bot: boolean }
  | { type: 'conversationLoaded'; peerId: string; messages: ClientMessage[] }
  | { type: 'message'; message: ClientMessage }
  | { type: 'emoticonCatalog'; emoticons: ClientEmoticon[] }
  | { type: 'emoticonOffered'; peerId: string; emoticon: ClientEmoticon }
  | { type: 'emoticonRemoved'; assetId: string }
  | { type: 'emoticonsSynced'; emoticons: ClientEmoticon[]; removed: string[] }
  | { type: 'ownProfileChanged'; displayName: string; avatarChanged: boolean }
  | { type: 'notificationMutes'; mutes: Record<string, number | null> }
  | { type: 'contactAvatar'; peerId: string; dataUrl: string | null }
  | { type: 'contactLink'; link: string; qrLink: string }
  | { type: 'invite'; code: string; expiresAtMs: number }
  | { type: 'inviteCompleted'; peerId: string; name: string; inviter: boolean }
  | { type: 'inviteFailed'; inviter: boolean; message: string }
  | { type: 'deviceLink'; link: string; qrLink: string; expiresAtMs: number }
  | { type: 'devicesUpdated'; devices: LinkedDevice[] }
  | { type: 'deviceSynchronized'; peerId: string; applied: number; paired: boolean }
  | { type: 'recoveryCodeCreated'; code: string }
  | { type: 'accountSecurity'; hasRecoveryCode: boolean; certified: boolean }
  | { type: 'deviceRevoked'; peerId: string }
  | { type: 'attachmentReceived'; peerId: string; id: string; filename: string; mime: string }
  | { type: 'groupAttachmentReceived'; groupId: string; id: string; filename: string; mime: string }
  | { type: 'attachmentSent'; peerId: string; filename: string }
  | { type: 'attachmentProgress'; filename: string; completedChunks: number; totalChunks: number }
  | { type: 'attachmentTransfersCancelled' }
  | { type: 'attachmentFailed'; filename: string; reason: string }
  | ({ type: 'incomingAttachmentOffered' } & IncomingAttachmentOffer)
  | { type: 'incomingAttachmentCancelled'; peerId: string; attachmentId: string; offerId?: number }
  | { type: 'contactRemoved'; peerId: string; reason: 'deleted' | 'rejected' | 'merged' | 'withdrawn' }
  | { type: 'conversationCleared'; peerId: string }
  | { type: 'groupChatsUpdated'; groups: Omit<GroupChat, 'unread'>[] }
  | { type: 'groupConversationLoaded'; groupId: string; messages: ClientGroupMessage[] }
  | { type: 'olderMessagesLoaded'; peerId: string; messages: ClientMessage[]; hasMore: boolean }
  | { type: 'olderGroupMessagesLoaded'; groupId: string; messages: ClientGroupMessage[]; hasMore: boolean }
  | { type: 'groupMessage'; message: ClientGroupMessage }
  | { type: 'groupConversationCleared'; groupId: string }
  | { type: 'attachmentOpened'; id: string; dataUrl: string; thumbnail: boolean }
  | { type: 'attachmentExported'; path: string }
  | { type: 'error'; message: string }
  | { type: 'messageFailed'; peerId: string; eventId: string; reason: string }
  | { type: 'messageDelivered'; peerId: string; eventId: string }
  | { type: 'pendingMessages'; eventIds: string[] }
  | { type: 'unreadCounts'; counts: Record<string, number> }
  | { type: 'blockedContacts'; peers: string[] }
  | { type: 'searchResults'; query: string; hits: SearchHit[] }
  | { type: 'ready' }
  | { type: 'stopped' }

export type Theme = 'light' | 'dark' | 'system'
export type SettingsSection = 'profile' | 'appearance' | 'security' | 'devices' | 'data' | 'updates' | 'network'
export type UpdateStatus = 'idle' | 'checking' | 'available' | 'downloading' | 'installing' | 'current' | 'error'
// desktop: aggiornamento del plugin updater; null = APK Android (lato Rust).
export type UpdateCandidate = { version: string; desktop: Update | null }
export type AndroidUpdate = { version: string; currentVersion: string; notes?: string | null }
export type AndroidUpdateProgress = { downloaded: number; total?: number | null }
export type MessagePart = MessagePartOf<ClientEmoticon>
export type Profile = {
  name: string
  avatarDataUrl: string | null
  previewSentImages: boolean
  previewReceivedImages: boolean
  nudgeSound: boolean
  relayAddress: string
  fontScale: number
  startMinimized: boolean
}
export type SearchHit = { conversation: string; eventId: string; timestampMs: number; mine: boolean; senderPeerId?: string | null; snippet: string }
