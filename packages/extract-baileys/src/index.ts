/**
 * @universal-whatsapp/extract-baileys
 *
 * Extracts WhatsApp session data from ANY Baileys auth state
 * (useMultiFileAuthState, MySQL, MongoDB, Redis, PostgreSQL, etc.)
 * and produces the universal interchange JSON format.
 *
 * Usage:
 *   import { extract } from '@universal-whatsapp/extract-baileys';
 *   const { state } = await useMyCustomAuthState(myDB);
 *   const session = await extract(state);
 *   // POST session JSON to Veloz: /api/sessions/{id}/import
 */

import type {
  AuthenticationCreds,
  AuthenticationState,
  SignalDataTypeMap,
} from "@whiskeysockets/baileys";

// ---- Interchange types (matches Rust SessionExport) ----

export interface SessionExport {
  schema_version: 1;
  device: DeviceExport;
  identity_keys: IdentityKeyExport[];
  pre_keys: PreKeyExport[];
  sessions: SessionDataExport[];
  sender_keys: SenderKeyExport[];
  app_state_keys: AppStateKeyExport[];
  app_state_versions: AppStateVersionExport[];
  lid_mappings: LidMappingExport[];
  privacy_tokens: PrivacyTokenExport[];
  message_secrets: MessageSecretExport[];
  tc_tokens: TcTokenExport[];
  contacts: ContactExport[];
  chat_settings: ChatSettingsExport[];
  paired_devices: PairedDeviceExport[];
}

export interface DeviceExport {
  jid: string;
  lid?: string;
  phone_number?: string;
  registration_id: number;
  noise_key_public: string;
  noise_key_private: string;
  identity_key_public: string;
  identity_key_private?: string;
  signed_pre_key: string;
  signed_pre_key_id: number;
  signed_pre_key_signature: string;
  signed_pre_key_private?: string;
  pre_key_id_offset: number;
  next_pre_key_id: number;
  adv_secret_key?: string;
  adv_account_sig_key?: string;
  adv_account_sig?: string;
  adv_device_sig?: string;
  account_bytes?: string;
  platform: string;
  business_name: string;
  push_name: string;
  edge_routing_info?: string;
  props_hash?: string;
}

export interface IdentityKeyExport {
  their_jid: string;
  identity_key: string;
}
export interface PreKeyExport {
  key_id: number;
  key_data: string;
  uploaded: boolean;
}
export interface SessionDataExport {
  their_jid: string;
  their_device_id: number;
  session_data: string;
}
export interface SenderKeyExport {
  group_jid: string;
  participant_jid: string;
  sender_key_data: string;
}
export interface AppStateKeyExport {
  key_id: string;
  key_data: string;
  timestamp: number;
  fingerprint: string;
}
export interface AppStateVersionExport {
  name: string;
  version: number;
  hash: string;
}
export interface LidMappingExport {
  lid: string;
  phone_number: string;
  learning_source: string;
}
export interface PrivacyTokenExport {
  their_jid: string;
  token_data: string;
  timestamp: number;
}
export interface MessageSecretExport {
  chat_jid: string;
  sender_jid: string;
  message_id: string;
  key_data: string;
}
export interface TcTokenExport {
  jid: string;
  token_data: string;
  token_timestamp?: number;
  sender_timestamp?: number;
}
export interface ContactExport {
  their_jid: string;
  first_name: string;
  full_name: string;
  push_name: string;
  business_name: string;
}
export interface ChatSettingsExport {
  chat_jid: string;
  muted_until: number;
  pinned: boolean;
  archived: boolean;
}
export interface PairedDeviceExport {
  device_jid: string;
  device_name?: string;
  is_primary: boolean;
}

// ---- Helper ----

function toB64(data: Buffer | Uint8Array | number[]): string {
  return Buffer.from(data).toString("base64");
}

function stripSignalPrefix(data: Buffer | Uint8Array): Buffer {
  const buf = Buffer.from(data);
  if (buf.length === 33 && buf[0] === 0x05) {
    return buf.subarray(1);
  }
  return buf;
}

// ---- Extraction ----

export interface ExtractOptions {
  /**
   * Key types to extract from the signal key store.
   * Default: ['pre-key', 'session', 'sender-key', 'app-state-sync-key']
   */
  keyTypes?: (keyof SignalDataTypeMap)[];

  /**
   * Maximum number of pre-key IDs to scan.
   * Default: uses creds.nextPreKeyId
   */
  maxPreKeyId?: number;
}

/**
 * Extract a complete WhatsApp session from any Baileys AuthenticationState.
 *
 * Works with ANY custom auth store (MySQL, MongoDB, Redis, PostgreSQL, S3, etc.)
 * because it reads through Baileys' own AuthenticationState interface.
 *
 * @param state - The Baileys AuthenticationState (from any store implementation)
 * @param options - Optional extraction configuration
 * @returns SessionExport - JSON-serializable session data
 *
 * @example
 * ```typescript
 * import { extract } from '@universal-whatsapp/extract-baileys';
 * import { useMySQLAuthState } from 'mysql-baileys';
 *
 * const { state } = await useMySQLAuthState(mysqlPool);
 * const session = await extract(state);
 *
 * // Upload to Veloz
 * await fetch('http://veloz:3000/api/sessions/mybot/import', {
 *   method: 'POST',
 *   headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer sk_...' },
 *   body: JSON.stringify(session),
 * });
 * ```
 */
export async function extract(
  state: AuthenticationState,
  options?: ExtractOptions
): Promise<SessionExport> {
  const { creds, keys } = state;

  const device = extractDevice(creds);

  // Extract signal protocol data through Baileys' key store interface
  const maxPreKeyId = options?.maxPreKeyId ?? creds.nextPreKeyId ?? 1000;
  const preKeyIds = Array.from({ length: maxPreKeyId }, (_, i) =>
    String(i + 1)
  );

  const [preKeysRaw, sessionsRaw, senderKeysRaw, appStateKeysRaw] =
    await Promise.all([
      safeGet(keys, "pre-key", preKeyIds),
      safeGet(keys, "session", []),
      safeGet(keys, "sender-key", []),
      safeGet(keys, "app-state-sync-key", []),
    ]);

  return {
    schema_version: 1,
    device,
    identity_keys: extractIdentityKeys(creds),
    pre_keys: extractPreKeys(preKeysRaw),
    sessions: extractSessions(sessionsRaw),
    sender_keys: extractSenderKeys(senderKeysRaw),
    app_state_keys: extractAppStateKeys(appStateKeysRaw),
    app_state_versions: [],
    lid_mappings: [],
    privacy_tokens: [],
    message_secrets: [],
    tc_tokens: [],
    contacts: extractSelfContact(creds),
    chat_settings: [],
    paired_devices: [],
  };
}

function extractDevice(creds: AuthenticationCreds): DeviceExport {
  return {
    jid: creds.me?.id ?? "",
    lid: (creds.me as any)?.lid ?? undefined,
    phone_number: creds.me?.id?.split("@")[0],
    registration_id: creds.registrationId,
    noise_key_public: toB64(
      stripSignalPrefix(Buffer.from(creds.noiseKey.public))
    ),
    noise_key_private: toB64(Buffer.from(creds.noiseKey.private)),
    identity_key_public: toB64(
      stripSignalPrefix(Buffer.from(creds.signedIdentityKey.public))
    ),
    identity_key_private: toB64(Buffer.from(creds.signedIdentityKey.private)),
    signed_pre_key: toB64(
      stripSignalPrefix(Buffer.from(creds.signedPreKey.keyPair.public))
    ),
    signed_pre_key_id: creds.signedPreKey.keyId,
    signed_pre_key_signature: toB64(
      Buffer.from(creds.signedPreKey.signature)
    ),
    signed_pre_key_private: toB64(
      Buffer.from(creds.signedPreKey.keyPair.private)
    ),
    pre_key_id_offset: creds.firstUnuploadedPreKeyId ?? 0,
    next_pre_key_id: creds.nextPreKeyId ?? 0,
    adv_secret_key: creds.advSecretKey,
    adv_account_sig_key: (creds.account as any)?.accountSignatureKey
      ? toB64(Buffer.from((creds.account as any).accountSignatureKey))
      : undefined,
    adv_account_sig: (creds.account as any)?.accountSignature
      ? toB64(Buffer.from((creds.account as any).accountSignature))
      : undefined,
    adv_device_sig: (creds.account as any)?.deviceSignature
      ? toB64(Buffer.from((creds.account as any).deviceSignature))
      : undefined,
    account_bytes: (creds.account as any)?.details
      ? toB64(Buffer.from((creds.account as any).details))
      : undefined,
    platform: (creds as any).platform ?? "web",
    business_name: creds.me?.verifiedName ?? "",
    push_name: (creds.me as any)?.notify ?? creds.me?.name ?? "",
    edge_routing_info: (creds as any).routingInfo
      ? toB64(Buffer.from((creds as any).routingInfo))
      : undefined,
    props_hash: (creds as any).lastPropHash ?? undefined,
  };
}

function extractIdentityKeys(
  creds: AuthenticationCreds
): IdentityKeyExport[] {
  if (!creds.signalIdentities) return [];
  return creds.signalIdentities
    .map((si: any) => {
      try {
        const key = stripSignalPrefix(
          Buffer.from(si.identifierKey || si.identifier_key)
        );
        if (key.length !== 32) return null;
        return {
          their_jid: si.identifier?.name ?? "",
          identity_key: toB64(key),
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean) as IdentityKeyExport[];
}

function extractPreKeys(
  raw: Record<string, any>
): PreKeyExport[] {
  return Object.entries(raw)
    .map(([id, data]) => {
      try {
        return {
          key_id: parseInt(id),
          key_data: toB64(Buffer.from(data)),
          uploaded: true,
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean) as PreKeyExport[];
}

function extractSessions(
  raw: Record<string, any>
): SessionDataExport[] {
  return Object.entries(raw)
    .map(([addr, data]) => {
      try {
        const parts = addr.split(":");
        return {
          their_jid: parts[0] ?? addr,
          their_device_id: parseInt(parts[1] ?? "0") || 0,
          session_data: toB64(Buffer.from(data)),
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean) as SessionDataExport[];
}

function extractSenderKeys(
  raw: Record<string, any>
): SenderKeyExport[] {
  return Object.entries(raw)
    .map(([addr, data]) => {
      try {
        const parts = addr.split("--");
        return {
          group_jid: parts[0] ?? addr,
          participant_jid: parts.slice(1).join("--"),
          sender_key_data: toB64(Buffer.from(data)),
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean) as SenderKeyExport[];
}

function extractAppStateKeys(
  raw: Record<string, any>
): AppStateKeyExport[] {
  return Object.entries(raw)
    .map(([id, key]) => {
      try {
        return {
          key_id: toB64(Buffer.from(id)),
          key_data: toB64(Buffer.from(key?.keyData ?? key)),
          timestamp: key?.timestamp ?? 0,
          fingerprint: key?.fingerprint
            ? JSON.stringify(key.fingerprint)
            : "",
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean) as AppStateKeyExport[];
}

function extractSelfContact(
  creds: AuthenticationCreds
): ContactExport[] {
  if (!creds.me?.id) return [];
  return [
    {
      their_jid: creds.me.id,
      first_name: "",
      full_name: creds.me.name ?? "",
      push_name: (creds.me as any).notify ?? "",
      business_name: creds.me.verifiedName ?? "",
    },
  ];
}

async function safeGet(
  keys: AuthenticationState["keys"],
  type: string,
  ids: string[]
): Promise<Record<string, any>> {
  try {
    return await (keys as any).get(type, ids);
  } catch {
    return {};
  }
}
