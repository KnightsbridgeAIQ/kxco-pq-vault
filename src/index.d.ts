/// <reference types="node" />

// ── Key encoding ──────────────────────────────────────────────────────────────

/**
 * The key types a vault key can be. New keys default to ML-KEM-1024;
 * ML-KEM-768 keys made earlier keep decrypting. 'ml-kem-1024-p384' is the
 * MLKEM1024-P384 hybrid (ML-KEM-1024 with P-384), opt in from 2.1.0: it holds
 * if either half holds against a classical attacker, and against a quantum
 * attacker it rests on ML-KEM-1024 alone.
 */
export type VaultKem = 'ml-kem-1024' | 'ml-kem-768' | 'ml-kem-1024-p384'

/** The algorithm line an envelope can carry, one per key type. */
export type VaultAlgorithm =
  | 'ml-kem-1024+aes-256-gcm'
  | 'ml-kem-768+aes-256-gcm'
  | 'ml-kem-1024-p384+aes-256-gcm'

/**
 * Encode a public key as a bech32m recipient string: `kxco1…` for an
 * ML-KEM-1024 (1568-byte) or ML-KEM-768 (1184-byte) key, `kxcoh1…` for an
 * MLKEM1024-P384 hybrid (1665-byte) key.
 */
export function encodePublicKey(pubkeyBytes: Uint8Array | Buffer): string

/**
 * Decode a recipient string back to raw public key bytes: a `kxco1…` string to
 * 1568 bytes (ML-KEM-1024) or 1184 (ML-KEM-768), a `kxcoh1…` string to 1665
 * (MLKEM1024-P384). Any other length, or a key that does not match its prefix,
 * throws.
 */
export function decodePublicKey(str: string): Uint8Array

// ── Envelope ─────────────────────────────────────────────────────────────────

export interface RecipientEntry {
  /** 16 hex chars — first 8 bytes of SHA-256(pubkey) */
  kid:             string
  /** hex: the KEM ciphertext, 1568 bytes for ML-KEM-1024, 1088 for ML-KEM-768, 1665 for MLKEM1024-P384 */
  encapsulatedKey: string
  /** hex — AES-256-GCM(ss, nonce=0, ad=kid).encrypt(dek) */
  wrappedDek:      string
}

export interface EnvelopeHeader {
  recipients: RecipientEntry[]
  /** hex — 12-byte GCM nonce */
  nonce:   string
  created: string  // ISO 8601
  /**
   * The envelope's algorithm line. Optional when serialising, where the
   * encapsulated keys decide it: 1568 bytes gives 'ml-kem-1024+aes-256-gcm',
   * 1088 gives 'ml-kem-768+aes-256-gcm' and 1665 gives
   * 'ml-kem-1024-p384+aes-256-gcm'. Always present on a parsed header.
   */
  algorithm?: VaultAlgorithm
}

export interface ParsedEnvelope {
  header:     EnvelopeHeader
  ciphertext: Buffer
}

/**
 * Serialise an envelope header to the canonical KXCO-VAULT text format. Throws
 * KxcoVaultError if a passed `algorithm` disagrees with the encapsulated keys,
 * if the recipients mix key types, or if an encapsulated key is not 1568, 1088
 * or 1665 bytes.
 */
export function serializeHeader(header: EnvelopeHeader): string

/** Parse a complete `.kxco` file buffer into header + binary ciphertext. */
export function parseEnvelope(buf: Buffer | Uint8Array): ParsedEnvelope

/** Parse only the text header of a `.kxco` file. */
export function parseHeaderText(text: string): EnvelopeHeader

// ── Cryptographic operations ──────────────────────────────────────────────────

/** Generate a random 32-byte data encryption key. */
export function generateDek(): Buffer

/** Generate a random 12-byte AES-GCM nonce. */
export function generateNonce(): Buffer

/** Compute the 16-hex-char key identifier from a public key. */
export function computeKid(pubkeyBytes: Uint8Array | Buffer): string

/** Wrap a DEK for a recipient using their KEM shared secret + kid as AD. */
export function wrapDek(
  ss:  Uint8Array | Buffer,
  kid: string,
  dek: Uint8Array | Buffer,
): Buffer

/** Unwrap a DEK given the KEM shared secret and kid. */
export function unwrapDek(
  ss:         Uint8Array | Buffer,
  kid:        string,
  wrappedDek: Uint8Array | Buffer,
): Buffer

/** Encrypt plaintext with AES-256-GCM. Returns ciphertext + 16-byte auth tag. */
export function encryptPayload(
  dek:       Uint8Array | Buffer,
  nonce:     Uint8Array | Buffer,
  ad:        string,
  plaintext: Uint8Array | Buffer,
): Buffer

/** Decrypt an AES-256-GCM payload. Throws on authentication failure. */
export function decryptPayload(
  dek:     Uint8Array | Buffer,
  nonce:   Uint8Array | Buffer,
  ad:      string,
  payload: Uint8Array | Buffer,
): Buffer

// ── Utility ───────────────────────────────────────────────────────────────────

/**
 * Resolve a recipient argument to raw public key bytes.
 * Accepts a `kxco1…` or `kxcoh1…` bech32m string, or `@/path/to/keypair.kxco`.
 */
export function resolveRecipient(str: string): Uint8Array

/**
 * Read a `.kxco` identity file and return its public and secret key bytes. A
 * hybrid secret key is the 32-byte seed; its public key is derived from it
 * again and a mismatch throws.
 */
export function readIdentity(path: string): { publicKey: Uint8Array; secretKey: Uint8Array; algorithm: VaultKem }

export class KxcoVaultError extends Error {
  name: 'KxcoVaultError'
}
