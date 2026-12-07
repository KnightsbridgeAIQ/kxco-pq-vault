import { mlKem, mlKem1024, mlKem1024P384 } from 'kxco-post-quantum'
import { KxcoVaultError } from './errors.js'

// The two ML-KEM parameter sets a vault key can be, and what each one fixes.
// The key decides: a public key's length says which set it belongs to, and
// that set decides the envelope's algorithm line and the size of every field
// it writes. New keys default to ML-KEM-1024. Because the key, not the default,
// decides the set, an ML-KEM-768 identity or envelope made earlier reads
// exactly as it always did.
//
// ml-kem-1024-p384 is the hybrid, MLKEM1024-P384 from
// draft-irtf-cfrg-concrete-hybrid-kems-04: ML-KEM-1024 and P-384 together, so an
// envelope stays closed unless both are broken. It is opt in. Its recipient
// strings carry their own prefix, kxcoh, so the key type is read from the
// string and never guessed from a length, and its secret key is the 32-byte
// seed the public key is derived from. The algorithm line
// 'ml-kem-1024-p384+aes-256-gcm' means draft -04 for good: a change to the
// construction gets a new line.
export const KEMS = Object.freeze({
  'ml-kem-768': Object.freeze({
    module: mlKem,
    suite: 'ml-kem-768+aes-256-gcm',
    label: 'ML-KEM-768',
    hrp: 'kxco',
    publicKeyBytes: 1184,
    secretKeyBytes: 2400,
    ciphertextBytes: 1088,
    hybrid: false,
  }),
  'ml-kem-1024': Object.freeze({
    module: mlKem1024,
    suite: 'ml-kem-1024+aes-256-gcm',
    label: 'ML-KEM-1024',
    hrp: 'kxco',
    publicKeyBytes: 1568,
    secretKeyBytes: 3168,
    ciphertextBytes: 1568,
    hybrid: false,
  }),
  'ml-kem-1024-p384': Object.freeze({
    module: mlKem1024P384,
    suite: 'ml-kem-1024-p384+aes-256-gcm',
    label: 'MLKEM1024-P384',
    hrp: 'kxcoh',
    publicKeyBytes: 1665,
    secretKeyBytes: 32,
    ciphertextBytes: 1665,
    hybrid: true,
  }),
})

/** The bech32m prefixes a recipient string can carry. */
export const RECIPIENT_PREFIXES = Object.freeze([...new Set(Object.values(KEMS).map((k) => k.hrp))])

export const DEFAULT_KEM = 'ml-kem-1024'

/** The parameter set a public key of this length belongs to. */
export function kemForPublicKey(publicKey) {
  for (const [name, kem] of Object.entries(KEMS)) {
    if (publicKey.length === kem.publicKeyBytes) return name
  }
  throw new KxcoVaultError(
    `invalid recipient: expected ${KEMS['ml-kem-768'].publicKeyBytes} (ML-KEM-768), ` +
    `${KEMS['ml-kem-1024'].publicKeyBytes} (ML-KEM-1024) or ` +
    `${KEMS['ml-kem-1024-p384'].publicKeyBytes} (MLKEM1024-P384) bytes, got ${publicKey.length}`,
  )
}

/** The parameter set an envelope's algorithm line names. */
export function kemForSuite(suite) {
  for (const [name, kem] of Object.entries(KEMS)) {
    if (kem.suite === suite) return name
  }
  throw new KxcoVaultError(`unsupported algorithm: ${suite} (a newer kxco-pq-vault may be needed to open it)`)
}
