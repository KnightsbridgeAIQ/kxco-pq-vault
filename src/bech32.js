import { bech32m } from '@scure/base'
import { KxcoVaultError } from './errors.js'
import { KEMS, RECIPIENT_PREFIXES, kemForPublicKey } from './kem.js'

// The two ML-KEM sets share the prefix kxco, and the decoded length says which
// one a key is: 1184 bytes for ML-KEM-768, 1568 for ML-KEM-1024. The hybrid,
// MLKEM1024-P384, has its own prefix, kxcoh, and a decoded key must agree with
// the prefix it came under. The prefix is inside the bech32m checksum, so a
// string with its prefix changed fails the checksum.
const LIMIT = false      // disable default 90-char cap

export function encodePublicKey(pubkeyBytes) {
  const words = bech32m.toWords(pubkeyBytes)
  return bech32m.encode(KEMS[kemForPublicKey(pubkeyBytes)].hrp, words, LIMIT)
}

export function decodePublicKey(str) {
  let decoded
  try {
    decoded = bech32m.decode(str, LIMIT)
  } catch (e) {
    throw new KxcoVaultError(`invalid recipient string: ${e.message}`)
  }
  if (!RECIPIENT_PREFIXES.includes(decoded.prefix)) {
    throw new KxcoVaultError(
      `invalid recipient prefix: expected ${RECIPIENT_PREFIXES.map((p) => `"${p}"`).join(' or ')}, got "${decoded.prefix}"`,
    )
  }
  // A string can carry a valid checksum and still not turn back into bytes,
  // when its padding bits are wrong.
  let bytes
  try {
    bytes = Buffer.from(bech32m.fromWords(decoded.words))
  } catch (e) {
    throw new KxcoVaultError(`invalid recipient string: ${e.message}`)
  }
  const kem = kemForPublicKey(bytes)
  if (KEMS[kem].hrp !== decoded.prefix) {
    throw new KxcoVaultError(
      `invalid recipient: a "${decoded.prefix}" string cannot carry a ${bytes.length}-byte key`,
    )
  }
  return bytes
}
