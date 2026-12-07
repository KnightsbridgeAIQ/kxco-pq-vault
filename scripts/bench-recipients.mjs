// Per-recipient cost of each key type: one encapsulation when sealing, one
// decapsulation when opening. The payload's AES-256-GCM cost is the same for
// every key type and is left out.
//
//   node scripts/bench-recipients.mjs [iterations]
//
// The backend line says where each key type ran: ML-KEM on the OpenSSL backend
// where the runtime provides it, the MLKEM1024-P384 hybrid in JavaScript always.

import { isNative } from 'kxco-post-quantum'
import { KEMS } from '../src/kem.js'

const N = Number(process.argv[2] ?? 200)
const NATIVE_NAME = { 'ml-kem-768': 'ML-KEM-768', 'ml-kem-1024': 'ML-KEM-1024', 'ml-kem-1024-p384': 'MLKEM1024-P384' }

function time(fn) {
  for (let i = 0; i < 20; i++) fn()
  const start = process.hrtime.bigint()
  for (let i = 0; i < N; i++) fn()
  return Number(process.hrtime.bigint() - start) / 1e6 / N
}

console.log(`node ${process.version}, ${N} iterations, milliseconds per recipient`)
for (const [name, kem] of Object.entries(KEMS)) {
  const { publicKey, secretKey } = kem.module.keypairFromMaster(new Uint8Array(32).fill(7), `bench-${name}`)
  const { ciphertext } = kem.module.encapsulate(publicKey)
  const seal = time(() => kem.module.encapsulate(publicKey))
  const open = time(() => kem.module.decapsulate(ciphertext, secretKey))
  const backend = isNative(NATIVE_NAME[name]) ? 'openssl' : 'javascript'
  console.log(`${name.padEnd(17)} seal ${seal.toFixed(2).padStart(6)}  open ${open.toFixed(2).padStart(6)}  backend ${backend}`)
}
