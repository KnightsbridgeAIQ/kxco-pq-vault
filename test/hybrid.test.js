// The MLKEM1024-P384 hybrid key type (2.1.0): ML-KEM-1024 and P-384 together,
// through the combiner of draft-irtf-cfrg-concrete-hybrid-kems-04, opt in with
// keygen --algorithm ml-kem-1024-p384. Every check that passes here has a
// control beside it that must fail.
//
// The combiner itself is tested where it lives, in kxco-post-quantum's
// test/hybrid-mlkem1024-p384.test.js: the draft's 10 Appendix B.3 vectors, and
// that neither the ML-KEM-1024 secret nor the P-384 secret alone is the shared
// secret. This file tests what the vault builds on it.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { bech32m } from '@scure/base'
import { deriveSeed } from 'kxco-post-quantum'
import { keygen } from '../src/commands/keygen.js'
import { encrypt } from '../src/commands/encrypt.js'
import { decrypt } from '../src/commands/decrypt.js'
import { inspect } from '../src/commands/inspect.js'
import { recipient } from '../src/commands/recipient.js'
import { serializeHeader, parseEnvelope, parseHeaderText } from '../src/envelope.js'
import { encodePublicKey, decodePublicKey } from '../src/bech32.js'
import { readIdentity } from '../src/util.js'
import { computeKid } from '../src/crypto.js'
import { KxcoVaultError } from '../src/errors.js'

const HYBRID = 'ml-kem-1024-p384'
const SUITE = 'ml-kem-1024-p384+aes-256-gcm'
const V201_BIN = fileURLToPath(new URL('../node_modules/kxco-pq-vault-201/bin/kxco-vault.js', import.meta.url))
const fixture201 = (kem) =>
  JSON.parse(readFileSync(new URL(`./fixtures/vault-2.0.1-${kem}.json`, import.meta.url), 'utf-8'))

// stderr is collected too, so keygen's --master notice stays out of the test log.
function capture(fn) {
  const out = []
  const err = []
  const o = process.stdout.write.bind(process.stdout)
  const e = process.stderr.write.bind(process.stderr)
  process.stdout.write = (c) => { out.push(String(c)); return true }
  process.stderr.write = (c) => { err.push(String(c)); return true }
  return Promise.resolve(fn()).finally(() => { process.stdout.write = o; process.stderr.write = e })
    .then((rc) => ({ rc, out: out.join(''), err: err.join('') }))
}

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'kxco-vault-hybrid-'))
  return Promise.resolve(fn(dir)).finally(() => rmSync(dir, { recursive: true, force: true }))
}

async function makeKeypair(dir, name, extra = []) {
  const path = join(dir, name)
  await capture(() => keygen([`--out=${path}`, ...extra]))
  const content = readFileSync(path, 'utf-8')
  return { path, content, recipient: content.match(/^public: (kxcoh?1\S+)$/m)[1] }
}

async function seal(dir, recipients, text = 'held for years') {
  const plain = join(dir, 'plain.txt')
  const sealed = join(dir, 'plain.txt.kxco')
  writeFileSync(plain, text, 'utf-8')
  await capture(() => encrypt([plain, ...recipients.map((r) => `--recipient=${r}`), `--out=${sealed}`]))
  return sealed
}

async function open(dir, sealed, identity) {
  const out = join(dir, `opened-${Math.random().toString(16).slice(2)}.txt`)
  const { rc } = await capture(() => decrypt([sealed, `--identity=${identity}`, `--out=${out}`]))
  assert.equal(rc, 0)
  return readFileSync(out, 'utf-8')
}

// Run the released 2.0.1 CLI and return what it printed on failure.
function run201(args) {
  try {
    execFileSync(process.execPath, [V201_BIN, ...args], { encoding: 'utf-8', stdio: 'pipe' })
    return { ok: true, stderr: '' }
  } catch (e) {
    return { ok: false, stderr: String(e.stderr) }
  }
}

// ── keys ─────────────────────────────────────────────────────────────────────

test('keygen --algorithm ml-kem-1024-p384 writes a hybrid identity with a kxcoh recipient and a 32-byte seed', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  assert.ok(id.content.includes(`\nalgorithm: ${HYBRID}\n`))
  assert.ok(id.recipient.startsWith('kxcoh1'))
  const { publicKey, secretKey, algorithm } = readIdentity(id.path)
  assert.equal(algorithm, HYBRID)
  assert.equal(publicKey.length, 1665)
  assert.equal(secretKey.length, 32)
  // Two random keys are two different keys.
  const other = await makeKeypair(dir, 'h2.kxco', [`--algorithm=${HYBRID}`])
  assert.notEqual(other.recipient, id.recipient)
}))

test('ML-KEM-1024 stays the default: keygen with no --algorithm makes a kxco1 ML-KEM-1024 key', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'd.kxco')
  assert.ok(id.recipient.startsWith('kxco1'))
  assert.equal(readIdentity(id.path).algorithm, 'ml-kem-1024')
}))

test('keygen --master: the hybrid is deterministic, under its own derivation string', () => withDir(async (dir) => {
  const master = 'ab'.repeat(32)
  const label = 'files-2026'
  const flags = [`--master=${master}`, `--label=${label}`]
  const a = await makeKeypair(dir, 'a.kxco', [...flags, `--algorithm=${HYBRID}`])
  const b = await makeKeypair(dir, 'b.kxco', [...flags, `--algorithm=${HYBRID}`])
  assert.equal(a.content.match(/^secret: .*$/m)[0], b.content.match(/^secret: .*$/m)[0])
  assert.equal(a.recipient, b.recipient)
  const seed = readIdentity(a.path).secretKey
  const m = Buffer.from(master, 'hex')
  // Pinned, so a later version derives the same key from the same inputs.
  assert.deepEqual(Buffer.from(seed), Buffer.from(deriveSeed(m, `kxco-vault/master/${HYBRID}/v1/${label}`, 32)))
  // Not the seed the label alone would give, which is the first 32 bytes of the
  // ML-KEM-1024 seed for the same master and label.
  assert.notDeepEqual(Buffer.from(seed), Buffer.from(deriveSeed(m, label, 32)))
  assert.notDeepEqual(Buffer.from(seed), Buffer.from(deriveSeed(m, label, 64)).subarray(0, 32))
  // A different label gives a different hybrid key.
  const c = await makeKeypair(dir, 'c.kxco', [`--master=${master}`, '--label=other', `--algorithm=${HYBRID}`])
  assert.notEqual(c.recipient, a.recipient)
}))

test('keygen --master: ML-KEM keys still derive under the label itself, as before 2.1.0', () => withDir(async (dir) => {
  for (const kem of ['ml-kem-1024', 'ml-kem-768']) {
    const { master, label, identity } = fixture201(kem).derived
    const again = await makeKeypair(dir, `${kem}.kxco`, [`--master=${master}`, `--label=${label}`, `--algorithm=${kem}`])
    assert.equal(again.recipient, identity.match(/^public: (kxco1\S+)$/m)[1], kem)
    assert.equal(again.content.match(/^secret: .*$/m)[0], identity.match(/^secret: .*$/m)[0], kem)
  }
}))

// ── round trips ──────────────────────────────────────────────────────────────

test('encrypt + decrypt: a hybrid recipient round-trips, and the header names the hybrid', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const sealed = await seal(dir, [id.recipient])
  const { header } = parseEnvelope(readFileSync(sealed))
  assert.equal(header.algorithm, SUITE)
  assert.equal(header.recipients.length, 1)
  assert.equal(header.recipients[0].encapsulatedKey.length, 1665 * 2)
  assert.equal(header.recipients[0].kid, computeKid(readIdentity(id.path).publicKey))
  assert.equal(await open(dir, sealed, id.path), 'held for years')
  const { out } = await capture(() => inspect([sealed]))
  assert.match(out, /algorithm: {2}ml-kem-1024-p384\+aes-256-gcm/)
}))

test('multi-recipient hybrid: each recipient opens the same envelope, by string or by @identity', () => withDir(async (dir) => {
  const alice = await makeKeypair(dir, 'alice.kxco', [`--algorithm=${HYBRID}`])
  const bob = await makeKeypair(dir, 'bob.kxco', [`--algorithm=${HYBRID}`])
  const sealed = await seal(dir, [alice.recipient, `@${bob.path}`], 'for both')
  assert.equal(parseEnvelope(readFileSync(sealed)).header.recipients.length, 2)
  assert.equal(await open(dir, sealed, alice.path), 'for both')
  assert.equal(await open(dir, sealed, bob.path), 'for both')
  // Control: someone not on the envelope cannot open it.
  const carol = await makeKeypair(dir, 'carol.kxco', [`--algorithm=${HYBRID}`])
  await assert.rejects(() => open(dir, sealed, carol.path), /recipient kid not in envelope/)
}))

test('every key type still round-trips, single and multi-recipient', () => withDir(async (dir) => {
  for (const kem of ['ml-kem-1024', 'ml-kem-768', HYBRID]) {
    const a = await makeKeypair(dir, `${kem}-a.kxco`, [`--algorithm=${kem}`])
    const b = await makeKeypair(dir, `${kem}-b.kxco`, [`--algorithm=${kem}`])
    const one = await seal(dir, [a.recipient], `one ${kem}`)
    assert.equal(await open(dir, one, a.path), `one ${kem}`)
    const two = await seal(dir, [a.recipient, b.recipient], `two ${kem}`)
    assert.equal(await open(dir, two, a.path), `two ${kem}`)
    assert.equal(await open(dir, two, b.path), `two ${kem}`)
  }
}))

test('recipient: prints the kxcoh string of a hybrid identity, and it decodes to the same key', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const { out } = await capture(() => recipient([id.path]))
  assert.equal(out.trim(), id.recipient)
  assert.deepEqual(Buffer.from(decodePublicKey(out.trim())), Buffer.from(readIdentity(id.path).publicKey))
}))

// ── mixing ───────────────────────────────────────────────────────────────────

test('encrypt: hybrid and ML-KEM recipients in one envelope are refused, naming the ML-KEM ones and the two choices', () => withDir(async (dir) => {
  const h = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const p = await makeKeypair(dir, 'p.kxco', ['--algorithm=ml-kem-1024'])
  const q = await makeKeypair(dir, 'q.kxco', ['--algorithm=ml-kem-768'])
  const kidP = computeKid(readIdentity(p.path).publicKey)
  const kidQ = computeKid(readIdentity(q.path).publicKey)
  const plain = join(dir, 'x.txt')
  writeFileSync(plain, 'x', 'utf-8')
  const out = join(dir, 'x.txt.kxco')
  await assert.rejects(
    () => encrypt([plain, `--recipient=${h.recipient}`, `--recipient=${p.recipient}`, `--recipient=${q.recipient}`, `--out=${out}`]),
    (err) => err instanceof KxcoVaultError &&
      err.message.includes(`recipient 2 (kid ${kidP}, ml-kem-1024)`) &&
      err.message.includes(`recipient 3 (kid ${kidQ}, ml-kem-768)`) &&
      !err.message.includes(computeKid(readIdentity(h.path).publicKey)) &&
      err.message.includes('keygen --algorithm ml-kem-1024-p384') &&
      err.message.includes('encrypt separately'),
  )
  // Nothing was written.
  assert.throws(() => readFileSync(out))
}))

test('serializeHeader: hybrid encapsulated keys give the hybrid line; mixed with ML-KEM ones they are refused', () => {
  const blocks = (...sizes) => sizes.map((bytes, i) => ({
    kid: String(i).padStart(16, '0'), encapsulatedKey: 'ab'.repeat(bytes), wrappedDek: 'cd'.repeat(48),
  }))
  const base = { nonce: 'ee'.repeat(12), created: '2026-12-07T00:00:00Z' }
  const text = serializeHeader({ ...base, recipients: blocks(1665, 1665) })
  assert.ok(text.includes(`\nalgorithm: ${SUITE}\n`))
  assert.equal(parseHeaderText(text).algorithm, SUITE)
  assert.throws(() => serializeHeader({ ...base, recipients: blocks(1665, 1568) }),
    /recipients mix ML-KEM-1024 and MLKEM1024-P384 encapsulated keys/)
  assert.throws(() => serializeHeader({ ...base, recipients: blocks(1665), algorithm: 'ml-kem-1024+aes-256-gcm' }),
    /disagrees with the encapsulated keys/)
})

// ── tampering ────────────────────────────────────────────────────────────────

test('an edited algorithm line on a hybrid envelope is refused', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const sealed = await seal(dir, [id.recipient])
  const bytes = readFileSync(sealed)
  const relabelled = Buffer.from(bytes.toString('latin1').replace(`algorithm: ${SUITE}`, 'algorithm: ml-kem-1024+aes-256-gcm'), 'latin1')
  assert.notDeepEqual(relabelled, bytes)
  writeFileSync(sealed, relabelled)
  await assert.rejects(() => open(dir, sealed, id.path), (err) => err instanceof KxcoVaultError)
}))

test('a recipient string with its prefix changed fails its checksum, in both directions', () => withDir(async (dir) => {
  const h = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const p = await makeKeypair(dir, 'p.kxco', ['--algorithm=ml-kem-1024'])
  assert.throws(() => decodePublicKey('kxco1' + h.recipient.slice('kxcoh1'.length)), /invalid recipient string/)
  assert.throws(() => decodePublicKey('kxcoh1' + p.recipient.slice('kxco1'.length)), /invalid recipient string/)
  // Control: the unchanged strings decode.
  assert.equal(decodePublicKey(h.recipient).length, 1665)
  assert.equal(decodePublicKey(p.recipient).length, 1568)
}))

test('a well-formed string under the wrong prefix for its key is refused, and an unknown prefix is refused', () => withDir(async (dir) => {
  const h = readIdentity((await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])).path).publicKey
  const p = readIdentity((await makeKeypair(dir, 'p.kxco', ['--algorithm=ml-kem-1024'])).path).publicKey
  const as = (hrp, key) => bech32m.encode(hrp, bech32m.toWords(key), false)
  assert.throws(() => decodePublicKey(as('kxco', h)), /a "kxco" string cannot carry a 1665-byte key/)
  assert.throws(() => decodePublicKey(as('kxcoh', p)), /a "kxcoh" string cannot carry a 1568-byte key/)
  assert.throws(() => decodePublicKey(as('kxcz', p)), /invalid recipient prefix: expected "kxco" or "kxcoh", got "kxcz"/)
  // Control: encodePublicKey picks the right prefix for each.
  assert.ok(encodePublicKey(h).startsWith('kxcoh1'))
  assert.ok(encodePublicKey(p).startsWith('kxco1'))
}))

test('a changed encapsulated key fails authentication, in the ML-KEM half and in the P-384 half', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const sealed = await seal(dir, [id.recipient])
  const original = readFileSync(sealed).toString('latin1')
  const ek = parseEnvelope(readFileSync(sealed)).header.recipients[0].encapsulatedKey
  const flipAt = (hexIndex) => {
    const c = ek[hexIndex] === '0' ? '1' : '0'
    return ek.slice(0, hexIndex) + c + ek.slice(hexIndex + 1)
  }
  // Byte 0 is in the ML-KEM-1024 ciphertext; byte 1664 is the last byte of the P-384 point.
  for (const [where, hexIndex] of [['ML-KEM half', 0], ['P-384 half', 1664 * 2 + 1]]) {
    writeFileSync(sealed, Buffer.from(original.replace(ek, flipAt(hexIndex)), 'latin1'))
    await assert.rejects(() => open(dir, sealed, id.path),
      (err) => err instanceof KxcoVaultError && /^authentication failed/.test(err.message), where)
  }
  // Control: the unchanged envelope opens.
  writeFileSync(sealed, Buffer.from(original, 'latin1'))
  assert.equal(await open(dir, sealed, id.path), 'held for years')
}))

test('readIdentity: a hybrid seed that does not give its public key is refused', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const secret = id.content.match(/^secret: ([0-9a-f]+)$/m)[1]
  const changed = (secret[0] === '0' ? '1' : '0') + secret.slice(1)
  writeFileSync(id.path, id.content.replace(`secret: ${secret}`, `secret: ${changed}`), 'utf-8')
  assert.throws(() => readIdentity(id.path), /identity secret key is damaged: .*seed does not give its public key/)
  // Control: the unchanged file reads.
  writeFileSync(id.path, id.content, 'utf-8')
  assert.equal(readIdentity(id.path).algorithm, HYBRID)
}))

test('readIdentity: a hybrid file with a wrong algorithm line, or a wrong secret length, is refused; no algorithm line is read by its key', () => withDir(async (dir) => {
  const id = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  writeFileSync(id.path, id.content.replace(`algorithm: ${HYBRID}`, 'algorithm: ml-kem-1024'), 'utf-8')
  assert.throws(() => readIdentity(id.path), /says ml-kem-1024 but its public key is ml-kem-1024-p384/)
  const secret = id.content.match(/^secret: ([0-9a-f]+)$/m)[1]
  writeFileSync(id.path, id.content.replace(`secret: ${secret}`, `secret: ${secret}00`), 'utf-8')
  assert.throws(() => readIdentity(id.path), /expected 32 bytes, got 33/)
  writeFileSync(id.path, id.content.replace(`algorithm: ${HYBRID}\n`, ''), 'utf-8')
  assert.equal(readIdentity(id.path).algorithm, HYBRID)
}))

// ── older versions ───────────────────────────────────────────────────────────

test('the released 2.0.1 refuses a hybrid recipient string, and a hybrid envelope, with clear errors', () => withDir(async (dir) => {
  assert.equal(execFileSync(process.execPath, [V201_BIN, '--version'], { encoding: 'utf-8' }), 'kxco-pq-vault 2.0.1\n')
  const h = await makeKeypair(dir, 'h.kxco', [`--algorithm=${HYBRID}`])
  const plain = join(dir, 'p.txt')
  writeFileSync(plain, 'x', 'utf-8')
  const byString = run201(['encrypt', plain, '--recipient', h.recipient, '--out', join(dir, 'p.txt.kxco')])
  assert.equal(byString.ok, false)
  assert.match(byString.stderr, /invalid recipient prefix: expected "kxco", got "kxcoh"/)

  // A hybrid envelope, offered to 2.0.1 with an identity 2.0.1 can read.
  const sealed = await seal(dir, [h.recipient])
  const pureId = join(dir, 'pure201.kxco')
  writeFileSync(pureId, fixture201('ml-kem-1024').identity, 'utf-8')
  const byEnvelope = run201(['decrypt', sealed, '--identity', pureId, '--out', join(dir, 'o')])
  assert.equal(byEnvelope.ok, false)
  assert.match(byEnvelope.stderr, /unsupported algorithm: ml-kem-1024-p384\+aes-256-gcm/)
}))

test('2.1.0 names a newer version when it meets an algorithm it does not know', () => {
  const text = `KXCO-VAULT/1.0\nalgorithm: ml-kem-2048+aes-256-gcm\nrecipients: 1\n`
  assert.throws(() => parseHeaderText(text),
    /unsupported algorithm: ml-kem-2048\+aes-256-gcm \(a newer kxco-pq-vault may be needed to open it\)/)
})

test('an envelope 2.0.1 sealed opens under this version; one changed byte in it does not', () => withDir(async (dir) => {
  for (const kem of ['ml-kem-1024', 'ml-kem-768']) {
    const f = fixture201(kem)
    assert.equal(f.madeBy, 'kxco-pq-vault@2.0.1')
    const identity = join(dir, `${kem}.kxco`)
    const sealed = join(dir, `${kem}.bin.kxco`)
    writeFileSync(identity, f.identity, 'utf-8')
    const bytes = Buffer.from(f.envelopeBase64, 'base64')
    writeFileSync(sealed, bytes)
    const out = join(dir, `${kem}.bin`)
    const { rc } = await capture(() => decrypt([sealed, `--identity=${identity}`, `--out=${out}`]))
    assert.equal(rc, 0)
    assert.deepEqual(readFileSync(out), Buffer.from(f.plaintextBase64, 'base64'))
    // Control: the last payload byte changed.
    const changed = Buffer.from(bytes)
    changed[changed.length - 1] ^= 1
    writeFileSync(sealed, changed)
    await assert.rejects(() => capture(() => decrypt([sealed, `--identity=${identity}`, `--out=${out}`])),
      (err) => err instanceof KxcoVaultError && /authentication failed/.test(err.message), kem)
  }
}))
