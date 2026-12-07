import { readFileSync, writeFileSync } from 'node:fs'
import { serializeHeader } from '../envelope.js'
import { generateDek, generateNonce, computeKid, wrapDek, encryptPayload } from '../crypto.js'
import { resolveRecipient } from '../util.js'
import { KxcoVaultError } from '../errors.js'
import { KEMS, kemForPublicKey } from '../kem.js'

const SEPARATOR = Buffer.from('--- BEGIN CIPHERTEXT ---\n', 'utf-8')

function parseArgs(args) {
  const recipients = []
  let inputFile = null
  let outPath = null
  let i = 0
  while (i < args.length) {
    const arg = args[i]
    if (arg === '--recipient') {
      if (!args[i + 1]) throw new KxcoVaultError('--recipient requires a value')
      recipients.push(args[i + 1])
      i += 2
    } else if (arg.startsWith('--recipient=')) {
      recipients.push(arg.slice('--recipient='.length))
      i++
    } else if (arg === '--out') {
      if (!args[i + 1]) throw new KxcoVaultError('--out requires a value')
      outPath = args[i + 1]
      i += 2
    } else if (arg.startsWith('--out=')) {
      outPath = arg.slice('--out='.length)
      i++
    } else if (!arg.startsWith('--')) {
      inputFile = arg
      i++
    } else {
      throw new KxcoVaultError(`unknown flag: ${arg}`)
    }
  }
  return { inputFile, recipients, outPath }
}

export async function encrypt(args) {
  if (args.includes('--help') || args.includes('-h')) {
    process.stdout.write(
      `usage: kxco-vault encrypt <file> --recipient <kxco1...|kxcoh1...|@keyfile> [--recipient ...] [--out <file.kxco>]\n`,
    )
    return 0
  }

  const { inputFile, recipients: recipientStrs, outPath } = parseArgs(args)

  if (!inputFile) throw new KxcoVaultError('encrypt: input file required')
  if (recipientStrs.length === 0) throw new KxcoVaultError('encrypt: at least one --recipient required')

  const outFile = outPath || `${inputFile}.kxco`

  let plaintext
  try {
    plaintext = readFileSync(inputFile)
  } catch (e) {
    throw new KxcoVaultError(`cannot read "${inputFile}": ${e.message}`)
  }

  const dek = generateDek()
  const nonce = generateNonce()
  const created = new Date().toISOString().replace(/\.\d+Z$/, 'Z')

  // Each recipient's key decides its parameter set, and an envelope carries
  // one algorithm line, so every recipient has to share a set.
  const recipientKeys = recipientStrs.map(resolveRecipient)
  const kemOf = recipientKeys.map(kemForPublicKey)
  const sets = new Set(kemOf)
  // A hybrid envelope with one ML-KEM-only recipient block in it can be opened
  // through that block, which voids the hybrid for every recipient. So the two
  // never share an envelope, and the error says which recipients are not hybrid.
  if (sets.has('ml-kem-1024-p384') && sets.size > 1) {
    const pure = kemOf
      .map((kem, i) => ({ kem, i }))
      .filter(({ kem }) => !KEMS[kem].hybrid)
      .map(({ kem, i }) => `recipient ${i + 1} (kid ${computeKid(recipientKeys[i])}, ${kem})`)
    throw new KxcoVaultError(
      'encrypt: an MLKEM1024-P384 hybrid envelope cannot include recipients without a hybrid key, ' +
      `because any one of them could open it without the hybrid: ${pure.join('; ')}. ` +
      'Either give each of them a hybrid key (kxco-vault keygen --algorithm ml-kem-1024-p384), ' +
      'or encrypt separately for them',
    )
  }
  if (sets.size > 1) {
    throw new KxcoVaultError(
      'encrypt: recipients mix ML-KEM-768 and ML-KEM-1024 keys; an envelope uses one ' +
      'parameter set, so encrypt separately for each',
    )
  }
  const [algorithm] = sets
  const kem = KEMS[algorithm]

  const recipientBlocks = recipientKeys.map((pubkeyBytes) => {
    const kid = computeKid(pubkeyBytes)
    const { ciphertext: mlKemCt, sharedSecret: ss } = kem.module.encapsulate(pubkeyBytes)
    const wrappedDek = wrapDek(Buffer.from(ss), kid, dek)
    return {
      kid,
      encapsulatedKey: Buffer.from(mlKemCt).toString('hex'),
      wrappedDek: wrappedDek.toString('hex'),
    }
  })

  const headerText = serializeHeader({
    recipients: recipientBlocks, nonce: nonce.toString('hex'), created, algorithm: kem.suite,
  })
  const canonicalHeader = Buffer.from(headerText, 'utf-8')
  const payload = encryptPayload(dek, nonce, canonicalHeader, plaintext)

  writeFileSync(outFile, Buffer.concat([canonicalHeader, SEPARATOR, payload]))

  process.stdout.write(`encrypted: ${outFile}\n`)
  process.stdout.write(`recipients: ${recipientBlocks.length}\n`)
  return 0
}
