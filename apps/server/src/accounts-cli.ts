import { randomBytes } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  ACCOUNT_PASSWORD_LENGTH_ERROR,
  PAIRING_STORAGE_KEY_BYTES,
  hashAccountPassword,
} from './accounts.js'

const USAGE = `Usage:
  node dist/accounts-cli.js hash-password
  node dist/accounts-cli.js generate-pairing-key

Commands:
  hash-password          Read a password interactively without echo and print its scrypt hash.
  generate-pairing-key   Print a new 32-byte canonical base64url pairing storage key.

Passwords are never accepted on the command line.`

class CliError extends Error {
  constructor(message: string, readonly exitCode = 1) {
    super(message)
  }
}

function readHiddenLine(promptText: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const input = process.stdin
    if (!input.isTTY || typeof input.setRawMode !== 'function') {
      reject(new CliError('Interactive password input requires a terminal.'))
      return
    }
    let value = ''
    let settled = false
    let escapeState = 0
    const cleanup = () => {
      input.removeListener('data', onData)
      if (typeof input.setRawMode === 'function') input.setRawMode(false)
      input.pause()
    }
    const finish = (result: string) => {
      if (settled) return
      settled = true
      cleanup()
      process.stderr.write('\n')
      resolve(result)
    }
    const fail = (message: string, exitCode = 1) => {
      if (settled) return
      settled = true
      cleanup()
      process.stderr.write('\n')
      reject(new CliError(message, exitCode))
    }
    const onData = (chunk: string) => {
      for (const character of chunk) {
        if (settled) return
        if (escapeState === 1) {
          if (character === '[' || character === 'O') escapeState = 2
          else escapeState = 0
          continue
        }
        if (escapeState === 2) {
          if (character >= '@' && character <= '~') escapeState = 0
          continue
        }
        if (character === '\u001b') {
          escapeState = 1
          continue
        }
        if (character === '\u0003') {
          fail('Interrupted.', 130)
          return
        }
        if (character === '\u0004') {
          if (value === '') fail('Aborted.')
          else finish(value)
          return
        }
        if (character === '\r' || character === '\n') {
          finish(value)
          return
        }
        if (character === '\u007f' || character === '\b') {
          const characters = Array.from(value)
          characters.pop()
          value = characters.join('')
          continue
        }
        if (character === '\u0015') {
          value = ''
          continue
        }
        if (character < ' ' || character === '\u007f') continue
        value += character
      }
    }
    input.setEncoding('utf8')
    input.setRawMode(true)
    input.on('data', onData)
    process.stderr.write(promptText)
    input.resume()
  })
}

async function readPipedInput(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  }
  return Buffer.concat(chunks).toString('utf8')
}

function parsePipedPassword(input: string): string {
  const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input
  const rawLines = text.split('\n')
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop()
  const lines = rawLines.map(line => (line.endsWith('\r') ? line.slice(0, -1) : line))
  if (lines.length === 0) throw new CliError('No password provided on standard input.')
  if (lines.length > 2) {
    throw new CliError('Expected one password on standard input, optionally repeated once for confirmation.')
  }
  if (lines.length === 2 && lines[0] !== lines[1]) throw new CliError('Passwords do not match.')
  return lines[0] as string
}

async function hashPasswordCommand(args: string[]): Promise<void> {
  if (args.length > 0) {
    throw new CliError(
      'hash-password does not accept arguments. Passwords are read interactively and are never accepted on the command line.',
    )
  }
  let password: string
  if (process.stdin.isTTY) {
    password = await readHiddenLine('Password: ')
    const confirmation = await readHiddenLine('Confirm password: ')
    if (password !== confirmation) throw new CliError('Passwords do not match.')
  } else {
    password = parsePipedPassword(await readPipedInput())
  }
  let passwordHash: string
  try {
    passwordHash = await hashAccountPassword(password)
  } catch (error) {
    if (error instanceof Error && error.message === ACCOUNT_PASSWORD_LENGTH_ERROR) {
      throw new CliError(error.message)
    }
    throw new CliError('Unable to generate password hash.')
  }
  process.stdout.write(`${passwordHash}\n`)
}

function generatePairingKeyCommand(args: string[]): void {
  if (args.length > 0) throw new CliError('generate-pairing-key does not accept arguments.')
  process.stdout.write(`${randomBytes(PAIRING_STORAGE_KEY_BYTES).toString('base64url')}\n`)
}

export async function main(args: string[] = process.argv.slice(2)): Promise<number> {
  const [command, ...rest] = args
  try {
    if (command === undefined) {
      process.stderr.write(`${USAGE}\n`)
      return 1
    }
    if (command === '--help' || command === '-h' || command === 'help') {
      if (rest.length > 0) throw new CliError('Unexpected help argument.')
      process.stdout.write(`${USAGE}\n`)
      return 0
    }
    if (command === 'hash-password') {
      await hashPasswordCommand(rest)
      return 0
    }
    if (command === 'generate-pairing-key' || command === 'pairing-key') {
      generatePairingKeyCommand(rest)
      return 0
    }
    throw new CliError('Unknown command. Use --help for usage.')
  } catch (error) {
    if (error instanceof CliError) {
      process.stderr.write(`${error.message}\n`)
      return error.exitCode
    }
    process.stderr.write('Unexpected failure.\n')
    return 1
  }
}

function isDirectInvocation(): boolean {
  const entry = process.argv[1]
  if (entry === undefined) return false
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return pathToFileURL(entry).href === import.meta.url
  }
}

if (isDirectInvocation()) {
  void main().then(code => {
    process.exitCode = code
  })
}
