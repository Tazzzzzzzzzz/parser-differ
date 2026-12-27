// Runs Node JWT libraries over the test cases. Protocol: see runners/README.md.
import { readFileSync } from 'node:fs'
import { createDecoder, createVerifier } from 'fast-jwt'
import { decodeJwt, jwtVerify } from 'jose'
import jsonwebtoken from 'jsonwebtoken'
import { jwtDecode } from 'jwt-decode'

const { secret, alg, cases } = JSON.parse(readFileSync(0, 'utf8'))
const keyBytes = new TextEncoder().encode(secret)
const fastVerify = createVerifier({ key: secret, algorithms: [alg] })

const version = (name) =>
  JSON.parse(readFileSync(new URL(`./node_modules/${name}/package.json`, import.meta.url))).version

const parsers = [
  ['jsonwebtoken', 'verify', (t) => jsonwebtoken.verify(t, secret, { algorithms: [alg] })],
  ['jose', 'verify', async (t) => (await jwtVerify(t, keyBytes, { algorithms: [alg] })).payload],
  ['fast-jwt', 'verify', fastVerify],
  // jsonwebtoken.decode returns null instead of throwing when it can't read the token.
  ['jsonwebtoken', 'decode', (t) => {
    const claims = jsonwebtoken.decode(t)
    if (claims === null) throw new Error('decode returned null')
    return claims
  }],
  ['jose', 'decode', decodeJwt],
  ['fast-jwt', 'decode', createDecoder()],
  ['jwt-decode', 'decode', (t) => jwtDecode(t)]
]

const out = []
for (const [parser, mode, parse] of parsers) {
  const results = {}
  for (const { id, token } of cases) {
    try {
      results[id] = { ok: true, claims: JSON.stringify(await parse(token)) }
    } catch (e) {
      results[id] = { ok: false, error: `${e?.name}: ${e?.message}`.slice(0, 200) }
    }
  }
  out.push({ parser, mode, lang: 'node', version: version(parser), results })
}
process.stdout.write(JSON.stringify(out))
