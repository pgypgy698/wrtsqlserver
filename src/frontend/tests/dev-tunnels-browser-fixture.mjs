// Manual browser fixture: run directly, not part of npm test. No dev-server proxy or real backend.
import { createServer } from 'node:http'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'vite'
import vue from '@vitejs/plugin-vue'

const root = fileURLToPath(new URL('../', import.meta.url))
const tmp = await mkdtemp(join(tmpdir(), 'dev-tunnels-ui-'))
const outDir = join(tmp, 'dist')
const target = '192.0.2.40:3000'
const base = { target, durationMinutes: 30, expiresAt: 0 }
const projects = ['open', 'closing', 'unknown'].map((state, i) => ({ ...base, id: `fixture-${i}`, name: `Fixture ${state}`, domain: `${state}.example.invalid`, state }))
const snapshot = () => ({ server: '', serverSet: false, tokenSet: false, enabled: false, runnerAvailable: true, isolated: true, targets: [target], projects, certExpiresAt: '' })
const fakeSession = 'synthetic-session-only'
let server, closing, timeout
async function stop() {
  if (closing) return closing
  closing = (async () => {
    clearTimeout(timeout)
    if (server?.listening) {
      const closed = new Promise(resolve => server.close(resolve)); server.closeAllConnections(); await closed
    }
    await rm(tmp, { recursive: true, force: true }); console.log('Fixture stopped; temporary output removed.')
  })()
  return closing
}
try {
  const compiled = await build({ root, configFile: false, envFile: false, envDir: false, publicDir: false,
    cacheDir: join(tmp, 'cache'), plugins: [vue()], mode: 'production', build: { outDir, emptyOutDir: true },
  })
  const assets = new Map()
  for (const item of (Array.isArray(compiled) ? compiled : [compiled]).flatMap(output => output.output)) {
    assets.set(`/${item.fileName}`, await readFile(join(outDir, item.fileName)))
  }
  if (!assets.has('/index.html')) throw Error('No compiled application entry')
  server = createServer(async (req, res) => {
    const origin = `http://127.0.0.1:${server.address().port}`
    res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
    const reply = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)) }
    if (req.headers.host !== origin.slice(7) || (req.headers.origin && req.headers.origin !== origin)) return reply(403, {})
    if (req.method === 'GET') {
      const data = new Map([['/api/session', { authenticated: true, csrfToken: fakeSession }], ['/api/proxies', []], ['/api/mappings', []], ['/api/status', { version: 'Synthetic UI fixture', uptimeSeconds: 60, runningMappings: 0, activeConnections: 0 }], ['/api/dev-tunnels', snapshot()]])
      if (data.has(req.url)) return reply(200, data.get(req.url))
      const path = req.url === '/' ? '/index.html' : req.url
      if (!assets.has(path)) return reply(404, {})
      const mime = path.endsWith('.html') ? 'text/html' : path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'image/svg+xml'
      res.writeHead(200, { 'Content-Type': `${mime}; charset=utf-8` }); return res.end(assets.get(path))
    }
    if (req.method !== 'POST' || req.headers['x-csrf-token'] !== fakeSession || req.headers.origin !== origin) return reply(403, {})
    try {
      let body = ''; for await (const chunk of req) { body += chunk; if (body.length > 4096) return reply(413, {}) }
      const input = JSON.parse(body)
      if (req.url === '/api/dev-tunnels/save-project' && !input.id && input.target === target && typeof input.name === 'string') {
        projects.push({ ...base, id: `fixture-${projects.length}`, name: input.name, domain: input.domain, durationMinutes: input.durationMinutes, state: 'closed' })
      } else if (req.url === '/api/dev-tunnels/close') {
        const project = projects.find(p => p.id === input.id); if (!project) return reply(404, {})
        await new Promise(resolve => setTimeout(resolve, 650)); project.state = 'closed'
      } else return reply(404, {})
      reply(200, snapshot())
    } catch { reply(400, {}) }
  })
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve) })
  console.log(`SYNTHETIC_FIXTURE http://127.0.0.1:${server.address().port}/`)
  process.once('SIGTERM', stop); process.once('SIGINT', stop)
  timeout = setTimeout(stop, 5 * 60 * 1000)
} catch (error) { await stop(); throw error }
