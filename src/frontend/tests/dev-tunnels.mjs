import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import { ref, shallowRef, computed } from 'vue'

// Dependency-injected modules only: no live host, credentials, Vite or env loading.
function load(path, deps = {}, transform = s => s) {
  const text = transform(readFileSync(new URL(path, import.meta.url), 'utf8'))
  const { outputText } = ts.transpileModule(text, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } })
  const exports = {}
  new Function('require', 'exports', outputText)(name => deps[name], exports)
  return exports
}
const apiModule = load('../src/api.ts')
const { api, setCsrfToken, canExportCertificate } = apiModule
const state = load('../src/composables/devTunnelState.ts', { '../api': apiModule })
const http = hostname => ({ hostname, protocol: 'http:' })
for (const hostname of ['localhost', '[::1]', '127.0.0.1', '127.24.0.2']) assert.equal(canExportCertificate(true, http(hostname)), true)
for (const hostname of ['localhost.example', '10.1.1.1', '127.0.0.256', '127.1.2.3.example']) assert.equal(canExportCertificate(true, http(hostname)), false)
assert.equal(canExportCertificate(false, http('localhost')), false)
assert.equal(canExportCertificate(true, { hostname: '', protocol: 'file:' }), false)
assert.equal(canExportCertificate(true, { hostname: 'admin.example', protocol: 'https:' }), true)
const row = { id: 'p1', name: 'Docs', domain: 'docs.example', target: '192.0.2.10:3000', durationMinutes: 30, state: 'open', expiresAt: 100 }
assert.deepEqual(state.projectDraft(row, true), { name: 'Docs 副本', domain: '', target: row.target, durationMinutes: 30 })
assert.deepEqual(Object.keys(state.projectDraft(row)).sort(), ['id', 'name', 'domain', 'target', 'durationMinutes'].sort())
assert.equal(state.stateLabel('__proto__'), '未知状态')
const snapshot = { enabled: false, server: '', serverSet: false, tokenSet: false, runnerAvailable: true, isolated: true, certExpiresAt: '', targets: [row.target], projects: [row] }
const calls = []
const bundle = { serverCert: 'mock-certificate', serverKey: 'mock-key', caCert: 'mock-ca' }
globalThis.window = { location: http('192.0.2.1'), isSecureContext: false, setTimeout, clearTimeout }
globalThis.fetch = async (path, options) => {
  calls.push({ path, ...options })
  const payload = path.endsWith('/cert-export') ? bundle : path.endsWith('/reveal-server') ? { server: '192.0.2.1:7000' } : snapshot
  return { ok: true, status: 200, text: async () => JSON.stringify(payload) }
}
await assert.rejects(api.exportTunnelCertificate(), /HTTPS/)
assert.equal(calls.length, 0)
window.location = http('localhost'); window.isSecureContext = true
setCsrfToken('mock-csrf')
assert.deepEqual(await api.devTunnels(), snapshot); assert.deepEqual(await api.saveTunnelServer(''), snapshot); assert.deepEqual(await api.saveTunnelServer('192.0.2.1:7000', 'mock-token'), snapshot)
assert.deepEqual(await api.revealTunnelServer('admin-pass'), { server: '192.0.2.1:7000' })
const draft = state.projectDraft(row); assert.deepEqual(await api.saveTunnelProject(draft), snapshot)
for (const action of ['open', 'close', 'probe', 'delete-project']) assert.deepEqual(await api.tunnelProjectAction(action, row.id), snapshot)
for (const action of ['enable', 'disable', 'cert-generate']) assert.deepEqual(await api.tunnelAction(action), snapshot)
assert.deepEqual(await api.exportTunnelCertificate(), bundle)
assert.equal(calls[0].method, 'GET')
const actions = ['save-server', 'save-server', 'reveal-server', 'save-project', 'open', 'close', 'probe', 'delete-project', 'enable', 'disable', 'cert-generate', 'cert-export']
const bodies = [{ server: '' }, { server: '192.0.2.1:7000', token: 'mock-token' }, { password: 'admin-pass' }, draft, ...Array(4).fill({ id: row.id }), {}, {}, {}, { confirm: true }]
calls.forEach((call, i) => {
  assert.equal(call.credentials, 'same-origin'); assert.equal(call.mode, 'same-origin'); assert.equal(call.redirect, 'error'); assert.equal(call.cache, 'no-store')
  assert.equal(call.path, '/api/dev-tunnels' + (i ? `/${actions[i - 1]}` : ''))
  if (i) { assert.equal(call.method, 'POST'); assert.equal(call.headers['X-CSRF-Token'], 'mock-csrf'); assert.deepEqual(JSON.parse(call.body), bodies[i - 1]) }
})
globalThis.fetch = async () => ({ ok: false, status: 422, text: async () => JSON.stringify({ error: 'mock-token mock-key' }) })
for (const operation of [api.exportTunnelCertificate, () => api.saveTunnelServer('', 'mock-token')]) {
  await assert.rejects(operation(), error => !error.message.includes('mock-') && error.message.includes('422'))
}
await assert.rejects(api.revealTunnelServer('mock-token'), error => !error.message.includes('mock-token'))
let clicked = 0, removed = 0, revoked = '', blob
const link = { click: () => clicked++, remove: () => removed++ }
globalThis.document = { createElement: () => link, body: { append() {} }, visibilityState: 'visible', addEventListener(_, fn) { this.listener = fn }, removeEventListener() { delete this.listener } }
URL.createObjectURL = value => { blob = value; return 'blob:mock' }; URL.revokeObjectURL = url => { revoked = url }
window.setTimeout = cb => cb()
state.downloadCertificate({ ...bundle, ignore: 'extra' })
assert.equal(clicked, 1); assert.equal(removed, 1); assert.equal(revoked, 'blob:mock'); assert.equal(link.download.endsWith('.json'), true)
assert.deepEqual(JSON.parse(await blob.text()), bundle)
assert.throws(() => state.downloadCertificate({}), /不完整/)

let mounted, unmounted, writes = 0
const pending = []
const mockApi = { devTunnels: () => new Promise((resolve, reject) => pending.push({ resolve, reject })) }
const lifecycle = { ref, shallowRef, computed, onMounted: cb => { mounted = cb }, onUnmounted: cb => { unmounted = cb } }
const { useDevTunnels } = load('../src/composables/useDevTunnels.ts', { vue: lifecycle, '../api': { api: mockApi, errorMessage: e => e.message } })
const model = useDevTunnels(); mounted()
const tick = async () => { await Promise.resolve(); await Promise.resolve() }
assert.equal(model.blocked.value, true)
pending.shift().resolve(snapshot); await tick(); assert.equal(model.blocked.value, false)
const slow = model.refresh(); assert.equal(pending.length, 1); await model.refresh(); assert.equal(pending.length, 1)
const uncertain = model.submit('save-project', async () => { writes++; throw new Error('lost response') })
await uncertain
assert.equal(model.blocked.value, true); assert.match(model.operationError.value, /核对最新状态/)
pending.shift().resolve({ ...snapshot, enabled: true }); await slow
assert.equal(model.status.value.enabled, false)
pending.shift().reject(new Error('disconnected')); await tick(); assert.equal(model.blocked.value, true)
await model.submit('save-project', async () => { writes++ }); assert.equal(writes, 1)
document.visibilityState = 'hidden'; document.listener(); await model.refresh(); assert.equal(pending.length, 0)
document.visibilityState = 'visible'; document.listener(); pending.shift().resolve(snapshot); await tick(); assert.equal(model.blocked.value, false)
const saved = { ...snapshot, projects: [{ ...row, state: 'closed' }] }
let finish
const write = model.submit('close:p1', () => new Promise(resolve => { finish = resolve }))
assert.equal(model.busy.value, 'close:p1'); assert.equal(model.blocked.value, true)
assert.equal(await model.submit('probe:p1', async () => { throw Error('must not send') }), false)
finish(saved); assert.equal(await write, true); assert.equal(model.status.value, saved)
assert.equal(model.blocked.value, false); assert.equal(pending.length, 0, 'successful POST directly adopts the confirmed snapshot')
assert.equal(await model.submit('probe:p1', async () => ({ ok: true })), false, 'probe is not an {ok} response')
assert.equal(model.blocked.value, true); pending.shift().resolve(snapshot); await tick()
const last = model.refresh(); unmounted(); pending.shift().resolve({ ...snapshot, enabled: true }); await last
assert.equal(model.status.value.enabled, false); assert.equal(document.listener, undefined)

// Exercise the actual dialog handlers without mounting a browser application.
const alerts = [], prompts = [], posts = [], cleanup = []
let fail = false, promptPassword = 'admin-pass'
const mock = {
  saveTunnelProject: async input => { posts.push(input); if (fail) throw Error('failed') },
  saveTunnelServer: async () => { if (fail) throw Error('failed') },
  revealTunnelServer: async password => { posts.push({ reveal: password }); return { server: '192.0.2.1:7000' } },
  tunnelProjectAction: async action => posts.push(action),
}
const localModel = { ...model, status: ref({ ...snapshot, serverSet: true }), blocked: ref(false), busy: ref(''), visible: () => true,
  submit: async (_, cb) => { try { await cb(); return true } catch { return false } } }
const handlers = load('../src/components/DevTunnelsPage.vue', {
  vue: { ref, computed, watch() {}, onUnmounted: fn => cleanup.push(fn) }, '../api': { api: mock, canExportCertificate },
  '../composables/devTunnelState': state, '../composables/useDevTunnels': { useDevTunnels: () => localModel },
  '@element-plus/icons-vue': { View: {}, Hide: {} },
  'element-plus': {
    ElMessage: { success() {}, error() {} },
    ElMessageBox: {
      confirm: async (...args) => alerts.push(args),
      prompt: async (...args) => { prompts.push(args); return { value: promptPassword } },
    },
  },
}, src => src.match(/<script setup lang="ts">([\s\S]+?)<\/script>/)[1] + '\nexport { settings, edit, draft, dialog, server, token, dismiss, save, projectAction, canOpen, canProbe, canClose, isClosed, serverDisplay, revealedServer, revealServer, hideServer }')
assert.equal(handlers.serverDisplay.value, '••••••••')
await handlers.revealServer(); assert.equal(prompts.length, 1); assert.equal(handlers.revealedServer.value, '192.0.2.1:7000')
assert.equal(handlers.serverDisplay.value, '192.0.2.1:7000'); assert.deepEqual(posts.at(-1), { reveal: 'admin-pass' })
await handlers.revealServer(); assert.equal(handlers.revealedServer.value, '')
handlers.edit(row, true); assert.equal(posts.filter(p => typeof p === 'object' && p.name).length, 0); await handlers.save(); assert.equal(posts.filter(p => typeof p === 'object' && p.name).length, 1)
assert.equal(posts.find(p => p?.name)?.domain, ''); assert.equal(posts.find(p => p?.name)?.id, undefined); assert.equal(handlers.dialog.value, null)
handlers.edit(row, true); handlers.draft.value.domain = 'copy.example'; fail = true; await handlers.save(); assert.equal(handlers.dialog.value, 'project'); assert.equal(handlers.draft.value.domain, 'copy.example')
fail = false; await handlers.save(); assert.equal(handlers.dialog.value, null); assert.equal(posts.at(-1).id, undefined); assert.equal(posts.includes('probe'), false)
handlers.settings(); handlers.token.value = 'fake'; handlers.server.value = '192.0.2.1:7000'; fail = true; await handlers.save()
assert.equal(handlers.server.value, '192.0.2.1:7000'); assert.equal(handlers.token.value, 'fake'); handlers.dismiss(); assert.equal(handlers.token.value, '')
await handlers.projectAction(row, 'close'); assert.equal(alerts.length, 0); assert.equal(posts.at(-1), 'close')
const closed = { ...row, state: 'closed', domain: '' }
localModel.status.value = { ...snapshot, serverSet: true, projects: [closed] }
assert.equal(handlers.canProbe(closed), true, 'no VPS, gate, domain or certificate required')
assert.equal(handlers.canOpen(closed), false); await handlers.projectAction(closed, 'probe'); assert.equal(posts.at(-1), 'probe')
assert.equal(handlers.canProbe(state.projectDraft(closed, true)), false, 'unsaved copy has no ID')
for (const missing of [{ isolated: false }, { runnerAvailable: false }, { targets: [] }]) {
  localModel.status.value = { ...snapshot, serverSet: true, ...missing, projects: [closed] }; const count = posts.length
  assert.equal(handlers.canProbe(closed), false); await handlers.projectAction(closed, 'probe'); assert.equal(posts.length, count)
}
localModel.status.value = { ...snapshot, enabled: true, server: '', serverSet: true, tokenSet: true, certExpiresAt: '2099-12-10T00:00:00Z' }
for (const [stateName, canOpen, canClose, editable] of [['closed', true, false, true], ['expired', true, false, true], ['opening', false, true, false], ['open', false, true, false], ['closing', false, false, false], ['unknown', false, true, false]]) {
  const project = { ...row, state: stateName }; assert.equal(handlers.canOpen(project), canOpen); assert.equal(handlers.canClose(project), canClose); assert.equal(handlers.isClosed(project), editable)
}
assert.equal(handlers.canOpen(closed), false, 'cannot open a copied project without its own domain')
cleanup.forEach(fn => fn()); assert.equal(handlers.revealedServer.value, '')
console.log('Dev tunnels: redacted server + password reveal, isolated TCP probe, confirmed POST snapshots, transition guards, secure export, copy and recovery passed')
