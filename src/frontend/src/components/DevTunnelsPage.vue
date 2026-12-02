<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Hide, View } from '@element-plus/icons-vue'
import { api, canExportCertificate } from '../api'
import { downloadCertificate, projectDraft, stateLabel, type TunnelProject } from '../composables/devTunnelState'
import { useDevTunnels } from '../composables/useDevTunnels'

const { status, readError, operationError, reading, busy, blocked, refresh, submit, visible } = useDevTunnels()
const filter = ref('')
const page = ref(1)
const filtered = computed(() => (status.value?.projects ?? []).filter(row =>
  `${row.name} ${row.domain} ${row.target}`.toLowerCase().includes(filter.value.toLowerCase())))
const rows = computed(() => filtered.value.slice((page.value - 1) * 10, page.value * 10))
watch(() => filtered.value.length, n => { page.value = Math.min(page.value, Math.max(1, Math.ceil(n / 10))) })
const dialog = ref<'server' | 'project' | null>(null)
const draft = ref(projectDraft())
const server = ref('')
const token = ref('')
const validation = ref('')
const revealedServer = ref('')
const revealBusy = ref(false)
const secureExport = canExportCertificate(window.isSecureContext, window.location)
const certificate = computed(() => {
  const value = status.value?.certExpiresAt
  if (!value) return '尚未生成'
  const until = Date.parse(value)
  return Number.isFinite(until) ? `${new Date(until).toLocaleString()} 到期` : '到期时间未知'
})
const serverDisplay = computed(() => {
  if (revealedServer.value) return revealedServer.value
  if (status.value?.server) return status.value.server
  return status.value?.serverSet ? '••••••••' : '未配置'
})
const configured = computed(() => !!status.value?.serverSet && status.value.tokenSet)
const available = (row: TunnelProject) => !!status.value?.targets.includes(row.target)
const canProbe = (row: TunnelProject) => !!(row.id && status.value?.runnerAvailable && status.value.isolated && available(row))
const isClosed = (row: TunnelProject) => ['closed', 'expired'].includes(row.state)
const canOpen = (row: TunnelProject) => canProbe(row) && !!status.value?.enabled && configured.value &&
  Date.parse(status.value.certExpiresAt) > Date.now() && !!row.domain && isClosed(row)
const canClose = (row: TunnelProject) => !!status.value?.runnerAvailable && !isClosed(row) && row.state !== 'closing'
const canChangeServer = computed(() => !!status.value && !status.value.enabled &&
  (status.value.runnerAvailable ? status.value.projects.every(isClosed) : status.value.projects.length === 0))
function expires(row: TunnelProject) {
  return Number.isFinite(row.expiresAt) && row.expiresAt > 0 ? new Date(row.expiresAt * 1000).toLocaleString() : '—'
}
function edit(row?: TunnelProject, copy = false) {
  draft.value = projectDraft(row, copy)
  validation.value = ''; operationError.value = ''; dialog.value = 'project'
}
function settings() {
  server.value = revealedServer.value || ''
  token.value = ''; validation.value = ''; operationError.value = ''; dialog.value = 'server'
}
function dismiss() { dialog.value = null; token.value = ''; validation.value = '' }
function hideServer() { revealedServer.value = '' }
onUnmounted(() => { dismiss(); hideServer() })
async function revealServer() {
  if (blocked.value || revealBusy.value || !status.value?.serverSet) return
  if (revealedServer.value) { hideServer(); return }
  try {
    const { value } = await ElMessageBox.prompt('输入管理员密码以查看服务器地址', '查看服务器地址', {
      inputType: 'password', confirmButtonText: '查看', cancelButtonText: '取消', inputPlaceholder: '管理员密码',
    })
    const password = value?.trim()
    if (!password) return
    revealBusy.value = true
    const result = await api.revealTunnelServer(password)
    if (visible() && result?.server) revealedServer.value = result.server
  } catch (err) {
    if (err === 'cancel' || err === 'close') return
    const message = err instanceof Error ? err.message : '查看失败'
    if (visible()) ElMessage.error(message)
  } finally { revealBusy.value = false }
}
async function save() {
  if (blocked.value) return
  let ok = false
  if (dialog.value === 'server') {
    ok = await submit('save-server', () => api.saveTunnelServer(server.value.trim(), token.value))
    if (ok) hideServer()
  } else if (dialog.value === 'project') {
    const input = { ...draft.value, name: draft.value.name.trim(), domain: draft.value.domain.trim(), target: draft.value.target.trim() }
    if (!input.name || !input.target || !Number.isInteger(input.durationMinutes) || input.durationMinutes < 1 || input.durationMinutes > 1440) {
      validation.value = '请填写名称、目标 IP:端口和 1–1440 分钟的时长。'; return
    }
    validation.value = ''
    ok = await submit('save-project', () => api.saveTunnelProject(input))
  }
  if (ok) { dismiss(); ElMessage.success('配置已保存') }
}
async function confirm(title: string, text: string) {
  try {
    await ElMessageBox.confirm(text, title, { type: 'warning', confirmButtonText: title, cancelButtonText: '取消' }); return true
  } catch { return false }
}
async function projectAction(row: TunnelProject, action: 'open' | 'close' | 'delete-project' | 'probe') {
  if (blocked.value) return
  if (action === 'open' && !await confirm('开启隧道', `将 ${row.domain} 转发至 ${row.target}，限时 ${row.durationMinutes} 分钟。`)) return
  if (action === 'delete-project' && !await confirm('删除项目', `确定删除“${row.name}”？此操作无法恢复。`)) return
  const current = status.value?.projects.find(item => item.id === row.id)
  if (!current || (action === 'probe' && (!canProbe(current) || row.target !== current.target)) ||
      (action === 'close' && !canClose(current)) || (action === 'delete-project' && !isClosed(current)) ||
      (action === 'open' && (!canOpen(current) || current.domain !== row.domain || current.target !== row.target || current.durationMinutes !== row.durationMinutes))) {
    operationError.value = '当前状态不允许此操作，请核对项目与目标。'; return
  }
  const ok = await submit(`${action}:${row.id}`, () => api.tunnelProjectAction(action, row.id))
  if (ok) ElMessage.success(action === 'probe' ? '目标 TCP 端口可达；未验证网站或公网入口' : action === 'delete-project' ? '项目已删除' : '隧道状态已更新')
}
async function serviceAction(action: 'enable' | 'disable' | 'cert-generate' | 'cert-export') {
  if (blocked.value) return
  if (action === 'enable' && !await confirm('启用隧道服务', '启用后仍需单独开启项目。')) return
  if (action === 'cert-generate' && !await confirm('生成证书', '这将生成一套新证书。如已有证书，远端需要同步更换。')) return
  if (action === 'cert-export' && (!secureExport || !await confirm('下载服务端证书', '文件含服务端私钥，请仅保存至受信任的位置。'))) return
  const ok = await submit(action, async () => {
    if (action === 'cert-export') {
      const bundle = await api.exportTunnelCertificate()
      if (visible()) downloadCertificate(bundle)
    } else return api.tunnelAction(action)
  })
  if (ok && visible()) ElMessage.success(action === 'cert-export' ? '已请求下载' : '请求已提交，请核对服务状态')
}
</script>

<template>
  <section>
    <header class="page-heading"><div><h1>开发隧道</h1><p>限时转发到允许的开发目标。项目可先保存，开启时才使用远端配置。</p></div>
      <el-button type="primary" :disabled="blocked" @click="edit()">新增项目</el-button>
    </header>
    <el-alert v-if="readError" type="warning" :closable="false" class="global-error" show-icon>
      <template #title>状态未确认：{{ readError }} <el-button link type="primary" :disabled="reading || !!busy" @click="refresh">刷新状态</el-button></template>
    </el-alert>
    <el-alert v-if="operationError && !dialog" :title="operationError" type="error" show-icon class="global-error" @close="operationError = ''" />
    <section v-loading="!status && reading" class="panel overview-section">
      <div class="section-heading"><h2>隧道服务</h2><div class="row-actions">
        <el-button link type="primary" :disabled="blocked || !canChangeServer" @click="settings">服务器设置</el-button>
        <el-button link type="primary" :disabled="blocked || !canChangeServer" @click="serviceAction('cert-generate')">生成证书</el-button>
        <el-tooltip :disabled="secureExport" content="需要受信任的 HTTPS 或本机页面"><span><el-button link type="primary" :disabled="blocked || !secureExport || !status?.certExpiresAt" @click="serviceAction('cert-export')">导出证书</el-button></span></el-tooltip>
        <el-button v-if="status?.enabled" type="danger" plain :disabled="blocked" @click="serviceAction('disable')">停用全部隧道</el-button>
        <el-button v-else :disabled="blocked || !configured || !status?.runnerAvailable || !status?.isolated" @click="serviceAction('enable')">启用服务</el-button>
      </div></div>
      <template v-if="status">
        <p class="server-line">服务{{ !status.runnerAvailable ? '状态未知' : status.enabled ? '已启用' : '未启用' }} · 服务器：
          <span class="server-value">{{ serverDisplay }}</span>
          <el-button v-if="status.serverSet" link type="primary" class="reveal-btn" :loading="revealBusy" :disabled="blocked" :aria-label="revealedServer ? '隐藏服务器地址' : '查看服务器地址'" @click="revealServer">
            <el-icon :size="16"><Hide v-if="revealedServer" /><View v-else /></el-icon>
          </el-button>
          · 令牌{{ status.tokenSet ? '已设置' : '未设置' }}
        </p>
        <p class="field-help">运行器{{ status.runnerAvailable ? '可用' : '不可用' }} · 网络隔离{{ !status.runnerAvailable ? '未知' : status.isolated ? '已就绪' : '未就绪' }} · {{ !status.runnerAvailable ? '目标列表未知' : status.targets.length ? `${status.targets.length} 个允许的目标` : '尚无允许的目标' }} · 证书：{{ certificate }}</p>
      </template>
      <p v-else class="muted">{{ reading ? '正在获取状态…' : '暂无有效状态' }}</p>
    </section>
    <div class="panel table-panel">
      <div class="table-toolbar tunnel-fields"><el-input v-model="filter" class="search-input" clearable placeholder="搜索名称、域名或目标" aria-label="搜索开发项目" @input="page = 1" /><span class="muted toolbar-count">{{ status ? `${filtered.length} 个项目` : '项目数未知' }}</span></div>
      <el-table :data="rows" row-key="id">
        <el-table-column prop="name" label="项目名称" sortable min-width="120" show-overflow-tooltip />
        <el-table-column label="域名 → 目标" min-width="190"><template #default="{ row }"><div class="endpoint">{{ row.domain || '域名未配置' }}</div><div class="endpoint muted">→ {{ row.target }}{{ !status?.runnerAvailable ? '（许可未知）' : available(row) ? '' : '（不在允许列表）' }}</div></template></el-table-column>
        <el-table-column label="状态" width="100"><template #default="{ row }"><el-tag :type="row.state === 'open' ? 'success' : 'info'" effect="plain">{{ stateLabel(row.state) }}</el-tag></template></el-table-column>
        <el-table-column label="时限 / 到期时间" min-width="150"><template #default="{ row }">{{ row.durationMinutes }} 分钟<div class="field-help">{{ expires(row) }}</div></template></el-table-column>
        <el-table-column label="操作" width="300" fixed="right"><template #default="{ row }"><div class="row-actions">
          <el-button v-if="!isClosed(row)" link type="danger" :loading="busy === `close:${row.id}`" :disabled="blocked || !canClose(row)" @click="projectAction(row, 'close')">{{ row.state === 'closing' ? '关闭中' : '关闭' }}</el-button>
          <el-button v-else link type="primary" :loading="busy === `open:${row.id}`" :disabled="blocked || !canOpen(row)" @click="projectAction(row, 'open')">开启</el-button>
          <el-button link type="primary" :loading="busy === `probe:${row.id}`" :disabled="blocked || !canProbe(row)" @click="projectAction(row, 'probe')">测 TCP</el-button>
          <el-button link type="primary" :disabled="blocked || !isClosed(row)" @click="edit(row)">编辑</el-button>
          <el-button link type="primary" :disabled="blocked" @click="edit(row, true)">复制</el-button>
          <el-button link type="danger" :disabled="blocked || !isClosed(row)" @click="projectAction(row, 'delete-project')">删除</el-button>
        </div></template></el-table-column>
        <template #empty><el-empty :description="!status ? '等待项目状态' : filter ? '没有符合条件的项目' : '暂无项目，保存后可测试目标'" :image-size="68" /></template>
      </el-table>
      <div class="pagination"><el-pagination v-model:current-page="page" :page-size="10" :total="filtered.length" layout="total, prev, pager, next" /></div>
    </div>
    <p class="field-help">仅测试运行器到目标端口的 TCP 连接；不检查网站健康或公网入口。关闭项目或停用全部隧道无需再次确认。</p>
    <el-dialog :model-value="!!dialog" :title="dialog === 'server' ? '隧道服务器设置' : draft.id ? '编辑项目' : '新增项目'" width="560px" :show-close="!busy" :close-on-click-modal="false" :close-on-press-escape="!busy" @update:model-value="!$event && dismiss()">
      <el-alert v-if="validation || operationError || readError" :title="validation || operationError || readError" type="error" :closable="false" show-icon />
      <el-form class="tunnel-fields" label-position="top" :disabled="!!busy" @submit.prevent="save">
        <template v-if="dialog === 'server'">
          <el-form-item label="服务器地址"><el-input v-model="server" :placeholder="status?.serverSet ? '留空保留当前地址' : 'IPv4:端口，例如 203.0.113.10:17001'" />
            <div class="field-help">换 VPS 时只改这里的 IP；主机策略用 <code>*:端口</code> 放行后不必再 SSH。</div>
          </el-form-item>
          <el-form-item label="访问令牌"><el-input v-model="token" type="password" autocomplete="new-password" :placeholder="status?.tokenSet ? '留空保留当前令牌' : '可稍后配置'" /></el-form-item>
        </template>
        <template v-else-if="dialog === 'project'">
          <el-form-item label="项目名称" required><el-input v-model="draft.name" /></el-form-item>
          <el-form-item label="域名"><el-input v-model="draft.domain" placeholder="可先留空，开启前需填写独立域名" /></el-form-item>
          <div class="form-grid host-port"><el-form-item label="目标 IP:端口" required><el-select v-model="draft.target" filterable allow-create default-first-option placeholder="选择目标或输入 IP:端口">
            <el-option v-for="target in status?.targets" :key="target" :label="target" :value="target" />
          </el-select></el-form-item><el-form-item label="开启时长（分钟）" required><el-input-number v-model="draft.durationMinutes" :min="1" :max="1440" :precision="0" controls-position="right" /></el-form-item></div>
          <p class="field-help">保存不会开启隧道。仅允许列表中的目标可以测试或开启。</p>
        </template>
      </el-form>
      <template #footer><el-button :disabled="!!busy" @click="dismiss">取消</el-button><el-button type="primary" :loading="!!busy" :disabled="blocked" @click="save">保存</el-button></template>
    </el-dialog>
  </section>
</template>

<style scoped>
.server-line { display: flex; flex-wrap: wrap; align-items: center; gap: 0 4px; }
.server-value { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.reveal-btn { margin: 0 2px; padding: 0 4px; min-height: 24px; vertical-align: middle; }
.tunnel-fields :deep(.el-input__wrapper), .tunnel-fields :deep(.el-select__wrapper) {
  --el-input-focus-border-color: var(--app-border);
  border: 1px solid var(--app-border);
  box-shadow: none !important;
  outline: none !important;
}
.tunnel-fields :deep(input:focus), .tunnel-fields :deep(.el-input-number:focus-within) { outline: none; box-shadow: none; }
.tunnel-fields :deep(.el-input__wrapper:focus-within), .tunnel-fields :deep(.el-select__wrapper:focus-within) { background: var(--app-nav-active); }
</style>
