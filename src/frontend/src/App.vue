<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Connection, DataLine, Monitor, Coin } from '@element-plus/icons-vue'
import { api, errorMessage, setCsrfToken } from './api'
import type { PortsStatus } from './composables/portsState'
import { useTheme } from './composables/useTheme'
import { useDashboard } from './composables/useDashboard'
import LoginPanel from './components/LoginPanel.vue'
import PortsPanel from './components/PortsPanel.vue'
import MappingsPage from './components/MappingsPage.vue'
import ProxiesPage from './components/ProxiesPage.vue'
import OverviewPage from './components/OverviewPage.vue'
import OnlineUpdates from './components/OnlineUpdates.vue'
import DevTunnelsPage from './components/DevTunnelsPage.vue'
import RedisPage from './components/RedisPage.vue'

const { mode, warning } = useTheme()
const dashboard = useDashboard()
const { proxies, mappings, status, loading, error, updatedAt } = dashboard
const authenticated = ref(false)
const checking = ref(true)
const sessionError = ref('')
const loggingOut = ref(false)
type WorkspacePage = 'overview' | 'mappings' | 'proxies' | 'redis' | 'dev-tunnels'
const workspacePages = new Set<WorkspacePage>(['overview', 'mappings', 'proxies', 'redis', 'dev-tunnels'])
/** 从地址栏 hash 恢复当前页，刷新后停留在原页面。 */
function pageFromHash(): WorkspacePage {
  const raw = window.location.hash.replace(/^#\/?/, '')
  return workspacePages.has(raw as WorkspacePage) ? raw as WorkspacePage : 'overview'
}
const page = ref<WorkspacePage>(pageFromHash())
/** 切换工作区页面并写入 hash，便于刷新/分享保持当前位置。 */
function setPage(next: string): void {
  if (!workspacePages.has(next as WorkspacePage)) return
  page.value = next as WorkspacePage
  const hash = `#${page.value}`
  if (window.location.hash !== hash) window.location.hash = hash
}
const portStatus = ref<PortsStatus | null>(null)
const proxyRevision = ref(0)
const mappingRevision = ref(0)

/** 映射写入立即失效端口快照，并刷新现有运行状态。@returns 无。 */
function mappingsChanged(): void {
  mappingRevision.value += 1
  void dashboard.refresh()
}
const proxiesPage = ref<InstanceType<typeof ProxiesPage>>()

/** 代理写入后失效近期探测（包括密码变化）。@returns 无。 */
function proxiesChanged(): void {
  proxyRevision.value += 1
  void dashboard.refresh()
}

/** 登录成功后建立实时只读快照。
 * @returns 无返回值。
 */
function onAuthenticated(): void {
  authenticated.value = true
  sessionError.value = ''
  dashboard.start()
}

/** 恢复现有 cookie 会话，失败保留显式重试入口。
 * @returns 检查完成后的 Promise。
 */
async function checkSession(): Promise<void> {
  checking.value = true
  sessionError.value = ''
  try {
    const session = await api.session()
    if (session.authenticated && session.csrfToken) {
      setCsrfToken(session.csrfToken)
      onAuthenticated()
    }
  } catch (failure) { sessionError.value = errorMessage(failure) }
  finally { checking.value = false }
}

/** 会话过期时停止请求并清除敏感编辑状态。
 * @returns 无返回值。
 */
function expireSession(): void {
  if (!authenticated.value) return
  authenticated.value = false
  setCsrfToken('')
  dashboard.stop()
  ElMessageBox.close()
  ElMessage.warning('登录已过期，请重新登录。')
}

/** 确认后注销，避免意外丢弃未保存草稿。
 * @returns 注销完成后的 Promise。
 */
async function logout(): Promise<void> {
  if (loggingOut.value) return
  loggingOut.value = true
  try {
    try { await ElMessageBox.confirm('退出将清除未保存的编辑内容。', '退出登录', { confirmButtonText: '退出登录', cancelButtonText: '取消' }) }
    catch { return }
    await api.logout()
    authenticated.value = false
    setCsrfToken('')
    dashboard.stop()
  } catch (failure) { ElMessage.error(errorMessage(failure)) }
  finally { loggingOut.value = false }
}

/** 打开代理创建引导，切换页面不销毁其他页面草稿。
 * @returns 弹窗打开后的 Promise。
 */
async function createProxy(): Promise<void> {
  setPage('proxies')
  await nextTick()
  proxiesPage.value?.create()
}

function onHashChange(): void { page.value = pageFromHash() }

onMounted(() => {
  window.addEventListener('session-expired', expireSession)
  window.addEventListener('hashchange', onHashChange)
  if (!window.location.hash) history.replaceState(null, '', `#${page.value}`)
  void checkSession()
})
onUnmounted(() => {
  window.removeEventListener('session-expired', expireSession)
  window.removeEventListener('hashchange', onHashChange)
})
</script>

<template>
  <div class="console-root">
    <header class="topbar">
      <div class="brand"><el-icon :size="21"><Connection /></el-icon><span>端口转发<span class="brand-secondary">控制台</span></span></div>
      <div class="topbar-actions">
        <span v-if="authenticated" class="refresh-label">{{ updatedAt ? `更新于 ${updatedAt}` : '等待服务状态' }}</span>
        <OnlineUpdates v-if="authenticated" />
        <el-select v-model="mode" class="theme-select" aria-label="选择外观主题">
          <el-option label="浅色外观" value="light" /><el-option label="深色外观" value="dark" /><el-option label="跟随系统" value="system" />
        </el-select>
        <el-button v-if="authenticated" text :loading="loggingOut" @click="logout">退出登录</el-button>
      </div>
    </header>
    <el-alert v-if="warning" :title="warning" type="warning" :closable="false" />
    <main v-if="checking" class="session-loading" v-loading="true" aria-label="正在验证会话" />
    <main v-else-if="sessionError" class="login-shell"><section class="panel login-panel"><h1>暂时无法连接服务</h1><el-alert :title="sessionError" type="error" :closable="false" /><el-button type="primary" @click="checkSession">重试连接</el-button></section></main>
    <LoginPanel v-else-if="!authenticated" @authenticated="onAuthenticated" />
    <div v-else class="workspace">
      <aside class="sidebar" aria-label="主导航">
        <div class="nav-caption">工作空间</div>
        <el-menu :key="page" :default-active="page" @select="setPage">
          <el-menu-item index="overview"><el-icon><DataLine /></el-icon><span>运行概览</span></el-menu-item>
          <el-menu-item index="mappings"><el-icon><Connection /></el-icon><span>端口映射</span></el-menu-item>
          <el-menu-item index="proxies"><el-icon><Monitor /></el-icon><span>SOCKS5 代理</span></el-menu-item>
          <el-menu-item index="dev-tunnels"><el-icon><Connection /></el-icon><span>开发隧道</span></el-menu-item>
          <el-menu-item index="redis"><el-icon><Coin /></el-icon><span>Redis 状态</span></el-menu-item>
        </el-menu>
        <div class="sidebar-note">TCP 转发管理<br />配置按映射独立生效</div>
      </aside>
      <main class="main-content">
        <el-alert v-if="error && page !== 'dev-tunnels'" type="error" :closable="false" show-icon class="global-error">
          <template #title>{{ error }}</template><span>当前展示最近一次成功快照。</span><el-button link type="primary" :disabled="loading" @click="dashboard.refresh(true)">重新加载</el-button>
        </el-alert>
        <OverviewPage v-show="page === 'overview'" :status="status" :mappings="mappings" :proxy-count="proxies.length" :loading="loading" @navigate="setPage" />
        <PortsPanel v-show="page === 'mappings'" :active="page === 'mappings'" :revision="mappingRevision" @status="portStatus = $event" />
        <MappingsPage v-show="page === 'mappings'" :active="page === 'mappings'" :proxy-revision="proxyRevision" :port-status="portStatus" :mappings="mappings" :proxies="proxies" :loading="loading" @changed="mappingsChanged" @create-proxy="createProxy" />
        <ProxiesPage v-show="page === 'proxies'" ref="proxiesPage" :mappings="mappings" :proxies="proxies" :loading="loading" @changed="proxiesChanged" />
        <DevTunnelsPage v-if="page === 'dev-tunnels'" />
        <RedisPage v-show="page === 'redis'" :active="page === 'redis'" />
      </main>
    </div>
  </div>
</template>
