import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { api, errorMessage } from '../api'
import type { TunnelStatus } from './devTunnelState'

function isTunnelStatus(value: unknown): value is TunnelStatus {
  if (!value || typeof value !== 'object') return false
  const v = value as Partial<TunnelStatus>
  return typeof v.server === 'string' && typeof v.serverSet === 'boolean' && typeof v.certExpiresAt === 'string' &&
    [v.enabled, v.isolated, v.runnerAvailable, v.tokenSet].every(flag => typeof flag === 'boolean') &&
    Array.isArray(v.targets) && v.targets.every(t => typeof t === 'string') &&
    Array.isArray(v.projects) && v.projects.every(p => p && typeof p.id === 'string' && !!p.id &&
      [p.name, p.domain, p.target, p.state].every(t => typeof t === 'string') && Number.isInteger(p.durationMinutes) &&
      Number.isFinite(p.expiresAt))
}

/** 仅在该页面挂载且可见时读状态。写入不重试；写前的 GET 不可覆盖写后快照。 */
export function useDevTunnels() {
  const status = shallowRef<TunnelStatus>()
  const readError = ref('')
  const operationError = ref('')
  const fresh = ref(false)
  const reading = ref(false)
  const busy = ref('')
  const blocked = computed(() => !fresh.value || !!busy.value)
  let live = false
  let revision = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  const visible = () => live && document.visibilityState === 'visible'
  function stopTimer() { clearTimeout(timer); timer = undefined }
  function accept(value: unknown) {
    if (!isTunnelStatus(value)) throw new Error('隧道状态格式无效。')
    status.value = value
    readError.value = ''
    fresh.value = true
  }
  function schedule() { if (visible()) timer = setTimeout(() => { void refresh() }, 5000) }
  async function refresh(): Promise<void> {
    if (!visible() || busy.value || reading.value) return
    stopTimer()
    reading.value = true
    const current = ++revision
    try {
      const value = await api.devTunnels()
      if (current !== revision) return
      accept(value)
    } catch (error) {
      if (current === revision) { readError.value = errorMessage(error); fresh.value = false }
    } finally {
      if (current === revision) {
        reading.value = false
        schedule()
      }
    }
  }
  async function submit(key: string, send: () => Promise<TunnelStatus | void>): Promise<boolean> {
    if (blocked.value || !visible()) return false
    const current = ++revision
    stopTimer()
    reading.value = false
    fresh.value = false
    busy.value = key
    operationError.value = ''
    try {
      const result = await send()
      if (current === revision && visible() && key !== 'cert-export') accept(result)
      return live
    } catch (error) {
      if (live) operationError.value = `${errorMessage(error)} 请核对最新状态后再操作。`
      return false
    } finally {
      busy.value = ''
      if (fresh.value) schedule()
      else if (live) void refresh()
    }
  }
  function visibility() {
    ++revision
    reading.value = false
    fresh.value = false
    stopTimer()
    void refresh()
  }
  onMounted(() => { live = true; document.addEventListener('visibilitychange', visibility); void refresh() })
  onUnmounted(() => { live = false; ++revision; stopTimer(); document.removeEventListener('visibilitychange', visibility) })
  return { status, readError, operationError, reading, busy, blocked, refresh, submit, visible }
}
