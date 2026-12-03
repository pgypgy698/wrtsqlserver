import { canExportCertificate } from '../api'

export interface TunnelDraft {
  id?: string
  name: string
  domain: string
  target: string
  durationMinutes: number
}
export interface TunnelProject extends TunnelDraft {
  id: string
  state: string
  expiresAt: number
}
export interface TunnelStatus {
  server: string
  serverSet: boolean
  tokenSet: boolean
  enabled: boolean
  runnerAvailable: boolean
  isolated: boolean
  targets: string[]
  projects: TunnelProject[]
  certExpiresAt: string
}
export interface TunnelBundle { serverCert: string; serverKey: string; caCert: string }

export function projectDraft(row?: TunnelProject, copy = false): TunnelDraft {
  if (!row) return { name: '', domain: '', target: '', durationMinutes: 30 }
  // Domain from status is display-redacted; never put it back into the save form.
  return { ...(copy ? {} : { id: row.id }), name: copy ? `${row.name} 副本` : row.name,
    domain: '', target: row.target, durationMinutes: row.durationMinutes }
}

export function stateLabel(state: string): string {
  switch (state) {
    case 'closed': return '已关闭'
    case 'open': return '已开启'
    case 'opening': return '开启中'
    case 'closing': return '关闭中'
    case 'expired': return '已到期'
    case 'error': return '异常'
    default: return '未知状态'
  }
}

/** 私钥仅进入用户明确请求的下载，不进入界面、存储或响应式状态。 */
export function downloadCertificate(bundle: TunnelBundle): void {
  if (!canExportCertificate(window.isSecureContext, window.location)) throw new Error('请在受信任的 HTTPS 或本机页面导出。')
  if (!bundle || ![bundle.serverCert, bundle.serverKey, bundle.caCert].every(value => typeof value === 'string' && value.length)) {
    throw new Error('证书材料不完整，未下载。')
  }
  const { serverCert, serverKey, caCert } = bundle
  const url = URL.createObjectURL(new Blob([JSON.stringify({ serverCert, serverKey, caCert }, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  try {
    link.href = url
    link.download = 'dev-tunnel-server-certificate.json'
    document.body.append(link)
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }
}
