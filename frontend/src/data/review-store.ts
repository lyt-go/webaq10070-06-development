/**
 * 版本复核专用本地数据层。
 *
 * 与工作台共用的 build-trace-desk:entries 刻意分开存放：
 * - review:vuln-basis  保存每条漏洞依据的「轮次」与受影响范围更正历史；
 * - review:patch-requests 保存从依赖版本复核页提交给补丁管理的办理申请。
 * 普通登记依赖的工作台不读取本模块，只有懒加载的版本复核页面才会加载这些资源。
 */
import { listRows } from './local-store'
import type { EntryRow } from './types'

const BASIS_STORAGE_KEY = 'build-trace-desk:review:vuln-basis'
const REQUEST_STORAGE_KEY = 'build-trace-desk:review:patch-requests'

export type RevisionHistoryEntry = {
  revision: number
  range: string
  reason: string
  editor: string
  changedAt: string
}

export type VulnBasis = {
  vulnId: number
  cve: string
  packageName: string
  revision: number
  history: RevisionHistoryEntry[]
}

export type PatchRequestStatus = '待核实' | '办理中' | '已证实受理' | '归属待核实'

export type PatchRequest = {
  id: number
  depId: number
  packageName: string
  targetVersion: string
  vulnId: number
  cve: string
  basisRevision: number
  basisRange: string
  evidence: string
  applicant: string
  note: string
  status: PatchRequestStatus
  createdAt: string
  decidedAt: string | null
  decisionNote: string
  /** 办理结论所依据的轮次；与漏洞当前轮次不一致时页面会提示「依据已更新」。 */
  decisionRevision: number | null
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function storageAvailable(): boolean {
  return typeof window !== 'undefined' && !!window.localStorage
}

function readJSON<T>(key: string, fallback: T): T {
  if (!storageAvailable()) return clone(fallback)
  const raw = window.localStorage.getItem(key)
  if (!raw) {
    window.localStorage.setItem(key, JSON.stringify(fallback))
    return clone(fallback)
  }
  try {
    return JSON.parse(raw) as T
  } catch {
    window.localStorage.setItem(key, JSON.stringify(fallback))
    return clone(fallback)
  }
}

function writeJSON(key: string, value: unknown): void {
  if (storageAvailable()) window.localStorage.setItem(key, JSON.stringify(value))
}

/** 依据以当前漏洞记录为第 1 轮播种；之后每更正一次受影响范围，轮次 +1。 */
function buildInitialBasis(): VulnBasis[] {
  return listRows('vuln')
    .filter((row) => row.status !== '已撤回')
    .map((row) => ({
      vulnId: Number(row.id),
      cve: String(row['漏洞编号'] ?? ''),
      packageName: String(row['受影响包'] ?? ''),
      revision: 1,
      history: [
        {
          revision: 1,
          range: String(row['受影响版本'] ?? ''),
          reason: '漏洞登记时录入的初始受影响范围',
          editor: String(row['经手编辑'] ?? ''),
          changedAt: String(row['登记日期'] ?? today()),
        },
      ],
    }))
}

let basisCache: VulnBasis[] | null = null
let requestCache: PatchRequest[] | null = null
let listenersBound = false
const basisListeners = new Set<() => void>()
const requestListeners = new Set<() => void>()

export function today(): string {
  const now = new Date()
  const month = String(now.getMonth() + 1).padStart(2, '0')
  const day = String(now.getDate()).padStart(2, '0')
  return `${now.getFullYear()}-${month}-${day}`
}

/**
 * 跨窗口同步：另一窗口更正受影响范围或办理申请后，本窗口重新读取，
 * 保证「先在窗口 A 开始办理、再在窗口 B 更正范围」的场景两边都能看到同一轮依据。
 */
function bindStorageListener(): void {
  if (listenersBound || !storageAvailable()) return
  listenersBound = true
  window.addEventListener('storage', (event) => {
    if (event.key === BASIS_STORAGE_KEY) {
      basisCache = null
      basisListeners.forEach((listener) => listener())
    }
    if (event.key === REQUEST_STORAGE_KEY) {
      requestCache = null
      requestListeners.forEach((listener) => listener())
    }
  })
}

export function onBasisChange(listener: () => void): () => void {
  bindStorageListener()
  basisListeners.add(listener)
  return () => basisListeners.delete(listener)
}

export function onRequestsChange(listener: () => void): () => void {
  bindStorageListener()
  requestListeners.add(listener)
  return () => requestListeners.delete(listener)
}

export function loadBasis(): VulnBasis[] {
  if (basisCache === null) {
    const stored = readJSON<VulnBasis[] | null>(BASIS_STORAGE_KEY, null)
    if (stored && Array.isArray(stored) && stored.length) {
      basisCache = stored
    } else {
      basisCache = buildInitialBasis()
      writeJSON(BASIS_STORAGE_KEY, basisCache)
    }
    // 登记新漏洞后补登第 1 轮依据，已存在的依据与轮次保持不动。
    const known = new Set(basisCache.map((item) => item.vulnId))
    const appended = buildInitialBasis().filter((item) => !known.has(item.vulnId))
    if (appended.length) {
      basisCache = [...basisCache, ...appended]
      writeJSON(BASIS_STORAGE_KEY, basisCache)
    }
  }
  return clone(basisCache)
}

export function basisForVuln(vulnId: number): VulnBasis | undefined {
  return loadBasis().find((item) => item.vulnId === vulnId)
}

function persistBasis(basis: VulnBasis[]): void {
  basisCache = clone(basis)
  writeJSON(BASIS_STORAGE_KEY, basisCache)
}

export type CorrectionInput = {
  vulnId: number
  newRange: string
  reason: string
  editor: string
}

/** 更正受影响范围：漏洞记录与依据轮次同步落盘，历史轮次全部保留可复核。 */
export function appendRevision(input: CorrectionInput): VulnBasis {
  const basis = loadBasis()
  const index = basis.findIndex((item) => item.vulnId === input.vulnId)
  if (index < 0) throw new Error('没有找到该漏洞的复核依据')
  const next: VulnBasis = {
    ...basis[index],
    revision: basis[index].revision + 1,
    history: [
      ...basis[index].history,
      {
        revision: basis[index].revision + 1,
        range: input.newRange.trim(),
        reason: input.reason.trim(),
        editor: input.editor.trim(),
        changedAt: today(),
      },
    ],
  }
  basis[index] = next
  persistBasis(basis)
  return clone(next)
}

export function loadRequests(): PatchRequest[] {
  if (requestCache === null) {
    requestCache = readJSON<PatchRequest[]>(REQUEST_STORAGE_KEY, [])
  }
  return clone(requestCache)
}

function persistRequests(requests: PatchRequest[]): void {
  requestCache = clone(requests)
  writeJSON(REQUEST_STORAGE_KEY, requestCache)
}

export type CreateRequestInput = {
  depId: number
  packageName: string
  targetVersion: string
  vulnId: number
  cve: string
  basisRevision: number
  basisRange: string
  evidence: string
  applicant: string
  note: string
}

export function createRequest(input: CreateRequestInput): PatchRequest {
  const requests = loadRequests()
  const id = Math.max(0, ...requests.map((item) => item.id)) + 1
  const request: PatchRequest = {
    id,
    depId: input.depId,
    packageName: input.packageName,
    targetVersion: input.targetVersion,
    vulnId: input.vulnId,
    cve: input.cve,
    basisRevision: input.basisRevision,
    basisRange: input.basisRange,
    evidence: input.evidence,
    applicant: input.applicant.trim(),
    note: input.note.trim(),
    status: '待核实',
    createdAt: today(),
    decidedAt: null,
    decisionNote: '',
    decisionRevision: null,
  }
  persistRequests([...requests, request])
  return clone(request)
}

export type DecisionInput = {
  requestId: number
  status: Extract<PatchRequestStatus, '办理中' | '已证实受理' | '归属待核实'>
  decisionNote: string
  decisionRevision: number
}

export function decideRequest(input: DecisionInput): PatchRequest {
  const requests = loadRequests()
  const index = requests.findIndex((item) => item.id === input.requestId)
  if (index < 0) throw new Error('没有找到该补丁申请')
  const next: PatchRequest = {
    ...requests[index],
    status: input.status,
    decidedAt: today(),
    decisionNote: input.decisionNote.trim(),
    decisionRevision: input.decisionRevision,
  }
  requests[index] = next
  persistRequests(requests)
  return clone(next)
}

/** 清空复核数据（测试/演示用），工作台的模块数据不受影响。 */
export function resetReviewData(): void {
  basisCache = null
  requestCache = []
  if (storageAvailable()) {
    window.localStorage.removeItem(BASIS_STORAGE_KEY)
    window.localStorage.setItem(REQUEST_STORAGE_KEY, JSON.stringify([]))
  }
}

/** 供版本复核页展示漏洞当前登记值（含可能在另一窗口被更正的范围）。 */
export function currentVulnRows(): EntryRow[] {
  return listRows('vuln')
}
