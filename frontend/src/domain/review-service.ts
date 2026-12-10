/**
 * 版本复核领域服务：把依赖安装版本、漏洞受影响范围、依据轮次与补丁申请串起来。
 * 本模块只被懒加载的版本复核页面引用，工作台不直接加载。
 */
import { listRows, saveRows } from '@/data/local-store'
import {
  appendRevision,
  basisForVuln,
  createRequest,
  currentVulnRows,
  decideRequest,
  loadBasis,
  loadRequests,
  type PatchRequest,
  type VulnBasis,
} from '@/data/review-store'
import type { EntryRow } from '@/data/types'
import { versionInRange, validateRangeExpression, type RangeCheck } from './version-range'

export type VulnEvidence = {
  vuln: EntryRow
  basis: VulnBasis
  check: RangeCheck
  /** 当前登记的受影响版本与依据最新一轮是否一致（另一窗口更正后会出现短暂不一致提示）。 */
  rangeStale: boolean
  openRequests: PatchRequest[]
}

export type DepReview = {
  dep: EntryRow | undefined
  packageName: string
  installVersion: string
  siblingDeps: EntryRow[]
  matchingEvidences: VulnEvidence[]
  nonMatchingEvidences: VulnEvidence[]
  requests: PatchRequest[]
}

export function getDep(depId: number): EntryRow | undefined {
  return listRows('dep').find((row) => Number(row.id) === depId)
}

export function samePackageDeps(packageName: string): EntryRow[] {
  return listRows('dep').filter((row) => String(row['包名'] ?? '') === packageName)
}

function buildEvidence(vuln: EntryRow, basis: VulnBasis, installVersion: string, requests: PatchRequest[]): VulnEvidence {
  const latestRange = basis.history[basis.history.length - 1]?.range ?? ''
  const check = versionInRange(installVersion, latestRange)
  return {
    vuln,
    basis,
    check,
    rangeStale: String(vuln['受影响版本'] ?? '') !== latestRange,
    openRequests: requests.filter((request) => request.vulnId === Number(vuln.id)),
  }
}

/** 组装某个依赖安装版本的完整复核视图；同名包的其他版本单独列出，绝不合并。 */
export function buildDepReview(depId: number): DepReview {
  const dep = getDep(depId)
  const packageName = String(dep?.['包名'] ?? '')
  const installVersion = String(dep?.['安装版本'] ?? '')
  const requests = loadRequests()
  const vulnRows = currentVulnRows().filter(
    (row) => String(row['受影响包'] ?? '') === packageName && row.status !== '已撤回',
  )
  const evidences = vulnRows.map((vuln) => {
    const basis = basisForVuln(Number(vuln.id))
    const fallbackBasis: VulnBasis = basis ?? {
      vulnId: Number(vuln.id),
      cve: String(vuln['漏洞编号'] ?? ''),
      packageName,
      revision: 1,
      history: [
        {
          revision: 1,
          range: String(vuln['受影响版本'] ?? ''),
          reason: '漏洞登记时录入的初始受影响范围',
          editor: String(vuln['经手编辑'] ?? ''),
          changedAt: String(vuln['登记日期'] ?? ''),
        },
      ],
    }
    return buildEvidence(vuln, fallbackBasis, installVersion, requests)
  })
  return {
    dep,
    packageName,
    installVersion,
    siblingDeps: samePackageDeps(packageName).filter((row) => Number(row.id) !== depId),
    matchingEvidences: evidences.filter((item) => item.check.ok),
    nonMatchingEvidences: evidences.filter((item) => !item.check.ok),
    requests: requests.filter(
      (request) => request.depId === depId || request.packageName === packageName,
    ),
  }
}

/** 交给补丁管理的证据文本：包名、目标版本、漏洞、范围、判定理由与依据轮次缺一不可。 */
export function buildEvidenceText(evidence: VulnEvidence, dep: EntryRow): string {
  const latest = evidence.basis.history[evidence.basis.history.length - 1]
  return [
    `依赖记录：#${dep.id} ${String(dep['包名'] ?? '')}@${String(dep['安装版本'] ?? '')}（稿件 ${String(dep['稿件标识'] ?? '—')}）`,
    `漏洞编号：${String(evidence.vuln['漏洞编号'] ?? '')}（${String(evidence.vuln['严重等级'] ?? '')}，记录状态：${String(evidence.vuln.status ?? '')}）`,
    `受影响范围：${latest?.range ?? ''}（依据第 ${evidence.basis.revision} 轮，最近更正：${latest?.changedAt ?? '—'} / ${latest?.editor ?? '—'}）`,
    `版本判定：${evidence.check.ok ? '命中受影响范围' : '未命中或无法确认'}；${evidence.check.reason}`,
    `登记来源：${String(evidence.vuln['稿件标识'] ?? '—')}，登记日期 ${String(evidence.vuln['登记日期'] ?? '—')}`,
  ].join('\n')
}

export type CreatePatchRequestInput = {
  depId: number
  vulnId: number
  applicant: string
  note: string
}

export function submitPatchRequest(input: CreatePatchRequestInput): {
  ok: boolean
  message: string
  request?: PatchRequest
} {
  const dep = getDep(input.depId)
  if (!dep) return { ok: false, message: '没有找到所选依赖记录' }
  const vuln = currentVulnRows().find((row) => Number(row.id) === input.vulnId)
  if (!vuln) return { ok: false, message: '没有找到所选漏洞记录' }
  if (String(vuln['受影响包'] ?? '') !== String(dep['包名'] ?? '')) {
    return { ok: false, message: '漏洞受影响包与依赖包名不一致，不能提交申请' }
  }
  const basis = basisForVuln(input.vulnId)
  if (!basis) return { ok: false, message: '该漏洞尚未建立复核依据轮次' }
  const latestRange = basis.history[basis.history.length - 1]?.range ?? ''
  const check = versionInRange(String(dep['安装版本'] ?? ''), latestRange)
  if (!check.ok) {
    return { ok: false, message: `当前安装版本未命中受影响范围，不能作为可办补丁事项提交：${check.reason}` }
  }
  const duplicate = loadRequests().some(
    (request) =>
      request.depId === input.depId &&
      request.vulnId === input.vulnId &&
      request.basisRevision === basis.revision &&
      request.status !== '归属待核实',
  )
  if (duplicate) {
    return { ok: false, message: '该依赖版本针对本轮依据已提交过补丁申请，请勿重复办理' }
  }
  const evidence = buildEvidence(vuln, basis, String(dep['安装版本'] ?? ''), loadRequests())
  const request = createRequest({
    depId: input.depId,
    packageName: String(dep['包名'] ?? ''),
    targetVersion: String(dep['安装版本'] ?? ''),
    vulnId: input.vulnId,
    cve: String(vuln['漏洞编号'] ?? ''),
    basisRevision: basis.revision,
    basisRange: latestRange,
    evidence: buildEvidenceText(evidence, dep),
    applicant: input.applicant.trim() || String(dep['经手编辑'] ?? '审查员'),
    note: input.note,
  })
  return { ok: true, message: `补丁申请 #${request.id} 已提交补丁管理，依据第 ${basis.revision} 轮`, request }
}

export type CorrectRangeInput = {
  vulnId: number
  newRange: string
  reason: string
  editor: string
}

/** 更正漏洞受影响范围：先校验表达式，再同步漏洞记录与依据轮次。 */
export function correctVulnRange(input: CorrectRangeInput): {
  ok: boolean
  message: string
  revision?: number
} {
  const errors = validateRangeExpression(input.newRange)
  if (errors.length) return { ok: false, message: errors.join('；') }
  if (!input.reason.trim()) return { ok: false, message: '更正受影响范围必须填写更正原因，保留可复核轨迹' }
  const vulnRows = currentVulnRows()
  const index = vulnRows.findIndex((row) => Number(row.id) === input.vulnId)
  if (index < 0) return { ok: false, message: '没有找到该漏洞记录' }
  const basis = appendRevision({
    vulnId: input.vulnId,
    newRange: input.newRange,
    reason: input.reason,
    editor: input.editor || String(vulnRows[index]['经手编辑'] ?? '审查员'),
  })
  const nextRows = [...vulnRows]
  nextRows[index] = { ...nextRows[index], 受影响版本: input.newRange.trim() }
  saveRows('vuln', nextRows)
  return { ok: true, message: `受影响范围已更正为第 ${basis.revision} 轮依据`, revision: basis.revision }
}

export type ReviewDecisionInput = {
  requestId: number
  action: '开始办理' | '证实受理' | '标记归属待核实'
  decisionNote: string
}

/**
 * 补丁管理办理：只受理能被当前依据证实的目标版本；
 * 范围无法确认归属的申请保持可复核，不删除、不合并。
 */
export function reviewPatchRequest(input: ReviewDecisionInput): {
  ok: boolean
  message: string
  request?: PatchRequest
} {
  const requests = loadRequests()
  const request = requests.find((item) => item.id === input.requestId)
  if (!request) return { ok: false, message: '没有找到该补丁申请' }
  const basis = basisForVuln(request.vulnId)
  if (!basis) return { ok: false, message: '该申请对应的漏洞依据已不存在，无法办理' }
  const latestRange = basis.history[basis.history.length - 1]?.range ?? ''
  const check = versionInRange(request.targetVersion, latestRange)

  if (input.action === '开始办理') {
    if (request.status !== '待核实') return { ok: false, message: '只有待核实的申请可以开始办理' }
    const updated = decideRequest({
      requestId: request.id,
      status: '办理中',
      decisionNote: input.decisionNote || `补丁管理接收申请，核实目标版本 ${request.targetVersion}`,
      decisionRevision: basis.revision,
    })
    return { ok: true, message: `申请 #${request.id} 已进入办理，依据第 ${basis.revision} 轮`, request: updated }
  }

  if (input.action === '证实受理') {
    if (request.status === '已证实受理') return { ok: false, message: '该申请已证实受理' }
    if (!check.ok) {
      return {
        ok: false,
        message: `当前依据无法证实目标版本 ${request.targetVersion} 受影响（${check.reason}），请改走「归属待核实」`,
      }
    }
    const updated = decideRequest({
      requestId: request.id,
      status: '已证实受理',
      decisionNote: input.decisionNote || `已证实 ${request.packageName}@${request.targetVersion} 命中第 ${basis.revision} 轮依据`,
      decisionRevision: basis.revision,
    })
    return { ok: true, message: `申请 #${request.id} 已证实受理，补丁只针对 ${request.targetVersion}`, request: updated }
  }

  if (request.status === '归属待核实') return { ok: false, message: '该申请已标记为归属待核实' }
  const updated = decideRequest({
    requestId: request.id,
    status: '归属待核实',
    decisionNote: input.decisionNote || `无法确认 ${request.packageName}@${request.targetVersion} 的漏洞归属，记录保留待复核`,
    decisionRevision: basis.revision,
  })
  return { ok: true, message: `申请 #${request.id} 已标记归属待核实，记录保留可复核`, request: updated }
}

export function allBasis(): VulnBasis[] {
  return loadBasis()
}

export function allRequests(): PatchRequest[] {
  return loadRequests()
}
