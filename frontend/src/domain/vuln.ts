import type { EntryRow } from '@/data/types'
import { validateRangeExpression } from './version-range'

export const MODULE = 'vuln'
export const ENTITY = '漏洞记录'
export const NAME = '漏洞记录'
export const OPERATION_TERM = "记录漏洞"
export const FIELDS = ["漏洞编号", "受影响包", "受影响版本", "严重等级", "稿件标识", "经手编辑", "登记日期", "备注"]
export const REQUIRED_FIELDS = ["漏洞编号", "受影响包", "受影响版本", "严重等级"]
export const STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
export const ACTION_RULES: Record<string, string> = {"记录漏洞": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i
const VALID_SEVERITY = ['严重', '高危', '中危', '低危', '信息']
const SEVERITY_WEIGHTS: Record<string, number> = { '严重': 25, '高危': 15, '中危': 8, '低危': 4, '信息': 1 }
const SEVERITY_CVSS_RANGE: Record<string, string> = { '严重': '9.0-10.0', '高危': '7.0-8.9', '中危': '4.0-6.9', '低危': '0.1-3.9', '信息': '0.0' }

export function validate(values: Record<string, string>): string[] {
  const errors: string[] = []
  for (const field of REQUIRED_FIELDS) { if (!values[field]?.trim()) errors.push(field) }
  if (values['漏洞编号']?.trim() && !CVE_RE.test(values['漏洞编号'].trim())) errors.push('漏洞编号需符合 CVE-YYYY-NNNN 格式')
  if (values['严重等级']?.trim() && !VALID_SEVERITY.includes(values['严重等级'].trim())) errors.push(`严重等级必须为：${VALID_SEVERITY.join('、')}`)
  if (values['受影响包']?.trim() && values['受影响包'].trim().length < 2) errors.push('受影响包名称长度不足')
  if (values['受影响版本']?.trim()) errors.push(...validateRangeExpression(values['受影响版本']))
  if (values['稿件标识']?.trim() && !/^VULN-\d{4}$/.test(values['稿件标识'].trim())) errors.push('稿件标识格式需为 VULN-XXXX')
  return errors
}

export function actionTarget(action: string): string | undefined { return ACTION_RULES[action] }

export function domainSnapshot(rows: EntryRow[]) {
  const byStatus = Object.fromEntries(STATUS_ORDER.map(s => [s, rows.filter(r => r.status === s).length]))
  const severityDist: Record<string, number> = {}
  for (const row of rows) { severityDist[String(row['严重等级'] ?? '未知')] = (severityDist[String(row['严重等级'] ?? '未知')] || 0) + 1 }
  const totalRiskScore = rows.reduce((s, r) => s + (SEVERITY_WEIGHTS[String(r['严重等级'] ?? '信息')] || 0), 0)
  const avgRiskScore = rows.length > 0 ? (totalRiskScore / rows.length).toFixed(1) : '0'
  const uniquePackages = new Set(rows.map(r => String(r['受影响包'] ?? ''))).size
  return { module: MODULE, entity: ENTITY, artifact: `${ENTITY}状态记录`, count: rows.length, abnormal: rows.filter((row) => row.abnormal).length, byStatus, severityDist, totalRiskScore, avgRiskScore, uniquePackages }
}

export function vulnsBySeverity(rows: EntryRow[]): Record<string, number> {
  const dist: Record<string, number> = {}; for (const row of rows) { dist[String(row['严重等级'] ?? '未知')] = (dist[String(row['严重等级'] ?? '未知')] || 0) + 1 } return dist
}

export function topAffectedPackages(rows: EntryRow[], topN = 5): { pkg: string; count: number; maxSeverity: string }[] {
  const cnt = new Map<string, { count: number; severities: string[] }>()
  for (const row of rows) {
    const pkg = String(row['受影响包'] ?? '')
    const sev = String(row['严重等级'] ?? '信息')
    const m = cnt.get(pkg) || { count: 0, severities: [] }
    m.count++; m.severities.push(sev)
    cnt.set(pkg, m)
  }
  const severityOrder = ['严重', '高危', '中危', '低危', '信息']
  return [...cnt.entries()]
    .map(([pkg, v]) => {
      const maxSev = v.severities.reduce((max, s) => severityOrder.indexOf(s) < severityOrder.indexOf(max) ? s : max, '信息')
      return { pkg, count: v.count, maxSeverity: maxSev }
    })
    .sort((a, b) => b.count - a.count)
    .slice(0, topN)
}

export function criticalVulns(rows: EntryRow[]): EntryRow[] { return rows.filter(r => String(r['严重等级'] ?? '') === '严重' || String(r['严重等级'] ?? '') === '高危') }

export function vulnsByEditor(rows: EntryRow[]): Record<string, number> { const dist: Record<string, number> = {}; for (const row of rows) { dist[String(row['经手编辑'] ?? '未知')] = (dist[String(row['经手编辑'] ?? '未知')] || 0) + 1 } return dist }

// 跨模块：检查漏洞影响的包是否在依赖清单中
export function checkVulnInDeps(vulnPkg: string, depRows: EntryRow[]): boolean { return depRows.some(r => String(r['包名'] ?? '') === vulnPkg) }

// 按包名分组统计漏洞
export function vulnsByPackage(rows: EntryRow[]): Record<string, number> { const d: Record<string, number> = {}; for (const r of rows) { d[String(r['受影响包'] ?? '未知')] = (d[String(r['受影响包'] ?? '未知')] || 0) + 1 } return d }

// 计算风险暴露评分
export function riskExposureScore(rows: EntryRow[]): number {
  return rows.reduce((s, r) => s + (SEVERITY_WEIGHTS[String(r['严重等级'] ?? '信息')] || 0), 0)
}

// 按日期统计漏洞趋势
export function vulnTrendByDate(rows: EntryRow[]): Record<string, number> { const d: Record<string, number> = {}; for (const r of rows) { d[String(r['登记日期'] ?? '未知')] = (d[String(r['登记日期'] ?? '未知')] || 0) + 1 } return d }

// 严重等级中文排序
export function vulnsBySeveritySorted(rows: EntryRow[]): { level: string; cvssRange: string; count: number; weight: number }[] {
  const severityOrder = ['严重', '高危', '中危', '低危', '信息']
  return severityOrder.map(level => ({
    level,
    cvssRange: SEVERITY_CVSS_RANGE[level],
    count: rows.filter(r => String(r['严重等级'] ?? '') === level).length,
    weight: SEVERITY_WEIGHTS[level],
  }))
}

// 跨模块：未在依赖清单中登记的受影响包
export function vulnPackagesNotInDeps(rows: EntryRow[], depRows: EntryRow[]): string[] {
  const depPackages = new Set(depRows.map(r => String(r['包名'] ?? '')))
  const vulnPackages = new Set(rows.map(r => String(r['受影响包'] ?? '')))
  return [...vulnPackages].filter(p => !depPackages.has(p))
}

// 获取某个包的完整漏洞列表
export function vulnsForPackage(rows: EntryRow[], packageName: string): EntryRow[] { return rows.filter(r => String(r['受影响包'] ?? '') === packageName) }