/**
 * 依赖版本与漏洞受影响版本范围的匹配工具。
 * 这是版本复核功能里唯一会被依赖清单工作台直接引用的模块，刻意保持无任何 Vue / store 依赖，
 * 使复核页面的资源可以通过路由级懒加载留在独立 chunk 中。
 */

export type SemVer = {
  major: number
  minor: number
  patch: number
  prerelease: string | null
}

export type RangeCheck = { ok: boolean; reason: string }

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/

/** 解析单个 semver 版本号；解析失败返回 null。 */
export function parseVersion(input: string): SemVer | null {
  const text = (input ?? '').trim()
  const match = SEMVER_RE.exec(text)
  if (!match) return null
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? null,
  }
}

function compareCore(a: SemVer, b: SemVer): number {
  if (a.major !== b.major) return a.major - b.major
  if (a.minor !== b.minor) return a.minor - b.minor
  return a.patch - b.patch
}

/** semver 先后比较：小于返回负数，相等返回 0，大于返回正数。带预发布的同核心版本低于正式版。 */
export function compareVersions(a: SemVer, b: SemVer): number {
  const core = compareCore(a, b)
  if (core !== 0) return core
  if (a.prerelease === b.prerelease) return 0
  if (a.prerelease === null) return 1
  if (b.prerelease === null) return -1
  return a.prerelease.localeCompare(b.prerelease)
}

type Comparator = {
  op: '>=' | '<=' | '>' | '<' | '='
  version: SemVer
  raw: string
}

function parseComparator(token: string): Comparator | null {
  const text = token.trim()
  const match = /^(>=|<=|>|<|=)?\s*(.+)$/.exec(text)
  if (!match) return null
  const version = parseVersion(match[2])
  if (!version) return null
  return { op: (match[1] ?? '=') as Comparator['op'], version, raw: text }
}

function satisfiesComparator(version: SemVer, comparator: Comparator): boolean {
  const result = compareVersions(version, comparator.version)
  switch (comparator.op) {
    case '>=':
      return result >= 0
    case '<=':
      return result <= 0
    case '>':
      return result > 0
    case '<':
      return result < 0
    default:
      return result === 0
  }
}

/** 通配范围：1.x / 1.2.x / * 。 */
function matchWildcard(version: SemVer, token: string): RangeCheck {
  const text = token.trim()
  if (text === '*' || text === 'x' || text === 'X') {
    return { ok: true, reason: '范围 * 覆盖全部版本' }
  }
  const parts = text.split('.')
  if (parts.some((part) => part === 'x' || part === 'X' || part === '*')) {
    const fixed = parts
      .slice(0, parts.findIndex((part) => part === 'x' || part === 'X' || part === '*'))
      .map((part) => Number(part))
    const actual = [version.major, version.minor, version.patch]
    const ok = fixed.every((value, index) => value === actual[index])
    return {
      ok,
      reason: ok
        ? `主.次.修订前缀 ${fixed.join('.')} 与安装版本一致，命中通配范围 ${text}`
        : `通配范围 ${text} 要求前缀 ${fixed.join('.')}，安装版本前缀为 ${actual.slice(0, fixed.length).join('.')}`,
    }
  }
  const exact = parseVersion(text)
  if (exact) {
    const ok = compareVersions(version, exact) === 0
    return {
      ok,
      reason: ok
        ? `安装版本与受影响版本 ${text} 完全一致`
        : `安装版本与受影响版本 ${text} 不一致`,
    }
  }
  return { ok: false, reason: `片段「${text}」不是合法 semver，无法确认归属` }
}

function evaluateToken(version: SemVer, token: string): RangeCheck {
  const text = token.trim()
  if (/[xX*]/.test(text)) return matchWildcard(version, text)
  const comparators = text.split(/\s+/).map(parseComparator)
  if (comparators.some((item) => item === null)) {
    return { ok: false, reason: `片段「${text}」包含无法解析的版本表达式，无法确认归属` }
  }
  const failed = (comparators as Comparator[]).find((item) => !satisfiesComparator(version, item))
  if (failed) {
    return {
      ok: false,
      reason: `安装版本不满足条件 ${failed.raw}，不落在该片段内`,
    }
  }
  return { ok: true, reason: `安装版本满足片段「${text}」的全部条件` }
}

/**
 * 判断一个安装版本是否落在漏洞的受影响范围内。
 * 支持：精确版本(1.2.3)、通配(1.x / 1.2.x / *)、比较符(>=1.0.0 <2.0.0)、
 * 多个片段以逗号分隔表示「或」，片段内空格分隔表示「与」。
 * 表达式非法或版本号非法时 ok=false，调用方应保留为「无法确认归属」而不是默认命中。
 */
export function versionInRange(installVersion: string, rangeExpression: string): RangeCheck {
  const version = parseVersion(installVersion)
  if (!version) {
    return { ok: false, reason: `安装版本「${installVersion}」不符合 semver，无法复核` }
  }
  const range = (rangeExpression ?? '').trim()
  if (!range) {
    return { ok: false, reason: '漏洞未登记受影响版本范围，无法确认该安装版本是否受影响' }
  }
  const tokens = range.split(',').map((item) => item.trim()).filter(Boolean)
  const reasons: string[] = []
  for (const token of tokens) {
    const check = evaluateToken(version, token)
    if (check.ok) return { ok: true, reason: check.reason }
    reasons.push(check.reason)
  }
  return { ok: false, reason: reasons.join('；') }
}

/** 校验范围表达式本身能否被解析，供更正受影响范围时做前置校验。 */
export function validateRangeExpression(rangeExpression: string): string[] {
  const errors: string[] = []
  const range = (rangeExpression ?? '').trim()
  if (!range) {
    errors.push('受影响版本不能为空')
    return errors
  }
  const tokens = range.split(',').map((item) => item.trim()).filter(Boolean)
  for (const token of tokens) {
    if (/[xX*]/.test(token)) {
      const wildcard = matchWildcard({ major: 0, minor: 0, patch: 0, prerelease: null }, token)
      // 通配自身可解析即合法；matchWildcard 对非法表达式会给出无法确认的原因
      if (wildcard.reason.includes('不是合法 semver')) errors.push(`范围片段「${token}」格式不合法`)
      continue
    }
    const parts = token.split(/\s+/)
    for (const part of parts) {
      const comparator = parseComparator(part)
      if (!comparator) {
        errors.push(`范围片段「${part}」格式不合法`)
        continue
      }
    }
  }
  return [...new Set(errors)]
}

/**
 * 工作台轻量统计：按依赖的实际安装版本逐条判定同名包漏洞是否命中。
 * 只依赖本文件的纯函数与调用方传入的行数据，不引用任何复核页面 / store 模块，
 * 因此依赖清单登记页面不会提前加载版本复核所需的资源。
 * 传入的漏洞行可携带「受影响版本」字段；字段缺失时计为无法确认（unresolved）而非命中。
 */
export function countVersionHits(
  installVersion: string,
  vulnRows: { 受影响版本?: unknown; status?: unknown }[],
): { hit: number; unresolved: number } {
  let hit = 0
  let unresolved = 0
  for (const vuln of vulnRows) {
    if (vuln.status === '已撤回') continue
    const check = versionInRange(installVersion, String(vuln['受影响版本'] ?? ''))
    if (check.ok) hit += 1
    else unresolved += 1
  }
  return { hit, unresolved }
}
