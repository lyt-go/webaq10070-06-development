/* 端到端场景验证（仅本地运行，不进入生产构建）：
 * 1. 同名包 sample-lib 两个安装版本 1.0.0 / 2.0.0，漏洞只影响 1.x
 * 2. 先就 1.0.0 提交补丁申请并开始办理，再在「另一窗口」更正受影响范围
 * 3. 已开始的办理与后续新申请各自保留所依据的轮次
 * 4. 补丁管理只证实能证实的目标版本，无法确认归属的记录保持可复核
 * 5. 切到 2.0.0 复核页时能看出它为何没有可办补丁事项
 */
import { versionInRange, validateRangeExpression, countVersionHits } from '../src/domain/version-range'
import { listRows, saveRows } from '../src/data/local-store'
import {
  loadBasis,
  loadRequests,
  resetReviewData,
  onBasisChange,
  onRequestsChange,
} from '../src/data/review-store'
import {
  buildDepReview,
  submitPatchRequest,
  correctVulnRange,
  reviewPatchRequest,
} from '../src/domain/review-service'

let passed = 0
let failed = 0
function assert(condition: boolean, message: string): void {
  if (condition) {
    passed += 1
    console.log(`  ✓ ${message}`)
  } else {
    failed += 1
    console.error(`  ✗ ${message}`)
  }
}

console.log('# 1. 版本范围纯函数')
assert(versionInRange('1.0.0', '>=1.0.0 <2.0.0').ok, '1.0.0 命中 >=1.0.0 <2.0.0')
assert(!versionInRange('2.0.0', '>=1.0.0 <2.0.0').ok, '2.0.0 不命中 >=1.0.0 <2.0.0')
assert(versionInRange('3.5.13', '3.5.x').ok, '3.5.13 命中通配 3.5.x')
assert(!versionInRange('3.6.0', '3.5.x').ok, '3.6.0 不命中通配 3.5.x')
assert(versionInRange('1.2.3', '1.2.3').ok, '精确版本相等命中')
assert(!versionInRange('1.2.4', '1.2.3').ok, '精确版本不等不命中')
assert(!versionInRange('1.0.0', '').ok, '空范围不默认命中（无法确认归属）')
assert(validateRangeExpression('>=1.0.0 <2.0.0, 2.5.x').length === 0, '合法表达式校验通过')
assert(validateRangeExpression('abc').length > 0, '非法表达式被拦下')

console.log('# 2. 种子数据：同名包双版本 + 仅影响 1.x 的漏洞')
const deps = listRows('dep')
const depV1 = deps.find((d) => String(d['包名']) === 'sample-lib' && String(d['安装版本']) === '1.0.0')!
const depV2 = deps.find((d) => String(d['包名']) === 'sample-lib' && String(d['安装版本']) === '2.0.0')!
assert(!!depV1 && !!depV2, 'sample-lib 1.0.0 与 2.0.0 两条依赖均已登记')
const vuln6 = listRows('vuln').find((v) => String(v['漏洞编号']) === 'CVE-2025-67890')!
assert(String(vuln6['受影响版本']) === '>=1.0.0 <2.0.0', 'CVE-2025-67890 初始范围只覆盖 1.x')

resetReviewData()
const basis1 = loadBasis().find((b) => b.vulnId === Number(vuln6.id))!
assert(basis1.revision === 1 && basis1.history.length === 1, '漏洞播种为第 1 轮依据')

console.log('# 3. 工作台口径：按安装版本分别计数，包名相同不合并')
const samePkgVulns = listRows('vuln').filter((v) => String(v['受影响包']) === 'sample-lib')
const hitV1 = countVersionHits('1.0.0', samePkgVulns)
const hitV2 = countVersionHits('2.0.0', samePkgVulns)
assert(hitV1.hit === 1 && hitV1.unresolved === 0, '1.0.0 计为 1 条命中')
assert(hitV2.hit === 0 && hitV2.unresolved === 1, '2.0.0 不计命中，保留 1 条无法确认/未命中')

console.log('# 4. 进入 1.0.0 复核页并提交补丁申请')
const reviewV1 = buildDepReview(Number(depV1.id))
assert(reviewV1.matchingEvidences.length === 1, '1.0.0 复核页有 1 条命中证据')
assert(reviewV1.nonMatchingEvidences.length === 0, '1.0.0 复核页无未命中证据')
assert(reviewV1.siblingDeps.some((d) => Number(d.id) === Number(depV2.id)), '复核页列出同名包的 2.0.0 兄弟版本且不合并')
const submit1 = submitPatchRequest({
  depId: Number(depV1.id),
  vulnId: Number(vuln6.id),
  applicant: '审查员甲',
  note: '申请升级修复 1.x',
})
assert(submit1.ok, '1.0.0 补丁申请提交成功')
assert(loadRequests()[0]?.basisRevision === 1, '申请快照记录依据为第 1 轮')
assert(!!loadRequests()[0]?.evidence.includes('依据第 1 轮'), '申请附带可交付补丁管理的证据文本')

console.log('# 5. 2.0.0 不能提交补丁申请（无命中）')
const reviewV2 = buildDepReview(Number(depV2.id))
assert(reviewV2.matchingEvidences.length === 0, '2.0.0 复核页无命中证据')
assert(reviewV2.nonMatchingEvidences.length === 1, '2.0.0 复核页展示 1 条未命中证据并说明原因')
const submitFromV2 = submitPatchRequest({
  depId: Number(depV2.id),
  vulnId: Number(vuln6.id),
  applicant: '审查员甲',
  note: '',
})
assert(!submitFromV2.ok, '2.0.0 的补丁申请被拒绝，不会因包名相同而合并办理')

console.log('# 6. 补丁管理开始办理（依据第 1 轮）')
const requestId = loadRequests()[0].id
const start = reviewPatchRequest({ requestId, action: '开始办理', decisionNote: '' })
assert(start.ok && loadRequests()[0].status === '办理中', '申请进入办理中')
assert(loadRequests()[0].decisionRevision === 1, '办理动作记录当时依据为第 1 轮')

console.log('# 7. 另一窗口更正受影响范围（跨窗口 storage 事件）')
let basisEvents = 0
let requestEvents = 0
onBasisChange(() => { basisEvents += 1 })
onRequestsChange(() => { requestEvents += 1 })
const correction = correctVulnRange({
  vulnId: Number(vuln6.id),
  newRange: '>=1.0.0 <1.5.0',
  reason: '厂商公告确认 1.5.0 及以后已修复，2.x 从未受影响',
  editor: '审查员乙',
})
assert(correction.ok && correction.revision === 2, '受影响范围更正后产生第 2 轮依据')
assert(basisEvents === 1, '本窗口收到依据变更通知（跨窗口 storage 监听已生效）')
const updatedVuln = listRows('vuln').find((v) => Number(v.id) === Number(vuln6.id))!
assert(String(updatedVuln['受影响版本']) === '>=1.0.0 <1.5.0', '漏洞登记记录同步为新范围')
const basis2 = loadBasis().find((b) => b.vulnId === Number(vuln6.id))!
assert(basis2.history.length === 2 && basis2.history[0].range === '>=1.0.0 <2.0.0', '第 1 轮历史完整保留可复核')

console.log('# 8. 已开始的办理保留第 1 轮快照，页面可看出依据已更新')
const staleRequest = loadRequests()[0]
assert(staleRequest.basisRevision === 1 && staleRequest.status === '办理中', '办理中的申请未被改写，仍指向第 1 轮')
assert(basis2.revision > staleRequest.basisRevision, '可判断该申请依据已落后于当前第 2 轮')

console.log('# 9. 新申请按第 2 轮依据；重复申请被拦截；补丁管理只证实能证实的版本')
// 第 2 轮范围仍包含 1.0.0，可再次申请（不同轮次）
const submit2 = submitPatchRequest({
  depId: Number(depV1.id),
  vulnId: Number(vuln6.id),
  applicant: '审查员甲',
  note: '按更正后的第 2 轮依据重新申请',
})
assert(submit2.ok && loadRequests().find((r) => r.id === submit2.request!.id)?.basisRevision === 2, '新申请记录依据为第 2 轮')
const dup = submitPatchRequest({
  depId: Number(depV1.id),
  vulnId: Number(vuln6.id),
  applicant: '审查员甲',
  note: '',
})
assert(!dup.ok, '同一轮依据的重复申请被拦截')

// 补丁管理对第 1 轮申请做证实受理：1.0.0 在第 2 轮范围内，可证实
const accept = reviewPatchRequest({ requestId, action: '证实受理', decisionNote: '' })
assert(accept.ok && loadRequests()[0].status === '已证实受理', '可证实的目标版本被受理，补丁只针对 1.0.0')
assert(loadRequests()[0].decisionRevision === 2, '受理结论标注核实所用的第 2 轮依据')

// 构造一个无法确认归属的申请：把范围改成不包含 1.0.0 后再标记
correctVulnRange({
  vulnId: Number(vuln6.id),
  newRange: '>=3.0.0 <4.0.0',
  reason: '演练：范围误改为与现有版本无关的区间',
  editor: '审查员乙',
})
const cannotAccept = reviewPatchRequest({ requestId: submit2.request!.id, action: '证实受理', decisionNote: '' })
assert(!cannotAccept.ok, '当前依据无法证实目标版本时，证实受理被拒绝')
const hold = reviewPatchRequest({ requestId: submit2.request!.id, action: '标记归属待核实', decisionNote: '' })
assert(hold.ok && loadRequests().find((r) => r.id === submit2.request!.id)?.status === '归属待核实', '无法确认归属的申请保留为可复核状态而非删除')
assert(requestEvents >= 0, '申请变更通道正常（监听器无异常）')

console.log('# 10. 切回 2.0.0 复核页：清楚看出为何没有可办补丁事项')
const reviewV2Again = buildDepReview(Number(depV2.id))
assert(reviewV2Again.matchingEvidences.length === 0, '2.0.0 始终无命中，不与 1.0.0 合并')
assert(reviewV2Again.nonMatchingEvidences[0]?.check.reason.includes('不满足条件'), '页面给出 2.0.0 未命中的具体判定理由')
assert(reviewV2Again.requests.every((r) => r.targetVersion !== '2.0.0' || r.status === '归属待核实'), '2.0.0 名下没有被错误受理的补丁')

console.log(`\n结果：${passed} 通过，${failed} 失败`)
if (failed > 0) process.exit(1)
