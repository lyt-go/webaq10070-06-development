<template>
  <section class="page version-review-page" data-testid="version-review-page">
    <header class="page-head">
      <div>
        <h2 v-if="!deskMode">依赖版本漏洞复核</h2>
        <h2 v-else>补丁办理台</h2>
        <p class="page-desc">
          <template v-if="!deskMode">
            按所选依赖的实际安装版本复核漏洞归属，证据可直接提交补丁管理；同名包的不同安装版本分别复核，不按包名合并。
          </template>
          <template v-else>
            补丁管理只处理能被当前依据轮次证实的目标版本；无法确认归属的申请保留为「归属待核实」，持续可复核。
          </template>
        </p>
      </div>
      <div class="page-actions">
        <RouterLink class="btn" :to="deskMode ? '/patch' : '/dep'" data-testid="back-link">
          {{ deskMode ? '返回补丁管理' : '返回依赖清单' }}
        </RouterLink>
      </div>
    </header>

    <!-- 补丁办理台模式 -->
    <template v-if="deskMode">
      <div class="stat-row">
        <article class="stat-card"><span class="stat-label">待核实</span><strong class="stat-value">{{ countByStatus('待核实') }}</strong></article>
        <article class="stat-card"><span class="stat-label">办理中</span><strong class="stat-value">{{ countByStatus('办理中') }}</strong></article>
        <article class="stat-card"><span class="stat-label">已证实受理</span><strong class="stat-value">{{ countByStatus('已证实受理') }}</strong></article>
        <article class="stat-card"><span class="stat-label">归属待核实</span><strong class="stat-value">{{ countByStatus('归属待核实') }}</strong></article>
      </div>
      <p v-if="!allRequestsList.length" class="empty-state" data-testid="desk-empty">
        暂无补丁申请。审查员可在依赖清单的「版本复核」页按命中版本提交申请。
      </p>
      <div v-else class="table-scroll">
        <table class="data-table" data-testid="desk-table">
          <thead>
            <tr>
              <th>申请编号</th><th>包名 / 目标版本</th><th>漏洞编号</th><th>依据轮次</th>
              <th>申请人 / 时刻</th><th>当前状态</th><th>版本核实结论</th><th>办理动作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="request in allRequestsList" :key="request.id" :data-testid="`desk-row-${request.id}`">
              <td>#{{ request.id }}</td>
              <td>
                <strong>{{ request.packageName }}@{{ request.targetVersion }}</strong>
                <div class="muted small">依赖记录 #{{ request.depId }}</div>
              </td>
              <td>{{ request.cve }}</td>
              <td>
                <span class="badge badge-blue">第 {{ request.basisRevision }} 轮</span>
                <div v-if="isStale(request)" class="badge badge-yellow" data-testid="stale-badge">
                  依据已更新至第 {{ currentRevision(request) }} 轮
                </div>
              </td>
              <td>{{ request.applicant }}<div class="muted small">{{ request.createdAt }}</div></td>
              <td><span :class="statusBadge(request.status)">{{ request.status }}</span></td>
              <td class="evidence-cell">
                <pre class="evidence-box">{{ request.evidence }}</pre>
                <div v-if="request.decisionNote" class="muted small">办理备注：{{ request.decisionNote }}（{{ request.decidedAt ?? '—' }}）</div>
              </td>
              <td class="row-actions">
                <button
                  v-if="request.status === '待核实'"
                  class="link" type="button"
                  :data-testid="`desk-start-${request.id}`"
                  @click="decide(request.id, '开始办理')"
                >开始办理</button>
                <button
                  v-if="request.status !== '已证实受理'"
                  class="link" type="button"
                  :data-testid="`desk-accept-${request.id}`"
                  @click="decide(request.id, '证实受理')"
                >证实受理</button>
                <button
                  v-if="request.status !== '归属待核实'"
                  class="link" type="button"
                  :data-testid="`desk-hold-${request.id}`"
                  @click="decide(request.id, '标记归属待核实')"
                >归属待核实</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <!-- 依赖版本复核模式 -->
    <template v-else>
      <div v-if="!review || !review.dep" class="empty-state" data-testid="review-not-found">
        没有找到所选依赖记录，请返回依赖清单重新进入版本复核。
      </div>
      <template v-else>
        <article class="review-header card" data-testid="dep-summary">
          <div>
            <h3>{{ review.packageName }} <span class="mono">@{{ review.installVersion }}</span></h3>
            <p class="muted small">
              依赖记录 #{{ review.dep.id }}｜稿件 {{ String(review.dep['稿件标识'] ?? '—') }}｜
              状态 {{ String(review.dep.status) }}｜经手 {{ String(review.dep['经手编辑'] ?? '—') }}｜
              登记日期 {{ String(review.dep['登记日期'] ?? '—') }}
            </p>
          </div>
          <div class="review-verdict" :class="review.matchingEvidences.length ? 'verdict-hit' : 'verdict-clear'">
            <strong>{{ review.matchingEvidences.length ? '存在命中本版本的漏洞' : '本版本无命中漏洞' }}</strong>
            <span class="small">
              命中 {{ review.matchingEvidences.length }} 条 · 未命中/无法确认 {{ review.nonMatchingEvidences.length }} 条
            </span>
          </div>
        </article>

        <article v-if="review.siblingDeps.length" class="card" data-testid="sibling-versions">
          <h3>同名包的其他安装版本（独立复核，不与本版本合并）</h3>
          <ul class="sibling-list">
            <li v-for="sibling in review.siblingDeps" :key="String(sibling.id)">
              <RouterLink
                class="btn"
                :to="`/dep/${sibling.id}/review`"
                :data-testid="`sibling-link-${sibling.id}`"
              >
                {{ String(sibling['安装版本']) }}（记录 #{{ sibling.id }}，{{ String(sibling.status) }}）
              </RouterLink>
            </li>
          </ul>
        </article>

        <div class="stat-row">
          <article class="stat-card">
            <span class="stat-label">命中本版本、可办补丁事项</span>
            <strong class="stat-value" data-testid="hit-count">{{ review.matchingEvidences.length }}</strong>
          </article>
          <article class="stat-card">
            <span class="stat-label">未命中 / 无法确认归属</span>
            <strong class="stat-value" data-testid="miss-count">{{ review.nonMatchingEvidences.length }}</strong>
          </article>
          <article class="stat-card">
            <span class="stat-label">本包相关补丁申请</span>
            <strong class="stat-value" data-testid="request-count">{{ review.requests.length }}</strong>
          </article>
        </div>

        <h3 class="section-title">漏洞证据（按安装版本 {{ review.installVersion }} 逐条判定）</h3>
        <p v-if="!review.matchingEvidences.length && !review.nonMatchingEvidences.length" class="empty-state">
          漏洞记录中没有「{{ review.packageName }}」的条目，本版本当前没有可办的补丁事项。
        </p>

        <article
          v-for="evidence in [...review.matchingEvidences, ...review.nonMatchingEvidences]"
          :key="String(evidence.vuln.id)"
          class="card evidence-card"
          :class="evidence.check.ok ? 'evidence-hit' : 'evidence-miss'"
          :data-testid="`evidence-${evidence.vuln.id}`"
        >
          <header class="evidence-head">
            <div>
              <strong>{{ String(evidence.vuln['漏洞编号']) }}</strong>
              <span :class="severityBadge(String(evidence.vuln['严重等级']))">{{ String(evidence.vuln['严重等级']) }}</span>
              <span class="badge" :class="evidence.check.ok ? 'badge-red' : 'badge-green'">
                {{ evidence.check.ok ? '命中本安装版本' : '未命中/无法确认' }}
              </span>
              <span v-if="evidence.rangeStale" class="badge badge-yellow">漏洞登记范围待同步</span>
            </div>
            <div class="muted small">漏洞记录 #{{ evidence.vuln.id }}（{{ String(evidence.vuln.status) }}）</div>
          </header>

          <dl class="evidence-dl">
            <div><dt>受影响包</dt><dd>{{ String(evidence.vuln['受影响包']) }}</dd></div>
            <div><dt>当前登记范围</dt><dd class="mono">{{ String(evidence.vuln['受影响版本'] ?? '—') }}</dd></div>
            <div><dt>复核安装版本</dt><dd class="mono">{{ review.installVersion }}</dd></div>
            <div><dt>依据轮次</dt><dd>第 {{ evidence.basis.revision }} 轮</dd></div>
          </dl>
          <p class="judge-text" :data-testid="`judge-${evidence.vuln.id}`">
            <strong>版本判定：</strong>{{ evidence.check.reason }}
          </p>
          <p class="muted small" v-if="String(evidence.vuln['备注'])">漏洞备注：{{ String(evidence.vuln['备注']) }}</p>

          <details class="revision-details" :data-testid="`revisions-${evidence.vuln.id}`">
            <summary>依据轮次与更正历史（{{ evidence.basis.history.length }} 轮）</summary>
            <ol class="revision-list">
              <li v-for="entry in evidence.basis.history" :key="entry.revision">
                <span class="badge badge-blue">第 {{ entry.revision }} 轮</span>
                <span class="mono">{{ entry.range }}</span>
                <span class="muted small">{{ entry.changedAt }} · {{ entry.editor }} · {{ entry.reason }}</span>
              </li>
            </ol>
          </details>

          <div class="evidence-actions">
            <button
              v-if="evidence.check.ok"
              class="btn primary" type="button"
              :data-testid="`apply-${evidence.vuln.id}`"
              @click="openApply(evidence)"
            >提交补丁办理申请</button>
            <button
              class="btn" type="button"
              :data-testid="`correct-${evidence.vuln.id}`"
              @click="openCorrect(evidence)"
            >更正受影响范围</button>
          </div>

          <ul v-if="evidence.openRequests.length" class="request-mini-list">
            <li v-for="request in evidence.openRequests" :key="request.id" :data-testid="`mini-request-${request.id}`">
              申请 #{{ request.id }}｜目标 {{ request.targetVersion }}｜依据第 {{ request.basisRevision }} 轮｜
              <span :class="statusBadge(request.status)">{{ request.status }}</span>
              <span v-if="isStale(request)" class="badge badge-yellow">依据已更新至第 {{ currentRevision(request) }} 轮</span>
            </li>
          </ul>
        </article>

        <h3 class="section-title">本包补丁申请轨迹（含其他安装版本，按版本分行）</h3>
        <p v-if="!review.requests.length" class="muted small">暂无申请。命中版本可在上方证据卡片提交补丁办理申请。</p>
        <div v-else class="table-scroll">
          <table class="data-table" data-testid="request-table">
            <thead>
              <tr><th>申请</th><th>目标版本</th><th>漏洞</th><th>依据轮次</th><th>状态</th><th>办理备注</th></tr>
            </thead>
            <tbody>
              <tr v-for="request in review.requests" :key="request.id" :data-testid="`request-row-${request.id}`">
                <td>#{{ request.id }}</td>
                <td class="mono">{{ request.targetVersion }}</td>
                <td>{{ request.cve }}</td>
                <td>
                  第 {{ request.basisRevision }} 轮
                  <span v-if="isStale(request)" class="badge badge-yellow">现第 {{ currentRevision(request) }} 轮</span>
                </td>
                <td><span :class="statusBadge(request.status)">{{ request.status }}</span></td>
                <td>{{ request.decisionNote || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </template>

    <!-- 提交补丁申请弹窗 -->
    <div v-if="applyTarget" class="modal-backdrop" data-testid="apply-modal">
      <form class="modal" @submit.prevent="submitApply">
        <h3>提交补丁办理申请</h3>
        <p class="muted small">
          {{ applyTarget.packageName }}@{{ review?.installVersion }} ·
          {{ String(applyTarget.evidence.vuln['漏洞编号']) }} · 依据第 {{ applyTarget.evidence.basis.revision }} 轮
        </p>
        <label class="create-field">
          <span>申请人</span>
          <input v-model="applyForm.applicant" data-testid="apply-applicant" required />
        </label>
        <label class="create-field">
          <span>申请说明</span>
          <input v-model="applyForm.note" data-testid="apply-note" placeholder="可选，补充办理要求" />
        </label>
        <label class="create-field">
          <span>随申请提交的证据（只读，补丁管理据此核实目标版本）</span>
          <textarea class="evidence-textarea" :value="applyTarget.evidenceText" readonly data-testid="apply-evidence" rows="8" />
        </label>
        <p v-if="applyMessage" class="error-text">{{ applyMessage }}</p>
        <div class="page-actions">
          <button class="btn" type="button" @click="applyTarget = null">取消</button>
          <button class="btn primary" type="submit" data-testid="apply-submit">确认提交补丁管理</button>
        </div>
      </form>
    </div>

    <!-- 更正受影响范围弹窗 -->
    <div v-if="correctTarget" class="modal-backdrop" data-testid="correct-modal">
      <form class="modal" @submit.prevent="submitCorrect">
        <h3>更正受影响范围（开启新一轮依据）</h3>
        <p class="muted small">
          {{ String(correctTarget.evidence.vuln['漏洞编号']) }} 当前为第 {{ correctTarget.evidence.basis.revision }} 轮；
          已开始的补丁申请保留其申请时的轮次快照，不会被改写。
        </p>
        <label class="create-field">
          <span>新受影响版本范围</span>
          <input v-model="correctForm.newRange" data-testid="correct-range" required placeholder="例如：>=1.0.0 <2.0.0" />
          <small class="muted">支持精确版本、通配(1.x)、比较符(>=1.0.0 &lt;2.0.0)，逗号表示「或」</small>
        </label>
        <label class="create-field">
          <span>更正原因（必填，留痕可复核）</span>
          <input v-model="correctForm.reason" data-testid="correct-reason" required placeholder="例如：厂商公告确认 2.x 已移除问题组件" />
        </label>
        <label class="create-field">
          <span>更正人</span>
          <input v-model="correctForm.editor" data-testid="correct-editor" required />
        </label>
        <p v-if="correctMessage" class="error-text">{{ correctMessage }}</p>
        <div class="page-actions">
          <button class="btn" type="button" @click="correctTarget = null">取消</button>
          <button class="btn primary" type="submit" data-testid="correct-submit">确认更正并生成新一轮依据</button>
        </div>
      </form>
    </div>

    <footer class="page-foot">
      <span v-if="actionMessage" class="error-text" data-testid="review-message">{{ actionMessage }}</span>
      <span>复核数据与依据轮次保存在本机浏览器，支持多窗口同时打开并自动同步。</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'

import {
  basisForVuln,
  onBasisChange,
  onRequestsChange,
  type PatchRequest,
} from '@/data/review-store'
import type { EntryRow } from '@/data/types'
import {
  allRequests,
  buildDepReview,
  buildEvidenceText,
  correctVulnRange,
  reviewPatchRequest,
  submitPatchRequest,
  type DepReview,
  type VulnEvidence,
} from '@/domain/review-service'

const route = useRoute()
const deskMode = computed(() => route.name === 'patch-desk')
const depId = computed(() => Number(route.params.depId))

const review = ref<DepReview | null>(null)
const requestsTick = ref(0)
const allRequestsList = computed<PatchRequest[]>(() => {
  void requestsTick.value
  return allRequests()
})
const actionMessage = ref('')

type ApplyTarget = {
  evidence: VulnEvidence
  packageName: string
  evidenceText: string
}
const applyTarget = ref<ApplyTarget | null>(null)
const applyForm = ref({ applicant: '', note: '' })
const applyMessage = ref('')

type CorrectTarget = { evidence: VulnEvidence }
const correctTarget = ref<CorrectTarget | null>(null)
const correctForm = ref({ newRange: '', reason: '', editor: '' })
const correctMessage = ref('')

function refresh(): void {
  actionMessage.value = ''
  if (!deskMode.value && Number.isFinite(depId.value)) {
    review.value = buildDepReview(depId.value)
  }
  requestsTick.value += 1
}

let offBasis: (() => void) | null = null
let offRequests: (() => void) | null = null
onMounted(() => {
  refresh()
  offBasis = onBasisChange(refresh)
  offRequests = onRequestsChange(refresh)
})
onUnmounted(() => {
  offBasis?.()
  offRequests?.()
})

function countByStatus(status: PatchRequest['status']): number {
  return allRequestsList.value.filter((request) => request.status === status).length
}

function currentRevision(request: PatchRequest): number {
  return basisForVuln(request.vulnId)?.revision ?? request.basisRevision
}

function isStale(request: PatchRequest): boolean {
  return currentRevision(request) > request.basisRevision
}

function statusBadge(status: string): string {
  if (status === '已证实受理') return 'badge badge-green'
  if (status === '归属待核实') return 'badge badge-yellow'
  if (status === '办理中') return 'badge badge-blue'
  return 'badge badge-gray'
}

function severityBadge(severity: string): string {
  if (severity === '严重' || severity === '高危') return 'badge badge-red'
  if (severity === '中危') return 'badge badge-yellow'
  return 'badge badge-blue'
}

function openApply(evidence: VulnEvidence): void {
  if (!review.value?.dep) return
  applyMessage.value = ''
  applyForm.value = { applicant: String(review.value.dep['经手编辑'] ?? ''), note: '' }
  applyTarget.value = {
    evidence,
    packageName: review.value.packageName,
    evidenceText: buildEvidenceText(evidence, review.value.dep as EntryRow),
  }
}

function submitApply(): void {
  if (!applyTarget.value || !review.value?.dep) return
  const result = submitPatchRequest({
    depId: Number(review.value.dep.id),
    vulnId: Number(applyTarget.value.evidence.vuln.id),
    applicant: applyForm.value.applicant,
    note: applyForm.value.note,
  })
  if (!result.ok) {
    applyMessage.value = result.message
    return
  }
  applyTarget.value = null
  refresh()
  actionMessage.value = result.message
}

function openCorrect(evidence: VulnEvidence): void {
  correctMessage.value = ''
  const latest = evidence.basis.history[evidence.basis.history.length - 1]
  correctForm.value = {
    newRange: latest?.range ?? '',
    reason: '',
    editor: String(evidence.vuln['经手编辑'] ?? ''),
  }
  correctTarget.value = { evidence }
}

function submitCorrect(): void {
  if (!correctTarget.value) return
  const result = correctVulnRange({
    vulnId: Number(correctTarget.value.evidence.vuln.id),
    newRange: correctForm.value.newRange,
    reason: correctForm.value.reason,
    editor: correctForm.value.editor,
  })
  if (!result.ok) {
    correctMessage.value = result.message
    return
  }
  correctTarget.value = null
  refresh()
  actionMessage.value = result.message
}

function decide(requestId: number, action: '开始办理' | '证实受理' | '标记归属待核实'): void {
  const result = reviewPatchRequest({ requestId, action, decisionNote: '' })
  actionMessage.value = result.message
  refresh()
}
</script>

<style scoped>
.card {
  background: #fff;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 14px;
}
.review-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
}
.review-header h3 {
  margin: 0 0 6px;
}
.review-verdict {
  border-radius: 10px;
  padding: 12px 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.verdict-hit {
  background: #fee2e2;
  color: #991b1b;
}
.verdict-clear {
  background: #dcfce7;
  color: #166534;
}
.sibling-list {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  list-style: none;
  margin: 8px 0 0;
  padding: 0;
}
.section-title {
  margin: 18px 0 10px;
}
.evidence-card {
  border-left-width: 4px;
}
.evidence-hit {
  border-left-color: #dc2626;
}
.evidence-miss {
  border-left-color: #16a34a;
}
.evidence-head {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.evidence-head .badge {
  margin-left: 6px;
}
.evidence-dl {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 8px;
  margin: 0 0 10px;
}
.evidence-dl dt {
  font-size: 12px;
  color: var(--muted);
}
.evidence-dl dd {
  margin: 2px 0 0;
  font-size: 13px;
}
.judge-text {
  background: #f8fafc;
  border-radius: 6px;
  padding: 8px 10px;
  font-size: 13px;
  margin: 8px 0;
}
.revision-details {
  margin: 8px 0;
}
.revision-list {
  margin: 8px 0 0;
  padding-left: 20px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.revision-list li {
  display: flex;
  gap: 8px;
  align-items: baseline;
  flex-wrap: wrap;
  font-size: 13px;
}
.evidence-actions {
  display: flex;
  gap: 8px;
  margin-top: 10px;
}
.request-mini-list {
  margin: 10px 0 0;
  padding-left: 18px;
  font-size: 13px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.evidence-box {
  white-space: pre-wrap;
  font-family: "IBM Plex Mono", "Fira Code", monospace;
  font-size: 12px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px;
  margin: 0 0 6px;
}
.evidence-cell {
  min-width: 260px;
  max-width: 420px;
}
.evidence-textarea {
  width: 100%;
  font-family: "IBM Plex Mono", "Fira Code", monospace;
  font-size: 12px;
  border: 1px solid #9eafa4;
  border-radius: 6px;
  padding: 8px;
  resize: vertical;
}
.muted {
  color: var(--muted);
}
.small {
  font-size: 12px;
}
</style>
