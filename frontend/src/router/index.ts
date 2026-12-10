import { createRouter, createWebHistory } from 'vue-router'

import Overview from '@/views/Overview.vue'
import WorkbenchView from '@/views/WorkbenchView.vue'

// 版本复核页（含补丁办理台）按需加载：
// 普通模块登记/列表流程不会拉取该 chunk，只有从依赖清单进入复核或打开办理台时才加载。
const VersionReviewView = () => import('@/views/VersionReviewView.vue')

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'overview', component: Overview },
    { path: '/:moduleKey', name: 'module', component: WorkbenchView, props: true },
    {
      path: '/dep/:depId/review',
      name: 'dep-version-review',
      component: VersionReviewView,
      props: true,
    },
    {
      path: '/patch/desk',
      name: 'patch-desk',
      component: VersionReviewView,
    },
  ],
})

export default router
