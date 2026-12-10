# 构建溯源审查台

登记构建产物溯源，核对编译版本中的依赖列表与签名摘要。

界面使用 Vue 3 + Vite + TypeScript。业务数据由
`frontend/src/data/` 下的本地数据层提供：首次打开用示例数据播种，之后的登记、筛选与状态流转
结果都持久化在浏览器 `localStorage` 里，刷新或重开浏览器都还在。dev server 已关掉自动打开页面，
启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端（唯一运行单元）
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/domain/           每个模块独立数据计算与状态逻辑
│   ├── src/api/local-service.ts   本地数据服务：列表、筛选、动作流转、导出
│   ├── src/data/             模块元数据 / 示例数据 / localStorage 持久化
│   └── vite.config.ts        dev server 配置（open: false，无 /api 代理）
├── .gitignore
└── docker-compose.yml
```

## 启动

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，需要自己访问。

生产构建：

```bash
cd frontend
npm run build
```

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 构建产物 | `artifact` | 构建产物 | 产物路径、编译版本、签名摘要 |
| 依赖清单 | `dep` | 依赖清单 | 包名、安装版本、许可类型（行内「版本复核」入口） |
| 锁定文件 | `lock` | 锁定文件 | 文件路径、锁定算法、锁定版本 |
| 许可证审计 | `license` | 许可证审计 | 许可名称、使用范围、合规判定 |
| 漏洞记录 | `vuln` | 漏洞记录 | 漏洞编号、受影响包、受影响版本、严重等级 |
| 补丁管理 | `patch` | 补丁管理 | 补丁编号、目标版本、应用时刻（含「补丁申请办理台」入口） |
| 构建配置 | `config` | 构建配置 | 配置键、配置值、生效环境 |
| 流水线记录 | `pipeline` | 流水线记录 | 运行编号、触发人、执行时长 |
| 签名验证 | `sign` | 签名验证 | 签名对象、签名算法、验证结果 |
| 环境变量 | `env_var` | 环境变量 | 变量键、脱敏值、注入方式 |
| 镜像层 | `docker` | 镜像层 | 层摘要、创建指令、层体积 |
| 构建缓存 | `cache2` | 构建缓存 | 缓存键、命中次数、失效规则 |
| 回滚记录 | `rollback` | 回滚记录 | 回滚版本、原版本号、回滚原因 |
| 构建标签 | `tag` | 构建标签 | 标签名称、绑定提交、创建时刻 |
| 构建监控 | `monitor` | 构建监控 | 监控项、阈值、当前值 |
| 审计日志 | `audit` | 审计日志 | 操作人、操作名称、操作时刻 |
| 密钥扫描 | `secrets` | 密钥扫描 | 扫描对象、命中规则、处理方式 |
| 部署验证 | `deploy` | 部署验证 | 部署环境、验证脚本、通过标记 |

## 依赖版本漏洞复核

跨模块关联按「包名 + 实际安装版本 vs 漏洞受影响版本范围」判定，同名包的不同安装版本
分别计数，不再因为包名相同而把两条依赖都算作关联漏洞包。

- 入口：依赖清单每行的「版本复核」链接（路由 `/dep/:depId/review`）；补丁管理页头部的
  「补丁申请办理台」（路由 `/patch/desk`）。
- 复核页是路由级懒加载（动态 `import()` 独立 chunk 与独立 CSS）；普通登记/列表流程只引用
  `src/domain/version-range.ts` 的纯函数，不会提前加载复核页面与复核数据层资源。
- 漏洞的「受影响版本」支持精确版本、通配（`1.x`）、比较符（`>=1.0.0 <2.0.0`，逗号表示「或」）；
  表达式缺失或非法时结论是「无法确认归属」，不会默认命中。
- 更正受影响范围会开启新一轮依据并保留全部历史轮次；补丁申请快照记录提交时的依据轮次，
  已开始的办理不被后来的更正改写，页面会标注「依据已更新至第 N 轮」。
- 补丁办理台只证实能被当前依据证实的目标版本；无法确认归属的申请标记「归属待核实」并保留可复核。
- 复核数据使用独立 localStorage 键：`build-trace-desk:review:vuln-basis`（依据轮次）与
  `build-trace-desk:review:patch-requests`（补丁申请），并通过 `storage` 事件做跨窗口同步。
- 场景验证：`cd frontend && npm run verify:review`（esbuild 临时打包后在 Node 中跑端到端用例）。

## 约定

- 所有模块共享 `frontend/src/views/WorkbenchView.vue|tsx`，读写统一走
  `frontend/src/api/local-service.ts`。
- 字段、状态、动作与流转目标集中在 `frontend/src/data/modules.ts`；示例数据在
  `frontend/src/data/seed.ts`。
- 状态流转由 `local-service.ts` 统一落盘，模块级字段校验和动作规则在
  `frontend/src/domain/<模块>.ts`，共享页面不写业务判断。
- 想回到初始数据：清掉浏览器里 `build-trace-desk:entries` 这一项，或调用 `resetModule(模块)`；
  版本复核的依据轮次与补丁申请另存在 `build-trace-desk:review:*` 两个键下，需一并清除。
