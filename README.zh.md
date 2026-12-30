# dsh-secret-io（安全密钥输入与执行）

[English](README.md) | 中文

一个轻量、零依赖的 DeepSeek Harness（DSH `0.4.x`）插件，专注于**密钥安全录入、模板落盘与带密钥安全执行**——让密钥明文始终远离 LLM 上下文、会话日志与上游模型 API 请求。

## 效果预览

### 桌面端

![桌面端：真实对话中弹出的安全密钥密码掩码输入卡片](docs/screenshots/desktop.png)

### 移动端

![移动端窄屏：安全密钥密码掩码输入卡片](docs/screenshots/mobile.png)

## 为什么需要这个插件

当 Agent 帮你配置 MCP 服务（如秘塔搜索、Exa）、部署外部服务（如写入含 UUID 的 Xray 配置），或调用带 API Key 的脚本批量拉取数据时，你既不想把密钥明文贴进聊天，也不想手动登服务器改文件：

- **直连 DSH 原生凭据库**：前端卡片直接将密钥写入 `ctx.credentials`（`$DSH_HOME/.credentials.yaml`，`0600` 权限，POSIX `refs` 命名空间），MCP 服务（`${credential:REF}`）与模型适配器（`apiKeyEnv`）可原生消费，无需额外桥接。
- **边界清晰**：不重复建设全局凭据管理页（`.credentials.yaml` 的全局管理归 DSH 本身），仅聚焦于对话内掩码录入与受控消费。
- **零运行时依赖、无安装脚本**：纯 ESM JavaScript（`index.js` + `client.js`），审计成本极低。

## 提供的工具

| 工具 | 用途 | LLM 可见返回 |
| --- | --- | --- |
| `secret_check` | 只读检查指定凭据是否已在本地 DSH 凭据库中存储（不校验上游有效性） | 仅 `{ ref, configured, source?, writable }`（不含明文与掩码预览） |
| `secret_request` | 在当前会话底部弹出密码掩码输入卡片，由用户直接录入并保存到 DSH 凭据库 | 仅 `{ status, results: [{ ref, outcome, configured }] }` |
| `secret_render` | 单遍展开 `${credential:REF}` 模板（字面量转义为 `$${credential:REF}`），遵循 `ctx.sandboxPolicy` 与 `ctx.approval`，以 `0600` / `0640` / `0400` 权限原子写盘 | 仅 `{ ok, outputPath, bytesWritten, mode, refsUsed }` |
| `secret_exec` | 经 `ctx.shell` 在 DSH 沙箱与审批策略下执行前台或后台（`run_in_background`，原生复用 `job_output`/`job_kill`）命令，按需注入指定凭据环境变量，支持跨块流式 stdout/stderr 多形态脱敏并清理溢出 spill 文件 | 脱敏后的 stdout/stderr（或 `jobId`）、执行目录 `cwd`、脱敏计数与退出/沙箱状态 |

## 对话内密码掩码录入

当模型调用 `secret_request` 时，当前会话底部会弹出与聊天列对齐的居中卡片（同时适配桌面端与移动端窄屏）：

- 单行密钥使用原生 `type="password"`、`autocomplete="new-password"`，关闭拼写检查，并提供行内显示/隐藏眼睛切换。
- 多行密钥（如 PEM 私钥）支持掩码多行输入及非 WebKit 浏览器回退方案。
- 已配置项默认展示掩码预览且保持不变，点击 **替换** 并保存才会覆盖；点击 **取消** 绝不改动已有值。
- 切窗复制密钥时保留未提交草稿，清空或失焦自动回掩；未提交内容仅存内存，绝不写入 `localStorage` 或 `sessionStorage`。

## 带密钥安全执行（`secret_exec`）

模型需要带着 API Key 跑脚本、批量调接口或执行运维命令时，直接调用 `secret_exec` 即可，全程无需密钥经过对话：

- **显式注入 + 沙箱受控**：仅把 `refs` 声明的凭据注入子进程环境变量，阻断 `DSH_*`/`PATH`/`LD_*` 等敏感系统变量，遵循 DSH 沙箱与提权审批策略。
- **原生后台任务**：支持 `run_in_background: true`（可选 `timeoutMs` 超时终止），直接复用 `job_output`、`job_kill`、`job_list` 与任务完成通知，后台跑采集时主对话可并行继续其他工作。
- **跨块流式脱敏**：自动脱敏明文、Base64/URL/JSON 转义与多行 PEM 密钥，防流式分块边界漏网，隐藏并自动删除未脱敏 spill 文件。
- **明确的执行目录**：每次返回实际 `cwd`，并提示沙箱下 `/tmp` 非跨调用持久，产物直接落工作区。

## 安装方式

### CLI 安装

```sh
dsh plugin --profile web add dsh-secret-io
```

### Web 界面安装

打开 **插件 → 添加插件**，输入 `dsh-secret-io`（或从已配置的社区插件市场一键安装）。

## 可选配置

在 profile 的 `cordis.patch.yml` 中按需覆盖：

```yaml
- id: dsh-secret-io
  config:
    watchHoldMs: 25000
    maxFieldsPerRequest: 10
    maxExecRefs: 32
    maxSecretBytes: 131072
```

## 安全边界说明

- **防护目标**：防止密钥明文（或可能泄露前缀的掩码）进入 LLM 对话历史、会话日志、搜索缓存、工具输出或上游模型 API 请求。
- **非防护目标**：不防同 OS 用户下拥有 shell/文件读权限的 Agent 主动读取 `$DSH_HOME/.credentials.yaml`（与 `@deepseek-ai/dsh-credentials-local` 边界一致）。
- **仅限 owner 访问**：宿主路由 `/api/dsh-secret-io/{watch,submit,cancel}` 通过 `ctx.connection.fetch.register` 注册为精确路由，由 DSH 连接层强制校验 `peer.principal.kind === 'owner'`，同时校验 `Content-Type: application/json`、请求体上限并附带 `Cache-Control: no-store`。
- **沙箱收敛**：在 `workspace-write` 模式下，`secret_render` 仅允许写入 `workspaceRoot` 与已配置的 `additionalWritableRoots`（不含共享 `/tmp`），写盘前通过 `realpath` 拦截软链逃逸。
- **环境变量黑名单**：`secret_exec` 禁止注入 `DSH_*`、`PATH`、`HOME`、`SHELL`、`USER`、`LD_*`、`DYLD_*`、`NODE_OPTIONS`、`BASH_ENV`、`ENV`、`IFS`。脱敏范围仅覆盖捕获的 stdout/stderr 与截断 spill 文件，不覆盖命令自身写入磁盘的文件或外发网络请求。

## 本地测试

```sh
npm test
```

## 后续规划

- **反向安全展示（`secret_present`，规划中）**：用户向 DSH 索要已保存的密钥或含密钥的配置片段时，由模型返回句柄、前端在用户主动点击查看/复制时直接向宿主拉取展示，全程不经过 LLM。

## 开源协议

[MIT](LICENSE)
