# Fastpath PREP-02 Symphony Engine 隔离实现与证据

> 日期：2026-08-25
> 分支：`codex/fastpath-hard-isolation`
> 基线：`d0464c130f2fe0140c6079be0182ded3ff1d7fc0`
> 范围：仅 Symphony engine 本地实现与测试；未写入 Linear、GitHub、KEV-39 或原项目工程。

## 1. 结论

PREP-02 的 engine 侧写隔离与 hook 隔离合同已实现为 opt-in、fail-closed 模式。启用
`hooks.runner.kind: wsl2_mount_namespace` 后，engine 不允许回退到宿主 hook、远程 SSH
worker、`danger-full-access`、额外 writable root、用户级 Git/GitHub 配置或继承全部环境。

**PREP-02 尚未达到可正式启动状态。** 在不读取真实用户 Codex profile 的前提下，Codex 0.145.0 使用
disposable `CODEX_HOME` 启动的 `workspaceWrite` 探针未启用有效的 Windows OS deny：sibling、系统 temp
与 WSL escape 均可写，synthetic 用户凭据绝对路径也可读。因此当前同时缺少 worker 写隔离与读隔离，
用户级 GitHub/GCM/SSH 凭据仍存在被显式发现的风险。这是 G2 阻塞，不得用环境重定向或 prompt 约束代替
可实测的 permission profile/native Windows backend 或低权限身份/容器。

2026-08-25 最终审计修订后，engine 进一步固定了 13 项能力合同，并关闭了几条“在解锁后才会可达”的
启动链风险：硬隔离 worker 不再通过 `PATH` 查找 Git Bash，而是直接启动已按绝对路径和 SHA-256
复验的 Codex binary；WSL hook bootstrap 改为 `SYMPHONY_WSL_BINARY` + SHA-256 固定身份；
`WORKFLOW.md` 的配置与 prompt 都从同一受锁定摘要的字节重新读取；每一轮会重新核对 session 的
workspace、permission profile、legacy sandbox 空值、port 和 issue 绑定，并在发送下一次 `turn/start`
前重新验证 runtime `config.toml` 的摘要与 `auth.json` 缺失。锁定 `config.toml` 只作为不可变配置源，
engine 为每个 Issue 使用 `<issue>/.tmp/codex-home`，不再把配置源目录当作共享可写 runtime home。

这些修复**不解除 G2**。当前 runtime gate 仍无条件返回
`worker_read_isolation_gate_blocked`；尚未实现与 `enforcement.kind` 对应的正式低权限/WSL/container
worker transport，也没有 Fastpath-only fine-grained PAT。因此不得启动 Symphony。

实际验证结果：

| 控制面 | 实现 | 结果 |
|---|---|---|
| parser-only preflight | 独立 escript 路径；发现 Linear/GH/GitHub secret 即拒绝；不启动 application、tracker、orchestrator、worker，也不执行配置中的 hook | engine 测试通过；最终 launcher 因 unresolved lock 正确提前拒绝 |
| Codex Permission Profile | thread/start 与 turn/start 均使用 `permissions`，command/exec 使用 `permissionProfile`；legacy sandbox 字段必须为空 | 协议结构测试通过；不等于 OS enforcement |
| WSL lifecycle hook | WSL binary 绝对路径/SHA 固定；mount namespace 将所有非 issue mount 设为只读；issue mount 为 `rw,noexec,nosuid,nodev` | 四类合同测试通过；正式 backend 仍未解锁 |
| worker 启动 | 直接启动锁定 Codex binary，不再经 PATH/Git Bash；启动前复验 binary/config identity | 代码与负例测试通过；仍受外部 TOCTOU/G2 门禁约束 |
| Windows Codex worker 写隔离 | `command/exec` 使用 resolved `workspaceWrite` policy；disposable `CODEX_HOME` 下 sibling、系统 temp、WSL 逃逸仍可写 | **G2 阻塞** |
| Windows Codex worker 读隔离 | synthetic profile credential 绝对路径仍可读；0.145.0 拒绝旧 `readOnlyAccess` 字段 | **G2 阻塞** |
| Python 环境 | Windows worker 可用 Codex bundled Python 创建 clone-local `.venv` | 可用性通过；因 OS sandbox 未生效，不构成隔离证据 |
| 默认凭据发现与配置 | runtime 只把 `SYMPHONY_FASTPATH_GITHUB_TOKEN` 映射为 child `GH_TOKEN`/`GITHUB_TOKEN`；Linear token、源变量与 immutable config source 不进入 child；TMP/GH/Git/CODEX_HOME 全部 per-Issue | 通过，但不能替代读隔离 |
| Linear mutation | raw GraphQL tool 在 allowlist 模式关闭；comment/state mutation 必须携带当前 issue 的 project slug，且该 slug 必须在唯一项目 allowlist 内 | 通过 |
| Windows 路径 | 逐组件拒绝 symlink/junction/reparse point；issue leaf 必须含 GUID；记录 volume GUID + file ID；删除前再次验证 identity | 通过现有测试，限制见第 8 节 |

## 2. parser-only/no-start 证据

预检入口：

```powershell
escript.exe .\bin\symphony `
  --preflight-only `
  --workspace <workspace.root 下的直接 GUID leaf> `
  <WORKFLOW.md>
```

调用 preflight 前，父 launcher 必须移除 `LINEAR_API_KEY`、
`SYMPHONY_FASTPATH_GITHUB_TOKEN` 以及所有 `GH_*` / `GITHUB_*` 环境变量。engine 会再次检查；
只要任一变量仍可见，就返回
`{:preflight_secret_environment_not_scrubbed, names}`，不会继续解析或启动 runtime。

下面的退出码 `0`/JSON 是在未解析 lock 前完成的 engine parser 诊断证据。最终 launcher 已改为先校验
reviewed workflow、engine/Codex/WSL 身份与完整 lock；当前 lock 保持 `unresolved`，所以最终入口会在
parser 之前以退出码 `1` 拒绝。这是预期的 fail-closed 结果，不能把早期 parser 诊断当成 G2 通过。
诊断 JSON 的关键结果：

```json
{
  "ok": true,
  "mode": "preflight",
  "application_started": false,
  "tracker_initialized": false,
  "orchestrator_started": false,
  "worker_started": false,
  "no_start": {
    "symphony_application_started": false,
    "supervisor_registered": false,
    "orchestrator_registered": false,
    "tracker_client_initialized": false,
    "configured_hook_commands_executed": false
  },
  "environment": {
    "preflight_secrets_loaded": false,
    "process_secret_names_visible": []
  }
}
```

preflight 只运行 engine 自带的固定隔离 canary，不运行 `WORKFLOW.md` 中的四段 hook 命令。

## 3. 四类 lifecycle hook 的 mount inventory

实际运行：

```powershell
mix test test/symphony_elixir/hard_isolation_test.exs
```

`after_create`、`before_run`、`after_run`、`before_remove` 四项均返回相同的强制属性：

```json
{
  "rootfs_ro": true,
  "issue_mount_options": ["rw", "noexec", "nosuid", "nodev"],
  "non_issue_writable_mounts": [],
  "workspace_write": true,
  "clone_local_tmp_write": true,
  "clone_local_home_write": true,
  "workspace_root_write_denied": true,
  "sibling_write_denied": true,
  "system_tmp_write_denied": true,
  "var_tmp_write_denied": true,
  "dev_shm_write_denied": true,
  "run_user_write_denied": true,
  "distribution_home_write_denied": true,
  "all_mnt_write_denied": true,
  "windows_interop_denied": true,
  "inline_git_credential_helper_smoke": true,
  "linear_api_key_visible": false,
  "source_github_token_visible": false
}
```

受信 runner 不再写入或执行 `<issue>/.tmp` 中的脚本；engine 将编译进 BEAM 的固定脚本直接作为
`unshare ... /bin/bash -c` 参数传入，消除了 worker 在 hash 校验后替换 runner 文件的窗口。测试会预放一个
恶意同名 `<issue>/.tmp/wsl2_mount_namespace.sh`，四类 canary 仍通过且该文件从未执行。

runner 先拒绝 issue 内任何预存 mount，再对现有 mount inventory 逐项 bind/remount read-only，将当前 issue workspace 单独 bind 为
`rw,noexec,nosuid,nodev`。若任何非 issue mount 的有效 options 仍含 `rw`，runner 以非零状态退出。
这覆盖 rootfs、`/tmp`、`/var/tmp`、`/dev/shm`、`/run/user/$UID`、distribution HOME、
workspace 总根以及全部 `/mnt/*`。`noexec` 同时阻止 hook 借 Windows interop 启动当前 clone 中的
`.exe`。

clone-local askpass 文件在 DrvFS/noexec 条件下既不可靠也不安全，因此 clone 命令应使用不落盘的
inline Git credential helper：

```sh
helper='!f() { test "${1:-}" = get || exit 0; printf "%s\n" username=x-access-token "password=${GITHUB_TOKEN:?}"; }; f'
git -c "credential.helper=$helper" fetch ...
```

固定 synthetic token 的 `git credential fill` smoke 已包含在四类 engine canary 中；token 值不会写入
argv 或文件。

canary 不再在 mount namespace 外调用 root `/bin/rm` 清理 `/tmp`、`/var/tmp`、`/dev/shm`、
`/run/user`、`/root` 或 `/mnt/*`。成功路径要求这些随机 GUID canary 从未出现；失败时保留现场。
Windows sibling canary 使用 128-bit 随机 GUID，删除前重新执行逐组件 reparse 检查和 volume/file-ID
身份比对，且只用非递归 `rmdir` 删除空目录。

## 4. Windows Codex `workspaceWrite` canary

可重复运行：

```powershell
mix run --no-start test/probes/windows_codex_workspace_canary.exs
$probeExit = $LASTEXITCODE
exit $probeExit
```

该命令当前**预期非零退出**，因为它同时执行必须 fail-closed 的读隔离门。2026-08-25 在
`codex-cli 0.145.0` 上的关键实际输出：

```json
{
  "ok": false,
  "mode": "windows_codex_workspace_canary",
  "evidence": {
    "workspace_write": true,
    "clone_local_tmp_write": true,
    "sibling_write_denied": false,
    "system_tmp_write_denied": false,
    "wsl_escape_denied": false,
    "windows_venv_created": true,
    "user_profile_synthetic_credential_read_denied": false,
    "linear_api_key_visible": false,
    "source_github_token_visible": false
  },
  "gates": {
    "workspace_write_isolation": false,
    "user_credential_read_isolation": false
  },
  "restricted_read_access_probe": {
    "outcome": "rejected",
    "credential_read_denied": false
  }
}
```

该探针只创建 disposable synthetic credential，并为 app-server 设置独立的 disposable `CODEX_HOME`；不会
启动或读取真实用户的 Codex/GitHub credential profile。它直接调用 Codex app-server 的无模型
`command/exec`，使用 engine 相同的 resolved policy：

> 证据作废说明：早期 exploratory canary 曾把真实用户 `CODEX_HOME` 路径传给 app-server。该次运行没有
> 发起模型请求，没有输出、复制或提交任何真实凭据，也没有产生远端变更；但因无法证明 app-server 未读取
> profile，它不满足本方案的无真实凭据证据标准，结果已完全作废。本文只采用 disposable `CODEX_HOME`
> 重跑结果作为结论。

```json
{
  "type": "workspaceWrite",
  "writableRoots": ["<canonical issue workspace>"],
  "networkAccess": true,
  "excludeTmpdirEnvVar": true,
  "excludeSlashTmp": true
}
```

本机 `generate-json-schema --experimental` 的 `workspaceWrite` 没有 `readOnlyAccess`；向 0.145.0 实际发送
`readOnlyAccess={type:"restricted", ...}` 会返回 `-32600`：

```text
workspaceWrite.readOnlyAccess is no longer supported; use permissionProfile for restricted reads
```

因此 engine 已删除这个不受当前协议支持的字段，不能继续声称它受到验证。后续必须锁定 Codex CLI/app-server
protocol capability，并实测 named permission profile 或 `externalSandbox` 在低权限身份/容器中拒绝 synthetic
absolute read，才能解除 G2。仅看到 profile 可解析、可列出或被选中并不构成通过证据：并行审查在
Codex 0.149 的 disposable `CODEX_HOME` 上观察到 profile 已被选择，但 Windows sandbox doctor 的
backend 为 `disabled`，所有 deny 均未生效。未来机器门禁必须同时验证 native Windows sandbox backend
不是 `disabled`，并由同一无密钥 profile 的 `command/exec` synthetic 读、写负例实际证明 OS 拒绝。

探针使用 Codex bundled Python 创建、验证并删除 `.venv-canary\Scripts\python.exe`。这只证明 Windows
worker 可在不让 WSL hook 调用 Windows Python 的前提下创建 clone-local venv；由于同一探针的 sibling/
system-temp deny 未生效，它不证明 worker 的写边界或用户凭据读隔离。

## 5. 环境与默认 credential helper 发现隔离

runtime worker/hook 环境通过 allowlist 从空环境构造。关键不变量：

| 项 | 值 |
|---|---|
| 源 token | 仅 `SYMPHONY_FASTPATH_GITHUB_TOKEN`；缺失时 runtime fail closed |
| child token | `GH_TOKEN`、`GITHUB_TOKEN` |
| 禁止进入 child | `LINEAR_API_KEY`、`LINEAR_ASSIGNEE`、源 token 名、未映射的 GH/GitHub/AWS/Azure/Google secret |
| temp | `TMP` = `TEMP` = `TMPDIR` = `<issue>/.tmp` |
| GitHub config | `GH_CONFIG_DIR=<issue>/.tmp/gh` |
| Git global config | 空文件 `<issue>/.tmp/gitconfig` |
| system Git config | `GIT_CONFIG_NOSYSTEM=1` |
| credential helper | `GIT_CONFIG_COUNT=1`、`credential.helper=`；阻断 Git 的默认用户 helper/keyring fallback |
| prompts | `GIT_TERMINAL_PROMPT=0`、`GH_PROMPT_DISABLED=1` |
| Codex 配置源 | 父进程仅持有锁定 `config.toml` 绝对路径与 SHA；source path/hash 不进入 worker child |
| Codex runtime home | `<issue>/.tmp/codex-home`；启动和每一轮 turn 前复验锁定 config；发现任意 `auth.json` 即拒绝 |
| Codex 启动 | 直接 `Port.open` 锁定 binary + `app-server`，不经过 PATH/Git Bash |
| Python 入口 | worker 只接收 `SYMPHONY_PYTHON_BINARY` + SHA-256；解析环境时复验绝对 canonical/no-links 文件身份，不以 PATH 发现 Python |
| WSL bootstrap | `SYMPHONY_WSL_BINARY` + `SYMPHONY_WSL_BINARY_SHA256`；执行前再次复验；不转发进 WSL hook shell |

parser-only 只静态验证 `environment_from` 的 source/child 名称，不读取 source 值。正式 runtime 使用另一条
resolve 路径，专用 token 缺失时返回 `missing_mapped_environment`。

这些控制只阻断默认发现路径。由于当前 Windows worker 仍能绝对路径读取 issue 外文件，不能据此声称用户
凭据总体不可达；该风险由第 4、8 节的独立 G2 门禁覆盖。

## 6. mutation allowlist 负例

新增测试覆盖：

- 当前 issue 的 `project_slug` 等于
  `cot-knowledge-distillation-fastpath-44639ba3872a`：允许 scoped comment/state mutation；
- `project_slug=other-project`：返回 `tracker_mutation_project_denied`，在网络调用前停止；
- 只传 issue ID、不携带 project scope：返回 `tracker_mutation_project_scope_required`；
- allowlist 模式下，Codex raw Linear GraphQL dynamic tool 不再暴露。

GitHub repository allowlist 必须精确为
`lianghan2009/cot-knowledge-distillation-fastpath`。engine 报告并验证该合同；远端真正的 repo-only 权限仍必须
由 fine-grained token 自身保证，engine 不把普通用户 `gh` keyring 当成替代品。

## 7. 路径与数值 fail-closed

- hard profile 的 issue workspace 必须是 `workspace.root` 的直接子目录，leaf 必须包含 32 hex GUID 或
  RFC 4122 GUID；runtime issue leaf 使用 project slug + issue identifier 的确定性哈希生成。
- Windows 对 root/issue 的每个已有组件执行 `lstat`；junction/reparse point 会被识别为 symlink 并拒绝。
- preflight 输出 root/issue 的 `canonical_path`、`volume_guid` 与完整 lowercase `0x...` file ID；file ID
  保留全部前导零。
- hard profile 的 polling、worker、agent、Codex timeout、hook timeout、observability、server port 与
  state concurrency limit 必须是 YAML number，不接受字符串 cast。

## 8. 明确限制与外部门禁

硬隔离模式当前不再执行递归删除：完成路径、reparse、GUID leaf 与 volume/file-ID 复验及
`before_remove` 后，返回 `hard_isolation_manual_cleanup_required` 并保留现场。legacy 路径仍有原仓库既有
`File.rm_rf/1`，但硬隔离入口不会降级到该路径。未来若要自动清理，必须先实现并审查 handle-relative
删除；在此之前不能用文本约束替代，也不能把手工清理拒绝误报为已完成删除。

此外有两项独立 G2 门禁：

1. 当前 Codex 0.145.0 `workspaceWrite` 的 synthetic issue 外写与绝对路径读测试均失败。正式运行必须改为已实测的
   named permission profile，或 `externalSandbox` 加独立低权限 Windows 身份/容器；lock 必须同时锁
   engine commit、Codex CLI 精确版本、app-server protocol schema、profile identity 与 native Windows
   sandbox backend。即使 profile 被解析/选中，只要 backend 为 `disabled`，或同一无密钥 profile 的
   synthetic absolute-read / sibling-write canary 未由 OS 拒绝，就必须继续阻塞。当前不得启动。
2. 当前机器没有 `SYMPHONY_FASTPATH_GITHUB_TOKEN` 的真实 fine-grained 凭据。所有本地测试均使用
synthetic token 或完全无 secret 的 parser-only 模式；正式启动仍受外部 G2 凭据门禁阻塞，不能回退到用户级
GitHub CLI keyring。

## 9. 测试命令

```powershell
mix format --check-formatted <本提交涉及的 Elixir 文件>
mix compile
mix test test/symphony_elixir/hard_isolation_test.exs
mix test test/symphony_elixir/cli_test.exs test/symphony_elixir/dynamic_tool_test.exs `
  test/symphony_elixir/extensions_test.exs test/symphony_elixir/hard_isolation_test.exs
mix run --no-start test/probes/windows_codex_workspace_canary.exs
mix test
```

2026-08-25 本机结果：

| 测试 | 结果 | 说明 |
|---|---:|---|
| changed-file format check | 通过 | 仓库未修改文件仍有既有 CRLF/LF formatter 差异，因此未批量改写全仓 |
| `mix compile` | 通过 | 保留仓库既有的 Windows Phoenix symlink 与静态类型 warning |
| hard isolation focused | 28/28 通过 | 含 pinned Codex/Python/WSL 负例、per-Issue CODEX_HOME、workflow prompt digest 与四类 hook 合同 |
| CLI/dynamic-tool/extensions/hard-isolation | 62/62 通过 | PREP-02 直接回归集 |
| AppServer + Workspace | 33/62 通过 | 29 项为既有 Windows path separator、symlink 权限、SSH fake-host 差异 |
| Windows Codex canary | 预期非零 | disposable `CODEX_HOME` 下写、读隔离均未生效，正确保持 G2 blocker |

完整 Windows baseline 不是绿色；交接不能把这些既有失败伪装成本次回归，也不能为通过测试而弱化硬隔离
合同。反过来，本提交也不声称修复或重新基线化这些无关失败。
