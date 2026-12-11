# IDA-PRO-AGENT

[English](./README.md) | [简体中文](./README.zh-CN.md)

支持 Windows 和 Linux 的 MCP 网关，用于管理 IDA Pro 会话，并转发下游 `ida_mcp` 工具与资源。

## 依赖与安装

- Python 3.11 或更高版本，以及 IDA Pro。Windows 使用 `ida.exe`、`idat.exe`，Linux 使用 `ida`、`idat`。
- 无头会话要求 IDA 9.4 或更高版本提供的 `ida_kernwin.serve`；较早版本可使用图形界面。
- 单独安装上游 [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) 及 IDA 插件。

```powershell
pip install -e .
pip install https://github.com/mrexodia/ida-pro-mcp/archive/refs/heads/main.zip
ida-pro-mcp --install
```

安装插件后重启 IDA 和 MCP 客户端。`autorun.py` 从 IDA 用户插件目录加载 `ida_mcp`。

## 本地模式

```powershell
python -m ida_pro_agent --ida-install-dir 'C:\Program Files\IDA Pro 9.4'
```

默认使用 `stdio`，标准输出专用于 MCP 消息。仓库同时提供 `ida-pro-agent.cmd` 启动脚本。

MCP 客户端配置示例：

```json
{
  "mcpServers": {
    "ida_pro_agent": {
      "command": "python",
      "args": ["-m", "ida_pro_agent", "--ida-install-dir", "C:\\Program Files\\IDA Pro 9.4"]
    }
  }
}
```

本地模式使用绝对路径。调用 `ida_create_idb` 时指定 `input_path` 和 `output_path`，完成后将数据库路径传给 `ida_open_idb`。本地会话默认使用图形界面。

本地模式也支持 HTTP：

```powershell
python -m ida_pro_agent --transport streamable-http --host 127.0.0.1 --port 8765 --ida-install-dir 'C:\Program Files\IDA Pro 9.4'
```

## 服务端模式

在 IDA 所在主机编辑 `ida-pro-agent.toml`：

```toml
[server]
host = "0.0.0.0"
port = 8765
idb_dir = "./idb"
headless = true

[ida]
install_dir = 'C:\Program Files\IDA Pro 9.4'
```

```powershell
python -m ida_pro_agent --server --config .\ida-pro-agent.toml
```

客户端连接 `http://<服务器地址>:8765/mcp`。相对 `idb_dir` 根据配置文件所在目录解析。服务端文件操作使用该目录内的相对路径，文件访问限制在此目录内。`ida_create_idb` 自动在目录根部保存 `<输入文件名主干>.i64`，也可通过 `output_path` 指定子目录或 `.idb` 扩展名。默认复用已有数据库，`overwrite=true` 时重新创建。

服务端默认使用 `idat` 无头运行。将 `headless` 设置为 `false`，即可使用 `ida` 图形界面。Windows 上的程序名带 `.exe` 扩展名。

认证为可选功能。在 TOML 中设置 `server.token` 或设置环境变量 `IDA_PRO_AGENT_TOKEN` 后，客户端发送 `Authorization: Bearer <令牌>`。环境变量优先。未设置令牌时，已连接客户端可管理文件并执行下游 IDA 工具，服务应仅供可信客户端访问；跨不可信网络使用时，应通过反向代理提供 HTTPS。

## MCP 调用流程

1. 首先调用 `ida_get_config`，读取 `mode`、`headless`、`idb_directory`、`path_format`、`create_output_path_required`、`create_execution`、`create_status_tool` 和传输分块大小。
2. 服务端模式使用 `ida_list_files` 浏览目录，通过 `ida_upload_file` 上传二进制文件。
3. 调用 `ida_create_idb`，立即获得 `job_id` 和目标数据库路径。
4. 使用 `job_id` 调用 `ida_get_create_status`，直到 `status` 为 `completed` 或 `failed`。
5. 使用 `ida_open_idb` 打开已完成的数据库。
6. 使用 `ida_list_remote_tools` 查看工具，再通过 `ida_call_remote_tool` 和资源接口执行操作。
7. 调用 `ida_close_session` 并设置 `save=true`，保存并关闭会话；使用 `ida_download_file` 下载数据库。

打开数据库时自动恢复已保存的 `.i64`/`.idb` 版本。若存在中断会话遗留的文件，会先将数据库及其 `.id0`、`.id1`、`.id2`、`.nam`、`.til` 文件复制到同级恢复目录，并通过 `launch.recovery_backup_path` 返回该目录路径；未保存的修改保留在该副本中。图形界面加载完成后恢复正常交互。

服务端创建参数示例：

```json
{"input_path": "uploads/sample.bin"}
```

状态查询返回 `queued`、`running`、`completed` 或 `failed`，以及时间记录、`elapsed_sec`、`log_tail`（最近最多 8 KiB 日志）、`result` 和 `error`。创建任务依次执行，默认不设置分析时限，可通过正数 `timeout_sec` 限制每次 IDA 创建尝试的运行时间。任务记录保存在网关进程内，客户端断开后可重新连接并继续查询；创建期间需保持网关运行，重启网关后任务记录失效。

文件使用 Base64 分块传输，每块最多 1 MiB。首次上传使用 `offset=0`，随后使用返回的 `next_offset` 追加；覆盖已有文件需在首块设置 `overwrite=true`。下载根据 `next_offset` 继续，直到 `eof=true`。文件操作会保护已知活动会话的数据库，以及待执行、执行中的创建任务使用的文件。删除目录要求目录为空。

## MCP 工具

| 工具 | 用途 |
| --- | --- |
| `ida_get_config` | 查询工作模式、路径规则、启动方式和创建流程。 |
| `ida_list_files` | 浏览文件与目录，支持 `offset`、`limit` 分页。 |
| `ida_create_directory` | 创建目录及缺失的父目录。 |
| `ida_move_file` | 移动或重命名文件、目录，目标位置必须为空。 |
| `ida_delete_file` | 删除文件或空目录。 |
| `ida_upload_file` / `ida_download_file` | Base64 分块上传、下载。 |
| `ida_create_idb` | 提交后台数据库创建任务。 |
| `ida_get_create_status` | 查询创建状态、近期日志和最终结果。 |
| `ida_open_idb` | 打开数据库并按需选择会话。 |
| `ida_list_sessions` / `ida_scan_sessions` | 列出已知会话，或扫描端口发现会话。 |
| `ida_connect_streamable_http` | 连接已有下游 MCP 地址。 |
| `ida_use_session` | 为当前客户端选择活动会话。 |
| `ida_get_active_session` / `ida_clear_active_session` | 查询或清除活动会话选择。 |
| `ida_close_session` | 按需保存数据库并终止 IDA。 |
| `ida_list_remote_tools` | 列出下游工具。 |
| `ida_list_remote_resources` / `ida_list_remote_resource_templates` | 列出下游资源及模板。 |
| `ida_read_remote_resource` | 读取下游资源。 |
| `ida_call_remote_tool` | 调用下游工具。 |

存在多个会话时应明确选择。会话引用支持会话编号、PID、端口、URL、数据库路径、数据库文件名或唯一模块名。

## 命令行参数

| 参数 | 默认行为 |
| --- | --- |
| `--server` | 默认本地模式，指定后使用服务端模式和 HTTP。 |
| `--config` | 服务端默认读取当前目录的 `ida-pro-agent.toml`。 |
| `--transport` | 本地为 `stdio`，服务端为 `streamable-http`。 |
| `--host` / `--port` | 本地为 `127.0.0.1:8765`；服务端使用配置值，缺省为 `0.0.0.0:8765`。 |
| `--ida-install-dir` | 依次使用 `[ida].install_dir`、`IDA_INSTALL_DIR`、内置路径 `E:\IDA_Pro\IDA9.3`。 |
| `--autorun-script` | 打包的 `ida_pro_agent/autorun.py`。 |
| `--default-ida-host` | `127.0.0.1`。 |
| `--default-ida-port` | `13337`。 |
| `--default-ida-port-span` | 起始端口之后的 100 个端口。 |

命令行中的安装目录、HTTP 设置优先于配置文件。会话管理无需配置搜索目录，启动时读取指定数据库旁的 `<数据库>.mcp.json` 清单，也支持通过 IDA 端口范围发现会话。

## Linux Docker 部署

在项目根目录的 `ida-linux` 中放置以下四个文件，将 Linux x64 安装程序重命名为 `installer.run`：

```text
ida-linux/
  installer.run
  idapro.hexlic
  libida.so
  libida32.so
```

构建会接受安装程序随附的 IDA 许可条款。在项目根目录执行：

```console
docker compose up -d --build
```

服务配置位于 `docker/ida-pro-agent.toml`。容器默认无头运行，数据库保存在 `ida-data` 卷的 `/data/idb`，客户端连接 `http://<服务器地址>:8765/mcp`。认证令牌使用环境变量 `IDA_PRO_AGENT_TOKEN`，可以留空。

## 测试

```powershell
python -m unittest discover -s tests
```

设置以下环境变量后，会同时运行使用真实 IDA 的上传、创建、查询、打开、工具转发、保存、关闭和下载测试：

```powershell
$env:IDA_PRO_AGENT_TEST_INSTALL_DIR = 'C:\Program Files\IDA Pro 9.4'
python -m unittest discover -s tests
```
