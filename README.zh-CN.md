# IDA-PRO-AGENT

[English](./README.md) | [简体中文](./README.zh-CN.md)

`IDA-PRO-AGENT` 是一个面向 Windows 的独立 MCP 网关，用来管理 IDA Pro 会话，并且把下游 `ida_mcp` 服务提供的工具与资源转发给 MCP 客户端。

这个项目依赖上游 [`ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp)，仓库本身不包含该插件和对应安装步骤执行后的产物。

## 功能

- 通过 `stdio` 或 Streamable HTTP 暴露 MCP 服务
- 使用无界面 IDA 从原始二进制创建 `.i64` 或 `.idb`
- 使用打包的 `autorun.py` 启动 `ida.exe`，并等待下游 `ida_mcp` 服务上线
- 在数据库文件旁边写入会话清单，供后续发现和重连使用
- 扫描指定主机和端口范围，查找可访问的 IDA MCP 会话
- 为每个 MCP 客户端维护一个当前选中的活动会话
- 通过缓存的 HTTP 客户端转发下游工具、资源和资源模板调用

## 依赖

- Windows
- Python 3.11 或更高版本
- 包含 `ida.exe` 和 `idat.exe` 的 IDA Pro 安装目录
- 已安装上游 [`ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp)
- IDA 可以导入 `ida_mcp`

`autorun.py` 会先把 `%APPDATA%\Hex-Rays\IDA Pro\plugins` 添加到 `sys.path`，然后导入 `ida_mcp`。正常情况下，这个插件由 `ida-pro-mcp --install` 安装到可导入位置。

IDA 安装目录按以下顺序确定：

1. `--ida-install-dir`
2. `IDA_INSTALL_DIR`
3. 代码中的当前内置回退值 `E:\IDA_Pro\IDA9.3`

## 安装

先安装当前项目：

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

再安装上游 `ida-pro-mcp` 包和 IDA 插件：

```powershell
pip uninstall ida-pro-mcp
pip install https://github.com/mrexodia/ida-pro-mcp/archive/refs/heads/main.zip
ida-pro-mcp --install
```

上游文档说明，执行 `ida-pro-mcp --install` 之后，需要完整重启 IDA 和 MCP 客户端，安装结果才会生效。

在仓库根目录下，也可以直接使用附带的启动脚本：

```powershell
.\ida-pro-agent.cmd --help
```

## 启动网关

### stdio 传输

`stdio` 是默认传输方式。把服务注册到 MCP 客户端时，一般优先使用这一种。

```powershell
ida-pro-agent `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

等价的模块启动方式：

```powershell
python -m ida_pro_agent `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

一个 MCP 客户端配置示例：

```json
{
  "mcpServers": {
    "ida-pro-agent": {
      "command": "ida-pro-agent",
      "args": [
        "--workspace-root",
        "C:\\work\\ida-projects",
        "--ida-install-dir",
        "C:\\Program Files\\IDA Pro 9.3"
      ]
    }
  }
}
```

### Streamable HTTP 传输

```powershell
ida-pro-agent `
  --transport streamable-http `
  --host 127.0.0.1 `
  --port 8765 `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

使用这种方式时，网关会监听：

- `http://127.0.0.1:8765/mcp`

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--transport` | `stdio` | 网关传输方式，可选 `stdio` 或 `streamable-http` |
| `--host` | `127.0.0.1` | 网关 HTTP 传输绑定的主机地址 |
| `--port` | `8765` | 网关 HTTP 传输绑定的端口 |
| `--workspace-root` | 项目根目录 | 递归扫描 `*.mcp.json` 会话清单时使用的根目录 |
| `--ida-install-dir` | 自动检测 | IDA Pro 安装目录 |
| `--autorun-script` | 打包的 `ida_pro_agent/autorun.py` | 传给 `ida.exe -S...` 的启动脚本 |
| `--default-ida-host` | `127.0.0.1` | 新启动的下游 `ida_mcp` 服务默认监听地址 |
| `--default-ida-port` | `13337` | 新启动的下游 `ida_mcp` 服务起始端口 |
| `--default-ida-port-span` | `100` | 从起始端口继续扫描的包含式范围宽度 |

## MCP 工具

网关当前暴露以下 MCP 工具：

| 工具 | 作用 |
| --- | --- |
| `ida_list_sessions` | 列出已知的 IDA 会话，并可返回当前选择状态 |
| `ida_scan_sessions` | 扫描端口范围并登记可访问的 IDA 会话 |
| `ida_connect_streamable_http` | 连接一个已经存在的下游 `ida_mcp` Streamable HTTP 地址 |
| `ida_use_session` | 为当前 MCP 客户端选择活动会话 |
| `ida_get_active_session` | 返回当前活动会话 |
| `ida_clear_active_session` | 清除当前活动会话选择 |
| `ida_create_idb` | 使用无界面 IDA 从输入二进制创建数据库 |
| `ida_open_idb` | 启动 IDA、执行 `autorun.py`、等待会话上线，并且可以自动选中 |
| `ida_close_session` | 按需先保存数据库，再结束目标 IDA 进程 |
| `ida_list_remote_tools` | 列出所选下游 `ida_mcp` 会话提供的工具 |
| `ida_list_remote_resources` | 列出所选下游会话提供的资源 |
| `ida_list_remote_resource_templates` | 列出所选下游会话提供的资源模板 |
| `ida_read_remote_resource` | 读取所选下游会话中的资源 |
| `ida_call_remote_tool` | 调用所选下游会话中的任意工具 |

## 常见流程

1. 启动 `ida-pro-agent`
2. 如果只有原始二进制，先调用 `ida_create_idb`
3. 使用 `.i64` 或 `.idb` 路径调用 `ida_open_idb`
4. 网关会启动 IDA、执行 `autorun.py`，并等待 `ida_mcp` 在可用端口上启动
5. 使用 `ida_list_remote_tools` 查看下游能力
6. 使用 `ida_call_remote_tool` 或资源相关接口访问所选会话
7. 完成后调用 `ida_close_session` 保存并关闭 IDA 进程

如果同时存在多个活动会话，网关会要求显式选择；只有当前客户端已经选中过会话，或者当前只有一个活动会话时，才会自动解析目标。

## 会话清单

`ida_open_idb` 启动 IDA 之后，`autorun.py` 会在数据库文件旁边写入一个清单文件：

```text
sample.i64.mcp.json
```

清单内容包含：

- 进程 ID
- 主机和端口
- `streamable_http_url`
- `sse_url`
- `config_url`
- `idb_path`
- `input_path`
- 模块名
- 启动时间

网关会在 `workspace-root` 下递归扫描 `*.mcp.json`，跳过 `.git` 目录，忽略 PID 已经失效的陈旧清单，并且只登记实际可以探测到的会话。

IDA 退出时，`autorun.py` 会尝试删除当前进程对应的清单文件。

## 关闭会话

`ida_close_session` 可以先调用下游 `idb_save` 保存数据库。

关闭流程会先尝试通过下游 `py_eval` 执行：

```python
import idaapi
idaapi.qexit(0)
```

如果进程仍然存在，并且 `force=True`，代码会继续调用 `taskkill`。这也是当前实现偏向 Windows 的原因之一。

## 测试

当前单元测试可以这样执行：

```powershell
python -m unittest discover -s tests
```

现有测试覆盖配置解析、启动命令生成、清单解析和会话匹配逻辑。
