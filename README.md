# IDA-PRO-AGENT

[English](./README.md) | [简体中文](./README.zh-CN.md)

`IDA-PRO-AGENT` is a standalone MCP gateway for Windows that manages IDA Pro sessions and proxies tools/resources from downstream `ida_mcp` servers.

This project depends on the upstream [`ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp) package/plugin and does not bundle it.

It is designed for workflows where an MCP client needs to:

- create IDA databases from raw binaries
- launch IDA with a packaged bootstrap script
- discover already running IDA sessions
- select one active session per MCP client
- forward tool and resource calls to the selected `ida_mcp` instance

## Features

- Exposes an MCP server over `stdio` or Streamable HTTP.
- Creates `.i64` or `.idb` files through headless IDA.
- Launches `ida.exe` with `autorun.py`, then waits for the downstream `ida_mcp` server to come online.
- Writes a session manifest next to the database and uses it for later discovery.
- Scans a configurable host/port range to find reachable IDA MCP sessions.
- Keeps one selected IDA session per connected MCP client.
- Proxies downstream tools, resources, and resource templates through cached HTTP clients.

## Requirements

- Windows
- Python 3.11 or newer
- An IDA Pro installation that contains `ida.exe` and `idat.exe`
- The upstream [`ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp) package installed
- The `ida_mcp` plugin installed where IDA can import it

`autorun.py` appends `%APPDATA%\Hex-Rays\IDA Pro\plugins` to `sys.path` before importing `ida_mcp`, so that location must contain the plugin or make it importable. In normal use, that plugin is installed by `ida-pro-mcp --install`.

The IDA install directory is resolved in this order:

1. `--ida-install-dir`
2. `IDA_INSTALL_DIR`
3. `E:\IDA_Pro\IDA9.3` as the current built-in fallback in code

## Installation

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

Install the upstream `ida-pro-mcp` package and its IDA plugin:

```powershell
pip uninstall ida-pro-mcp
pip install https://github.com/mrexodia/ida-pro-mcp/archive/refs/heads/main.zip
ida-pro-mcp --install
```

According to the upstream documentation, IDA and the MCP client should be fully restarted after running `ida-pro-mcp --install`.

From the repository root, you can also use the included wrapper:

```powershell
.\ida-pro-agent.cmd --help
```

## Running The Gateway

### Stdio transport

`stdio` is the default transport and is usually the right choice when registering the server inside an MCP client.

```powershell
ida-pro-agent `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

Equivalent module form:

```powershell
python -m ida_pro_agent `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

Example MCP client entry:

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

### Streamable HTTP transport

```powershell
ida-pro-agent `
  --transport streamable-http `
  --host 127.0.0.1 `
  --port 8765 `
  --workspace-root C:\work\ida-projects `
  --ida-install-dir "C:\Program Files\IDA Pro 9.3"
```

When started this way, the gateway listens on:

- `http://127.0.0.1:8765/mcp`

## Command-Line Options

| Option | Default | Description |
| --- | --- | --- |
| `--transport` | `stdio` | Gateway transport: `stdio` or `streamable-http`. |
| `--host` | `127.0.0.1` | Bind host for the gateway HTTP transport. |
| `--port` | `8765` | Bind port for the gateway HTTP transport. |
| `--workspace-root` | project root | Root directory used when scanning for `*.mcp.json` session manifests. |
| `--ida-install-dir` | auto-detected | IDA Pro installation directory. |
| `--autorun-script` | packaged `ida_pro_agent/autorun.py` | Bootstrap script passed to `ida.exe -S...`. |
| `--default-ida-host` | `127.0.0.1` | Default host for launched downstream `ida_mcp` servers. |
| `--default-ida-port` | `13337` | Starting port for launched downstream `ida_mcp` servers. |
| `--default-ida-port-span` | `100` | Inclusive scan range width after the starting port. |

## MCP Tools

The gateway currently exposes these MCP tools:

| Tool | Purpose |
| --- | --- |
| `ida_list_sessions` | List known IDA sessions and optionally include the current selection. |
| `ida_scan_sessions` | Scan the configured port range and register reachable IDA sessions. |
| `ida_connect_streamable_http` | Attach to an existing downstream `ida_mcp` Streamable HTTP URL. |
| `ida_use_session` | Select the active session for the current MCP client. |
| `ida_get_active_session` | Return the currently selected session. |
| `ida_clear_active_session` | Clear the current session selection. |
| `ida_create_idb` | Create an IDA database from an input binary with headless IDA. |
| `ida_open_idb` | Launch IDA with `autorun.py`, wait for the session, and optionally select it. |
| `ida_close_session` | Save the database if requested, then stop the target IDA process. |
| `ida_list_remote_tools` | List tools exposed by the selected downstream `ida_mcp` session. |
| `ida_list_remote_resources` | List resources exposed by the selected downstream `ida_mcp` session. |
| `ida_list_remote_resource_templates` | List resource templates exposed by the selected downstream `ida_mcp` session. |
| `ida_read_remote_resource` | Read a resource from the selected downstream session. |
| `ida_call_remote_tool` | Call any tool on the selected downstream session. |

## Typical Workflow

1. Start `ida-pro-agent`.
2. If you only have a raw binary, call `ida_create_idb`.
3. Call `ida_open_idb` with the `.i64` or `.idb` path.
4. The gateway launches IDA, injects `autorun.py`, and waits for `ida_mcp` to bind to an available port.
5. Use `ida_list_remote_tools` to inspect downstream capabilities.
6. Use `ida_call_remote_tool` or the resource APIs against the selected session.
7. Call `ida_close_session` when you want to save and terminate the IDA process.

If multiple live sessions exist, the gateway requires an explicit selection unless the current client already has an active session or there is only one live session available.

## Session Manifests

When `ida_open_idb` launches IDA, `autorun.py` writes a manifest beside the database:

```text
sample.i64.mcp.json
```

The manifest includes:

- process id
- host and port
- `streamable_http_url`
- `sse_url`
- `config_url`
- `idb_path`
- `input_path`
- module name
- start time

The gateway recursively scans `workspace-root` for `*.mcp.json` files, skips entries under `.git`, ignores stale manifests whose recorded PID is no longer running, and probes reachable sessions before registering them.

On exit, `autorun.py` attempts to remove the manifest file if it still belongs to the current IDA process.

## Notes On Session Shutdown

`ida_close_session` can optionally save the database first by calling downstream `idb_save`.

For shutdown, the gateway first attempts a graceful exit through downstream `py_eval` with:

```python
import idaapi
idaapi.qexit(0)
```

If the process is still alive and `force=True`, it falls back to `taskkill`, which is one reason this project is currently Windows-oriented.

## Test

Run the unit test suite with:

```powershell
python -m unittest discover -s tests
```

The current tests cover configuration resolution, launcher command construction, manifest parsing, and session matching behavior.
