# IDA-PRO-AGENT

[English](./README.md) | [简体中文](./README.zh-CN.md)

A Windows and Linux MCP gateway for managing IDA Pro sessions and forwarding downstream `ida_mcp` tools and resources.

## Requirements and installation

- Python 3.11 or newer and IDA Pro. Windows uses `ida.exe` and `idat.exe`; Linux uses `ida` and `idat`.
- IDA 9.4 or newer for headless sessions (`ida_kernwin.serve`); GUI sessions support earlier versions.
- The upstream [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) package and IDA plugin, installed separately.

```powershell
pip install -e .
pip install https://github.com/mrexodia/ida-pro-mcp/archive/refs/heads/main.zip
ida-pro-mcp --install
```

Restart IDA and the MCP client after installing the plugin. `autorun.py` loads `ida_mcp` from the IDA user plugin directory.

## Local mode

```powershell
python -m ida_pro_agent --ida-install-dir 'C:\Program Files\IDA Pro 9.4'
```

The default transport is `stdio`. Standard output is reserved for MCP messages. The repository also includes `ida-pro-agent.cmd`.

Example MCP client configuration:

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

Local mode uses absolute paths. Supply both `input_path` and `output_path` to `ida_create_idb`, then pass the database path to `ida_open_idb`. Local sessions open in the GUI.

Local mode can also use HTTP:

```powershell
python -m ida_pro_agent --transport streamable-http --host 127.0.0.1 --port 8765 --ida-install-dir 'C:\Program Files\IDA Pro 9.4'
```

## Server mode

Edit `ida-pro-agent.toml` on the IDA host:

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

Connect the MCP client to `http://<server>:8765/mcp`. Relative `idb_dir` values are resolved against the configuration file's directory. Server file operations use paths relative to that directory and remain inside it. `ida_create_idb` automatically saves `<input_stem>.i64` in its root; an explicit `output_path` can select a subdirectory or `.idb` extension. Existing databases are reused unless `overwrite=true`.

The server launches `idat` in headless mode by default. Set `headless = false` to use `ida` with its GUI. Windows executable names have the `.exe` extension.

Authentication is optional. To enable it, set `server.token` in the TOML file or the `IDA_PRO_AGENT_TOKEN` environment variable, then send `Authorization: Bearer <token>`. The environment variable takes precedence. Without a token, connected clients can manage files and execute downstream IDA tools; expose the service only to trusted clients. Use HTTPS through a reverse proxy for untrusted networks.

## MCP workflow

1. Call `ida_get_config` first. It returns `mode`, `headless`, `idb_directory`, `path_format`, `create_output_path_required`, `create_execution`, `create_status_tool`, and the transfer chunk limit.
2. In server mode, inspect `ida_list_files` and upload the binary with `ida_upload_file`.
3. Call `ida_create_idb`. It immediately returns `job_id` and the intended database path.
4. Query `ida_get_create_status` with `job_id` until `status` is `completed` or `failed`.
5. Open the completed database with `ida_open_idb`.
6. Inspect `ida_list_remote_tools`, then use `ida_call_remote_tool` and the resource tools.
7. Call `ida_close_session` with `save=true` to save and close. Download the database with `ida_download_file`.

Opening a database automatically restores its saved `.i64`/`.idb` version. If unpacked files remain from an interrupted session, the database and its `.id0`, `.id1`, `.id2`, `.nam`, and `.til` files are copied to a sibling recovery directory first. Its path is returned as `launch.recovery_backup_path`; unsaved changes remain in that copy. GUI interaction resumes after startup.

Example creation arguments in server mode:

```json
{"input_path": "uploads/sample.bin"}
```

Status queries return `queued`, `running`, `completed`, or `failed`, timestamps, `elapsed_sec`, `log_tail` (up to the last 8 KiB), `result`, and `error`. Creation tasks run sequentially. Analysis has no time limit by default; an optional positive `timeout_sec` limits each IDA attempt. Task history is kept in the gateway process, and clients may reconnect and query the same job while it is running. Keep the gateway running until tasks finish; task history does not survive a gateway restart.

File transfers use Base64 chunks of at most 1 MiB. Upload at `offset=0`, then use each returned `next_offset` to append. `overwrite=true` applies to the first chunk. Downloads return `next_offset` and `eof`; continue until `eof=true`. File operations protect databases in known active sessions and files used by pending creation tasks. Directory deletion requires an empty directory.

## MCP tools

| Tool | Purpose |
| --- | --- |
| `ida_get_config` | Discover work mode, path rules, startup mode, and creation workflow. |
| `ida_list_files` | Browse files and directories, with `offset` and `limit` pagination. |
| `ida_create_directory` | Create a directory and missing parents. |
| `ida_move_file` | Move or rename a file or directory to a new destination. |
| `ida_delete_file` | Delete a file or an empty directory. |
| `ida_upload_file` / `ida_download_file` | Transfer files in Base64 chunks. |
| `ida_create_idb` | Submit background database creation. |
| `ida_get_create_status` | Query task state, recent log output, and final result. |
| `ida_open_idb` | Open a database and optionally select its session. |
| `ida_list_sessions` / `ida_scan_sessions` | List known sessions or discover sessions by port. |
| `ida_connect_streamable_http` | Connect to an existing downstream MCP endpoint. |
| `ida_use_session` | Select the current client's active session. |
| `ida_get_active_session` / `ida_clear_active_session` | Read or clear the selection. |
| `ida_close_session` | Optionally save, then terminate IDA. |
| `ida_list_remote_tools` | List downstream tools. |
| `ida_list_remote_resources` / `ida_list_remote_resource_templates` | List downstream resources and templates. |
| `ida_read_remote_resource` | Read a downstream resource. |
| `ida_call_remote_tool` | Invoke a downstream tool. |

Select a session when multiple sessions are available. References support the session ID, PID, port, URL, database path, database filename, or unique module name.

## Command-line options

| Option | Default |
| --- | --- |
| `--server` | Local mode; selects server mode and HTTP when present. |
| `--config` | Server mode: `ida-pro-agent.toml` in the current directory. |
| `--transport` | `stdio` locally, `streamable-http` with `--server`. |
| `--host` / `--port` | Local: `127.0.0.1:8765`; server: configured values, otherwise `0.0.0.0:8765`. |
| `--ida-install-dir` | `[ida].install_dir`, `IDA_INSTALL_DIR`, then the built-in `E:\IDA_Pro\IDA9.3` fallback. |
| `--autorun-script` | Packaged `ida_pro_agent/autorun.py`. |
| `--default-ida-host` | `127.0.0.1`. |
| `--default-ida-port` | `13337`. |
| `--default-ida-port-span` | `100` additional ports. |

Command-line installation and HTTP settings override configuration values. No session search directory is required. Startup reads the requested database's `<database>.mcp.json` manifest and can discover sessions through the IDA port range.

## Docker deployment on Linux

Place these four files in `ida-linux` under the project root. Rename the Linux x64 installer to `installer.run`:

```text
ida-linux/
  installer.run
  idapro.hexlic
  libida.so
  libida32.so
```

The build accepts the IDA license terms supplied with the installer. Run from the project root:

```console
docker compose up -d --build
```

Service configuration is in `docker/ida-pro-agent.toml`. The container runs headlessly by default and stores databases at `/data/idb` in the `ida-data` volume. Connect clients to `http://<server>:8765/mcp`. Set `IDA_PRO_AGENT_TOKEN` for authentication, or leave it empty.

## Tests

```powershell
python -m unittest discover -s tests
```

To include the real IDA upload/create/query/open/proxy/save/close/download test:

```powershell
$env:IDA_PRO_AGENT_TEST_INSTALL_DIR = 'C:\Program Files\IDA Pro 9.4'
python -m unittest discover -s tests
```
