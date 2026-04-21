---
name: ida_pro_agent
description: Use this skill when the task involves IDA Pro session management through the local `ida_pro_agent` MCP gateway: creating `.i64`/`.idb` databases from binaries, launching IDA with `autorun.py`, attaching to an existing `ida_mcp` Streamable HTTP URL, selecting a target IDA session, or proxying downstream `ida_mcp` tools and resources through one cached MCP connection.
---

# Ida Pro Agent

## Overview

This skill is for the local `ida_pro_agent` gateway in the current workspace. Use it when you need to manage IDA itself and when all later reverse-engineering actions should go through the gateway instead of talking to IDA directly.

## Start The Gateway

Start the MCP from the workspace root with one of these commands:

```powershell
.\ida_pro_agent.cmd
```

```powershell
python -m ida_pro_agent
```

If the client expects Streamable HTTP instead of stdio, start it with:

```powershell
python -m ida_pro_agent --transport streamable-http --host 127.0.0.1 --port 8765
```

## Core Workflow

1. If you need a database, call `ida_create_idb`.
2. If IDA must be launched by the gateway, call `ida_open_idb`.
3. If IDA is already running and you know its Streamable HTTP URL, call `ida_connect_streamable_http`.
4. Call `ida_list_sessions` or `ida_scan_sessions` to inspect available sessions.
5. Call `ida_use_session` once you know which session should be active.
6. Use `ida_call_remote_tool`, `ida_list_remote_tools`, `ida_list_remote_resources`, `ida_list_remote_resource_templates`, and `ida_read_remote_resource` for all downstream IDA work.
7. When finished, call `ida_close_session`.

## Session Rules

- Prefer `ida_use_session` before proxying remote operations.
- If only one live session exists, proxy tools may omit `session`.
- If multiple live sessions exist, always select one first or pass `session` explicitly.
- Session references can use `session_id`, `pid`, `port`, `streamable_http_url`, `idb_path`, the IDB basename, or the module name when that match is unique.

## Proxy Rules

- Use `ida_list_remote_tools` before calling an unfamiliar downstream tool.
- Use `ida_call_remote_tool` for all original `ida_mcp` tools.
- Use `ida_read_remote_resource` for downstream resources such as `ida://idb/metadata`.
- The gateway keeps cached downstream connections, so prefer reusing the same selected session instead of reconnecting every time.

## Launch Behavior

- `ida_open_idb` launches `ida.exe` with the packaged `ida_pro_agent/autorun.py` unless explicitly overridden.
- `autorun.py` starts the embedded `ida_mcp` HTTP server inside IDA and writes `<idb>.mcp.json` beside the database.
- Session discovery first uses that sidecar manifest and then falls back to scanning the configured port range.

## Close Behavior

- `ida_close_session` can save the active database first by calling downstream `idb_save`.
- The close step then terminates the owning IDA process from the gateway side.
