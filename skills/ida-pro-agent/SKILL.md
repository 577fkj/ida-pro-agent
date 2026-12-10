---
name: ida-pro-agent
description: Manage local or remote IDA Pro sessions through the ida_pro_agent MCP gateway, including file transfers, background database creation, session selection, and downstream ida_mcp calls.
---

# IDA Pro Agent

## Determine the mode

Call `ida_get_config` before file or IDA operations. Use its `mode`, `path_format`, `headless`, and `create_output_path_required` fields to choose arguments.

- Local mode: use absolute paths on the IDA host; creation requires `input_path` and `output_path`.
- Server mode: use paths relative to the configured database directory. Browse with `ida_list_files`; upload client-local files with `ida_upload_file`. Creation only requires `input_path` and defaults to `<input_stem>.i64` in the storage root.

Transfers use Base64 chunks up to `max_transfer_chunk_bytes`. Continue uploads and downloads using `next_offset`; stop downloads at `eof=true`. File management tools are `ida_create_directory`, `ida_move_file`, and `ida_delete_file` (files or empty directories).

## Create and use a database

1. Call `ida_create_idb` and retain the returned `job_id`.
2. Poll `ida_get_create_status` with that ID until `completed` or `failed`. Use `log_tail`, `error`, and `result` for progress and diagnostics. Creation runs in the background without a default analysis time limit. Keep the gateway running until completion; job records belong to its process.
3. Open the completed `idb_path` with `ida_open_idb`. The configured mode determines GUI or headless startup.
4. For an existing IDA endpoint, use `ida_connect_streamable_http`. Discover sessions with `ida_list_sessions` or `ida_scan_sessions`.
5. Select a target with `ida_use_session` when multiple sessions exist, or pass `session` explicitly.
6. List downstream tools with `ida_list_remote_tools`, then invoke them through `ida_call_remote_tool`. Use the gateway's resource tools for downstream resources and templates.
7. Save and close with `ida_close_session(save=true)` before downloading a database.

Session references accept session ID, PID, port, URL, database path, filename, or a unique module name. The gateway caches downstream connections.

## Start the gateway

Local MCP client command: `python -m ida_pro_agent --ida-install-dir '<IDA installation>'` (stdio).

Server command: `python -m ida_pro_agent --server --config .\ida-pro-agent.toml` (Streamable HTTP, `/mcp`). Configure `server.idb_dir`; `server.headless` defaults to true and requires IDA 9.4+. Set it to false for GUI sessions. Authentication is enabled when `server.token` or `IDA_PRO_AGENT_TOKEN` is set; send the matching Bearer header.

`autorun.py` starts the embedded `ida_mcp` server and writes `<database>.mcp.json` beside the database. Startup checks that manifest and the configured port range.
