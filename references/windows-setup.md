# Windows Setup Reference

## Copy Location

To make Codex discover this skill automatically on another machine, copy the whole folder to:

```text
%USERPROFILE%\.codex\skills\sysmon-live
```

It can also be used from another path, but automatic skill discovery expects the Codex skills directory.

## Prerequisites

- Windows 10/11
- Python 3.10+
- Codex CLI
- Sysmon from Microsoft Sysinternals
- Administrator shell for Sysmon configuration

Check:

```powershell
python --version
codex --help
```

Install Sysmon from:

```text
https://learn.microsoft.com/sysinternals/downloads/sysmon
```

Install Sysmon if not installed:

```powershell
Sysmon64.exe -accepteula -i C:\Path\To\sysmon-quiet.xml
```

Update Sysmon config:

```powershell
C:\Windows\Sysmon64.exe -c C:\Path\To\sysmon-quiet.xml
```

Verify:

```powershell
Get-Service Sysmon64,Sysmon -ErrorAction SilentlyContinue
Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational
C:\Windows\Sysmon64.exe -c
```

## Register MCP

From the skill folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_sysmon_live.ps1 -ApplyQuietConfig
```

Manual equivalent:

```powershell
python -m pip install -r .\scripts\requirements.txt
codex mcp add sysmon-live -- python C:\Path\To\sysmon-live\scripts\sysmon_live_mcp.py
```

Restart Codex after registration.

Verify:

```powershell
codex mcp list
codex mcp get sysmon-live
```

## Recommended Prompts

Check health:

```text
Use sysmon-live MCP. Run get_status and explain_event_ids.
```

Launch unknown software with temporary broad config:

```text
Use sysmon-live MCP. launch_and_watch C:\samples\unknown.exe for 120 seconds with sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml. Summarize process, network, file, and registry activity.
```

Watch an existing process tree:

```text
Use sysmon-live MCP. Watch PID 1234 and all child processes for 90 seconds with groups process,network,file,registry.
```

Watch an existing process tree in deep mode with ProcessAccess events:

```text
Use sysmon-live MCP. watch_process PID 1234 for 90 seconds with include_children=true, deep=true, filter_self_noise=true, sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml, and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml. Summarize process, network, file, registry, and process access activity.
```

Watch an existing process tree with temporary broad Sysmon config:

```text
Use sysmon-live MCP. watch_process PID 1234 for 90 seconds with include_children=true, sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml, and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml. Summarize process, network, file, and registry activity.
```

Save a capture to disk:

```text
Use sysmon-live MCP. launch_and_watch C:\samples\unknown.exe for 120 seconds with deep=true, output_file=C:\captures\unknown-120s.json, output_format=json, sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml, and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml.
```

For a spreadsheet-friendly event table, use `output_format=csv`. JSON is the recommended default because it preserves the full result, summary, observed PID tree, config switch results, and all event fields.

Use automatic capture filenames:

```text
Use sysmon-live MCP. launch_and_watch C:\samples\unknown.exe for 600 seconds with deep=true, output_dir=C:\captures, output_format=json, output_report=C:\captures\unknown-report.md, return_events=false, sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml, and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml.
```

`watch_process` and `launch_and_watch` do not enforce a hard maximum `seconds` cap. Keep long captures deliberate because broad Sysmon configs can generate large logs.

For windows longer than the MCP client's request timeout, use background captures:

```text
Use sysmon-live MCP. start_watch_capture PID 1234 for 600 seconds with include_children=true, deep=true, output_dir=C:\captures, sysmon_config_before=C:\Path\To\sysmon-live\assets\sysmon-universal-lab.xml, and sysmon_config_after=C:\Path\To\sysmon-live\assets\sysmon-quiet.xml.
```

Then poll or stop:

```text
Use sysmon-live MCP. get_capture_status capture_id=<id>.
Use sysmon-live MCP. stop_capture capture_id=<id>.
Use sysmon-live MCP. get_capture_result capture_id=<id>.
```

Background captures write JSON and Markdown files to disk and return immediately, avoiding MCP tool-call timeouts.

Query recent events:

```text
Use sysmon-live MCP. Show recent events from the last 5 minutes where image contains myapp.
```

## Event Groups

- `process`: Event IDs 1, 5, 8.
- `deep`: Event ID 10 (`ProcessAccess`).
- `network`: Event IDs 3, 22.
- `file`: Event IDs 2, 11, 15, 23, 26, 27, 28, 29.
- `registry`: Event IDs 12, 13, 14.
- `image`: Event IDs 6, 7.
- `ipc`: Event IDs 17, 18.

## Troubleshooting

No MCP tools appear:

```powershell
codex mcp list
codex mcp get sysmon-live
```

If configured, restart Codex.

Sysmon log missing:

```powershell
Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational
```

If missing, install Sysmon.

No file/registry/network events:

```powershell
C:\Windows\Sysmon64.exe -c
```

Confirm that active config includes the event classes. `sysmon-quiet.xml` does not include file/registry events. Use `sysmon-universal-lab.xml` for a short analysis window.

Too much noise:

- Keep `deep=false` unless Event ID 10 `ProcessAccess` is needed.
- Leave `filter_self_noise=true` unless debugging the MCP server itself. This suppresses `ProcessAccess` events generated by the MCP Python process while it inspects descendants.
- Use `sysmon-quiet.xml` outside short lab captures.
- Prefer `launch_and_watch` over broad recent queries.

Argument quoting issues:

- Prefer `launch_and_watch(command=<exe>, args_text=<exact Windows command tail>)`.
- The MCP server passes `args_text` as a Windows command-line tail.

Export issues:

- `output_file` parent directories are created automatically.
- `output_dir` creates a timestamped JSON/CSV filename automatically.
- `output_format=json` writes the full tool result.
- `output_format=csv` writes only events and stores Sysmon event fields as JSON in the `fields` column.
- `output_report` writes a Markdown summary report.
- `return_events=false` keeps the MCP response small while preserving full events in the output file.
- Use `start_watch_capture` or `start_launch_capture` for captures longer than the MCP client's request timeout.
