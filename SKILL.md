---
name: sysmon-live
description: Set up, register, and use a Windows Sysmon-backed MCP server for live process analysis in Codex. Use when Codex needs to install or troubleshoot sysmon-live MCP, configure Sysmon for short lab analysis, launch and watch unknown Windows software, monitor a PID/process tree, switch Sysmon configs before and after a run, or summarize process/network/file/registry activity from Microsoft-Windows-Sysmon/Operational.
---

# Sysmon Live MCP

Use this skill to deploy and operate the bundled `sysmon-live` MCP server on Windows 10/11.

## Bundled Files

- `scripts/sysmon_live_mcp.py`: MCP server.
- `scripts/requirements.txt`: Python dependencies.
- `scripts/install_sysmon_live.ps1`: install/register helper for Codex.
- `assets/sysmon-universal-lab.xml`: broad, noisy config for short unknown-software analysis.
- `assets/sysmon-quiet.xml`: quieter baseline config.
- `assets/sysmon-notepadpp-test.xml`: narrow example config.
- `references/windows-setup.md`: detailed install and troubleshooting steps.

Read `references/windows-setup.md` when installing on a new machine, diagnosing Sysmon/Codex setup, or explaining the workflow to a user.

## Install Workflow

1. Ensure Python 3.10+, Codex CLI, and Sysmon are installed.
2. From the skill folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_sysmon_live.ps1 -ApplyQuietConfig
```

3. Restart Codex so the MCP schema is loaded.
4. Verify with:

```powershell
codex mcp list
codex mcp get sysmon-live
```

## Sysmon Config Selection

Use `assets/sysmon-quiet.xml` for normal low-noise operation.

Use `assets/sysmon-universal-lab.xml` only for short lab windows. It records process, network, DNS, file, registry, process access, and remote thread events broadly across the system.

`ProcessAccess` is Event ID 10 and is intentionally excluded from the default `process` group. Pass `deep=true` or include `groups="deep"` when you need handle-access telemetry for injection/debugger/credential-access style analysis.

The tools also use `filter_self_noise=true` by default. This removes Event ID 10 records where the MCP server's own Python process opens handles to watched PIDs while discovering descendants with `psutil`. The result includes `filtered_self_noise` so the user can see how much observer noise was suppressed.

Apply manually:

```powershell
C:\Windows\Sysmon64.exe -c .\assets\sysmon-universal-lab.xml
C:\Windows\Sysmon64.exe -c .\assets\sysmon-quiet.xml
```

Prefer automatic switching via `launch_and_watch` for new processes or `watch_process` for already-running processes:

```text
launch_and_watch(
  command="C:\Path\To\App.exe",
  seconds=120,
  sysmon_config_before="<skill>\assets\sysmon-universal-lab.xml",
  sysmon_config_after="<skill>\assets\sysmon-quiet.xml"
)
```

```text
watch_process(
  pid=1234,
  include_children=true,
  seconds=120,
  sysmon_config_before="<skill>\assets\sysmon-universal-lab.xml",
  sysmon_config_after="<skill>\assets\sysmon-quiet.xml"
)
```

Deep mode example:

```text
watch_process(
  pid=1234,
  include_children=true,
  seconds=120,
  deep=true,
  filter_self_noise=true,
  sysmon_config_before="<skill>\assets\sysmon-universal-lab.xml",
  sysmon_config_after="<skill>\assets\sysmon-quiet.xml"
)
```

Save a full capture to JSON:

```text
launch_and_watch(
  command="C:\Path\To\App.exe",
  seconds=120,
  deep=true,
  output_file="C:\captures\app-capture.json",
  output_format="json",
  sysmon_config_before="<skill>\assets\sysmon-universal-lab.xml",
  sysmon_config_after="<skill>\assets\sysmon-quiet.xml"
)
```

Use `output_format="csv"` only when a flat event table is needed. CSV exports the `events` list and stores each event's Sysmon fields as JSON in the `fields` column.

Use `output_dir="C:\captures"` when you want the tool to generate a timestamped filename automatically. Use `return_events=false` for long captures so the MCP response contains only summary metadata and file paths while the full event list is written to disk. Use `output_report="C:\captures\app-report.md"` to write a compact Markdown summary.

## MCP Tools

Expected tools:

- `get_status`: check Sysmon/Event Log access.
- `explain_event_ids`: return Sysmon Event ID groups.
- `get_recent_events`: query recent events by group, Event ID, process name, PID, image/text.
- `watch_process`: watch a PID/process name, with `include_children=true` by default.
- `launch_and_watch`: launch a program, watch root PID and children, optionally switch Sysmon configs.
- `summarize_recent`: summarize recent activity.
- `start_watch_capture`: start a background capture for an existing PID/process tree and return a `capture_id` immediately.
- `start_launch_capture`: launch a process in a background capture and return a `capture_id` immediately.
- `get_capture_status`: check a background capture without waiting for it to finish.
- `stop_capture`: request early stop for a background capture.
- `get_capture_result`: return final summary and output paths.
- `list_captures`: list captures tracked by the current MCP server process.

Tools that return captures support `output_file`, `output_dir`, `output_format`, `output_report`, and `return_events`. JSON writes the full result, including summary, observed PIDs, filtered self-noise counts, config switch results, and events.

## Analysis Workflow

For unknown software, prefer:

1. For short windows, use `launch_and_watch` with `sysmon_config_before=assets/sysmon-universal-lab.xml`.
2. For long windows, use `start_launch_capture` or `start_watch_capture`; then poll with `get_capture_status`.
3. Keep windows bounded to the analysis need. There is no hard MCP cap on `seconds`, but long captures should use background capture tools to avoid MCP client request timeouts.
4. Restore `assets/sysmon-quiet.xml` with `sysmon_config_after`.
5. Summarize by process, network/DNS, file writes/deletes, registry changes, child processes.

For already-running software:

1. Use `watch_process(pid=<PID>, include_children=true, groups="process,network,file,registry", sysmon_config_before=..., sysmon_config_after=...)` when file/registry visibility is needed.
2. If results are empty, verify the active Sysmon config records the required event classes.
3. If results are noisy, reduce groups or switch to a target-specific Sysmon config.

## Common Pitfalls

- Sysmon configs are global, not per-process.
- Events before a config switch are not created retroactively.
- Broad configs can generate high volume quickly.
- `ProcessAccess` is useful but noisy; use `deep=true` only when needed.
- Restart Codex after changing the MCP server script or registration.
