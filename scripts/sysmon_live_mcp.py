"""MCP server for near-live Windows process telemetry via Sysmon/Event Log."""

from __future__ import annotations

import argparse
import ctypes
import csv
import datetime as dt
import json
import os
import re
import subprocess
import threading
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any

import win32evtlog
from mcp.server.fastmcp import FastMCP

try:
    import psutil
except ImportError:
    psutil = None


DEFAULT_LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
DEFAULT_SOURCE_NAME = "Microsoft-Windows-Sysmon"
DEFAULT_SYSMON_EXE = r"C:\Windows\Sysmon64.exe"
MAX_QUERY_EVENTS = 200000


SYSMON_EVENT_TYPES = {
    1: "process_create",
    2: "file_creation_time_changed",
    3: "network_connection",
    5: "process_terminated",
    6: "driver_loaded",
    7: "image_loaded",
    8: "create_remote_thread",
    9: "raw_access_read",
    10: "process_access",
    11: "file_create",
    12: "registry_object_created_or_deleted",
    13: "registry_value_set",
    14: "registry_object_renamed",
    15: "file_create_stream_hash",
    17: "pipe_created",
    18: "pipe_connected",
    22: "dns_query",
    23: "file_delete_archived",
    26: "file_delete_detected",
    27: "file_block_executable",
    28: "file_block_shredding",
    29: "file_executable_detected",
}


EVENT_GROUPS = {
    "process": {1, 5, 8},
    "deep": {10},
    "network": {3, 22},
    "file": {2, 11, 15, 23, 26, 27, 28, 29},
    "registry": {12, 13, 14},
    "image": {6, 7},
    "ipc": {17, 18},
}


parser = argparse.ArgumentParser(description="Sysmon Live MCP server")
parser.add_argument("--default-log", default=DEFAULT_LOG_NAME)
parser.add_argument("--source-name", default=DEFAULT_SOURCE_NAME)
parser.add_argument("--sysmon-exe", default=DEFAULT_SYSMON_EXE)
parser.add_argument("--debug-log", default="")
args, _unknown = parser.parse_known_args()


mcp = FastMCP(
    "sysmon-live-mcp",
    instructions=(
        "Live Windows process telemetry through Sysmon and Windows Event Log. "
        "Use get_status first, then get_recent_events or watch_process."
    ),
)


CAPTURES: dict[str, dict[str, Any]] = {}
CAPTURE_LOCK = threading.Lock()


def _log_debug(message: str) -> None:
    if not args.debug_log:
        return
    with open(args.debug_log, "a", encoding="utf-8") as handle:
        handle.write(f"{dt.datetime.now().isoformat()} {message}\n")


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse_time(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _event_data(root: ET.Element) -> dict[str, str]:
    data: dict[str, str] = {}
    for elem in root.iter():
        if _strip_ns(elem.tag) != "Data":
            continue
        name = elem.attrib.get("Name")
        if name:
            data[name] = elem.text or ""
    return data


def _system_data(root: ET.Element) -> dict[str, Any]:
    system: dict[str, Any] = {}
    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "Provider":
            system["provider"] = elem.attrib.get("Name")
        elif tag == "EventID":
            try:
                system["event_id"] = int(elem.text or "0")
            except ValueError:
                system["event_id"] = elem.text
        elif tag == "TimeCreated":
            system["time_created"] = elem.attrib.get("SystemTime")
        elif tag == "EventRecordID":
            try:
                system["record_id"] = int(elem.text or "0")
            except ValueError:
                system["record_id"] = elem.text
        elif tag == "Channel":
            system["channel"] = elem.text
        elif tag == "Computer":
            system["computer"] = elem.text
        elif tag == "Execution":
            system["execution_process_id"] = elem.attrib.get("ProcessID")
            system["execution_thread_id"] = elem.attrib.get("ThreadID")
    return system


def _normalize_event(xml: str, include_xml: bool = False) -> dict[str, Any]:
    root = ET.fromstring(xml)
    system = _system_data(root)
    data = _event_data(root)
    event_id = system.get("event_id")

    event = {
        "time_created": system.get("time_created"),
        "record_id": system.get("record_id"),
        "channel": system.get("channel"),
        "provider": system.get("provider"),
        "computer": system.get("computer"),
        "event_id": event_id,
        "event_type": SYSMON_EVENT_TYPES.get(event_id, "unknown"),
        "process_guid": data.get("ProcessGuid") or data.get("SourceProcessGuid"),
        "process_id": _safe_int(data.get("ProcessId") or data.get("SourceProcessId")),
        "image": data.get("Image") or data.get("SourceImage"),
        "command_line": data.get("CommandLine"),
        "parent_process_id": _safe_int(data.get("ParentProcessId")),
        "parent_image": data.get("ParentImage"),
        "parent_command_line": data.get("ParentCommandLine"),
        "user": data.get("User"),
        "fields": data,
    }
    if include_xml:
        event["xml"] = xml
    return event


def _safe_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _build_query(source_name: str, event_ids: list[int] | None, seconds: int | None) -> str:
    clauses = []
    if source_name:
        clauses.append(f"Provider[@Name='{source_name}']")
    if event_ids:
        event_clause = " or ".join(f"EventID={int(event_id)}" for event_id in event_ids)
        clauses.append(f"({event_clause})")
    if seconds is not None:
        milliseconds = max(1, int(seconds)) * 1000
        clauses.append(f"TimeCreated[timediff(@SystemTime) <= {milliseconds}]")
    if not clauses:
        return "*"
    return f"*[System[{' and '.join(clauses)}]]"


def _query_events(
    log_name: str,
    source_name: str,
    seconds: int | None,
    event_ids: list[int] | None,
    max_events: int,
    include_xml: bool,
) -> list[dict[str, Any]]:
    max_events = min(max(1, int(max_events)), MAX_QUERY_EVENTS)
    query = _build_query(source_name, event_ids, seconds)
    flags = win32evtlog.EvtQueryReverseDirection
    handle = win32evtlog.EvtQuery(log_name, flags, query)
    results: list[dict[str, Any]] = []
    try:
        while len(results) < max_events:
            events = win32evtlog.EvtNext(handle, min(64, max_events - len(results)))
            if not events:
                break
            for event_handle in events:
                xml = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                results.append(_normalize_event(xml, include_xml=include_xml))
    finally:
        try:
            win32evtlog.EvtClose(handle)
        except Exception:
            pass
    results.sort(key=lambda item: (item.get("time_created") or "", item.get("record_id") or 0))
    return results


def _split_csv_ints(value: str | None) -> list[int] | None:
    if not value:
        return None
    items = []
    for chunk in value.split(","):
        chunk = chunk.strip()
        if chunk:
            items.append(int(chunk))
    return items or None


def _event_group_ids(groups: str | None, deep: bool = False) -> list[int] | None:
    if not groups:
        return sorted(EVENT_GROUPS["deep"]) if deep else None
    ids: set[int] = set()
    for group in re.split(r"[, ]+", groups.strip().lower()):
        if not group:
            continue
        if group not in EVENT_GROUPS:
            raise ValueError(f"Unknown group '{group}'. Valid groups: {sorted(EVENT_GROUPS)}")
        ids.update(EVENT_GROUPS[group])
    if deep:
        ids.update(EVENT_GROUPS["deep"])
    return sorted(ids)


def _match_text(value: str | None, needle: str | None) -> bool:
    if not needle:
        return True
    return needle.lower() in (value or "").lower()


def _matches_filters(
    event: dict[str, Any],
    process_name: str | None = None,
    image_contains: str | None = None,
    pid: int | None = None,
    text_contains: str | None = None,
) -> bool:
    fields = event.get("fields", {})
    images = [
        event.get("image"),
        event.get("parent_image"),
        fields.get("DestinationHostname"),
        fields.get("TargetFilename"),
        fields.get("TargetObject"),
        fields.get("SourceImage"),
        fields.get("TargetImage"),
    ]
    if process_name:
        proc = process_name.lower()
        if not any(os.path.basename(value or "").lower() == proc for value in images):
            return False
    if image_contains and not any(_match_text(value, image_contains) for value in images):
        return False
    if pid is not None:
        pid_values = {
            event.get("process_id"),
            _safe_int(fields.get("ProcessId")),
            _safe_int(fields.get("SourceProcessId")),
            _safe_int(fields.get("ParentProcessId")),
            _safe_int(fields.get("DestinationProcessId")),
            _safe_int(fields.get("TargetProcessId")),
        }
        if int(pid) not in pid_values:
            return False
    if text_contains:
        blob = json.dumps(event, ensure_ascii=False, default=str).lower()
        if text_contains.lower() not in blob:
            return False
    return True


def _filter_events(events: list[dict[str, Any]], **filters: Any) -> list[dict[str, Any]]:
    return [event for event in events if _matches_filters(event, **filters)]


def _is_self_process_access(event: dict[str, Any], watched_pids: set[int] | None = None) -> bool:
    if event.get("event_id") != 10:
        return False
    fields = event.get("fields", {})
    source_pid = _safe_int(fields.get("SourceProcessId"))
    if source_pid != os.getpid():
        return False
    if not watched_pids:
        return True
    target_pid = _safe_int(fields.get("TargetProcessId"))
    return target_pid in watched_pids


def _event_pids(event: dict[str, Any]) -> set[int]:
    fields = event.get("fields", {})
    values = {
        event.get("process_id"),
        event.get("parent_process_id"),
        _safe_int(fields.get("ProcessId")),
        _safe_int(fields.get("SourceProcessId")),
        _safe_int(fields.get("TargetProcessId")),
        _safe_int(fields.get("DestinationProcessId")),
        _safe_int(fields.get("ParentProcessId")),
    }
    return {int(value) for value in values if value is not None}


def _current_process_parent_map() -> dict[int, int]:
    if psutil is not None:
        parent_by_pid: dict[int, int] = {}
        for process in psutil.process_iter(["pid", "ppid"]):
            try:
                pid = _safe_int(process.info.get("pid"))
                parent = _safe_int(process.info.get("ppid"))
            except (psutil.Error, OSError):
                continue
            if pid is not None and parent is not None:
                parent_by_pid[pid] = parent
        return parent_by_pid

    command = [
        "wmic",
        "process",
        "get",
        "ProcessId,ParentProcessId",
        "/format:csv",
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=10)
    parent_by_pid: dict[int, int] = {}
    for line in completed.stdout.splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) != 3 or parts[0] == "Node":
            continue
        parent = _safe_int(parts[1])
        pid = _safe_int(parts[2])
        if pid is not None and parent is not None:
            parent_by_pid[pid] = parent
    return parent_by_pid


def _descendant_pids(root_pid: int) -> set[int]:
    parent_by_pid = _current_process_parent_map()
    descendants = {int(root_pid)}
    changed = True
    while changed:
        changed = False
        for pid, parent in parent_by_pid.items():
            if parent in descendants and pid not in descendants:
                descendants.add(pid)
                changed = True
    return descendants


def _filter_events_by_pids(events: list[dict[str, Any]], pids: set[int]) -> list[dict[str, Any]]:
    return [event for event in events if _event_pids(event).intersection(pids)]


def _slug(value: str | None, fallback: str = "capture") -> str:
    value = value or fallback
    value = os.path.basename(value.rstrip("\\/")) or fallback
    value = re.sub(r"\.[A-Za-z0-9]+$", "", value)
    value = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-._")
    return value or fallback


def _timestamp_slug() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _auto_output_file(output_dir: str, stem: str, output_format: str) -> str:
    extension = "csv" if (output_format or "").strip().lower() == "csv" else "json"
    filename = f"{_slug(stem)}-{_timestamp_slug()}.{extension}"
    return os.path.join(os.path.abspath(output_dir), filename)


def _strip_events_for_response(result: dict[str, Any]) -> dict[str, Any]:
    events = result.get("events")
    if isinstance(events, list):
        result = dict(result)
        result["events_omitted"] = True
        result["events_omitted_count"] = len(events)
        result.pop("events", None)
    return result


def _capture_stop_requested(capture_id: str) -> bool:
    if not capture_id:
        return False
    with CAPTURE_LOCK:
        capture = CAPTURES.get(capture_id)
        return bool(capture and capture.get("stop_requested"))


def _capture_public_view(capture: dict[str, Any], include_result: bool = False) -> dict[str, Any]:
    view = {
        "capture_id": capture.get("capture_id"),
        "status": capture.get("status"),
        "kind": capture.get("kind"),
        "created_at": capture.get("created_at"),
        "started_at": capture.get("started_at"),
        "finished_at": capture.get("finished_at"),
        "seconds": capture.get("seconds"),
        "output_file": capture.get("output_file"),
        "output_dir": capture.get("output_dir"),
        "output_report": capture.get("output_report"),
        "stop_requested": capture.get("stop_requested", False),
        "error": capture.get("error"),
    }
    result = capture.get("result")
    if isinstance(result, dict):
        view.update(
            {
                "ok": result.get("ok"),
                "count": result.get("count"),
                "watched_seconds": result.get("watched_seconds"),
                "observed_pids": result.get("observed_pids"),
                "filtered_self_noise": result.get("filtered_self_noise"),
                "output_file_result": result.get("output_file_result"),
                "output_report_result": result.get("output_report_result"),
                "summary": result.get("summary"),
            }
        )
        if include_result:
            view["result"] = result
    return view


def _background_capture_runner(capture_id: str, kind: str, params: dict[str, Any]) -> None:
    with CAPTURE_LOCK:
        capture = CAPTURES.get(capture_id)
        if capture:
            capture["status"] = "running"
            capture["started_at"] = dt.datetime.now().isoformat(timespec="seconds")
    try:
        if kind == "watch_process":
            result = watch_process(**params, capture_id=capture_id)
        elif kind == "launch_and_watch":
            result = launch_and_watch(**params, capture_id=capture_id)
        else:
            result = {"ok": False, "error": f"Unknown capture kind: {kind}"}
        with CAPTURE_LOCK:
            capture = CAPTURES.get(capture_id)
            if capture:
                capture["result"] = result
                capture["status"] = "stopped" if result.get("stopped_by_request") else "completed"
                capture["finished_at"] = dt.datetime.now().isoformat(timespec="seconds")
                output_file_result = result.get("output_file_result")
                if isinstance(output_file_result, dict):
                    capture["output_file"] = output_file_result.get("path") or capture.get("output_file")
                output_report_result = result.get("output_report_result")
                if isinstance(output_report_result, dict):
                    capture["output_report"] = output_report_result.get("path") or capture.get("output_report")
    except Exception as exc:
        _log_debug(traceback.format_exc())
        with CAPTURE_LOCK:
            capture = CAPTURES.get(capture_id)
            if capture:
                capture["status"] = "failed"
                capture["error"] = str(exc)
                capture["traceback"] = traceback.format_exc(limit=5)
                capture["finished_at"] = dt.datetime.now().isoformat(timespec="seconds")


def _shorten(value: Any, limit: int = 160) -> str:
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _write_markdown_report(result: dict[str, Any], output_report: str) -> dict[str, Any]:
    if not output_report:
        return {"ok": False, "error": "output_report is empty"}
    path = os.path.abspath(output_report)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    lines = [
        "# Sysmon Live Capture",
        "",
        f"- Generated: {dt.datetime.now().isoformat(timespec='seconds')}",
        f"- OK: {result.get('ok')}",
        f"- Command: `{result.get('command') or ''}`",
        f"- Process name: `{result.get('process_name') or ''}`",
        f"- PID: `{result.get('pid') or result.get('root_pid') or ''}`",
        f"- Watched seconds: {result.get('watched_seconds') or result.get('seconds') or ''}",
        f"- Event count: {result.get('count') or summary.get('total_events') or 0}",
        f"- Filtered self-noise: {result.get('filtered_self_noise', 0)}",
        "",
        "## Event Types",
        "",
    ]
    by_type = summary.get("by_event_type") if isinstance(summary, dict) else {}
    if by_type:
        for name, count in by_type.items():
            lines.append(f"- `{name}`: {count}")
    else:
        lines.append("- No event type summary available.")
    lines.extend(["", "## Observed PIDs", ""])
    observed_pids = result.get("observed_pids")
    lines.append(", ".join(str(pid) for pid in observed_pids) if observed_pids else "None")
    for title, key in [
        ("Process Creations", "process_creations"),
        ("Network Events", "network_events"),
        ("File Events", "file_events"),
        ("Registry Events", "registry_events"),
    ]:
        lines.extend(["", f"## {title}", ""])
        items = summary.get(key) if isinstance(summary, dict) else None
        if not items:
            lines.append("None")
            continue
        for item in items[:50]:
            if key == "process_creations":
                lines.append(
                    f"- `{item.get('image')}` PID `{item.get('process_id')}` parent `{item.get('parent_process_id')}`"
                )
            elif key == "network_events":
                lines.append(
                    f"- `{item.get('image')}` PID `{item.get('process_id')}` -> `{item.get('destination')}` port `{item.get('port') or ''}`"
                )
            else:
                lines.append(
                    f"- `{item.get('image')}` PID `{item.get('process_id')}` -> `{_shorten(item.get('target'))}`"
                )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return {"ok": True, "path": path, "format": "md"}


def _write_result_file(result: dict[str, Any], output_file: str, output_format: str = "json") -> dict[str, Any]:
    if not output_file:
        return {"ok": False, "error": "output_file is empty"}
    output_format = (output_format or "json").strip().lower()
    path = os.path.abspath(output_file)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if output_format == "json":
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2, default=str)
    elif output_format == "csv":
        events = result.get("events")
        if not isinstance(events, list):
            return {"ok": False, "error": "CSV export requires result['events']"}
        columns = [
            "time_created",
            "record_id",
            "event_id",
            "event_type",
            "process_id",
            "image",
            "command_line",
            "parent_process_id",
            "parent_image",
            "user",
            "fields",
        ]
        with open(path, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for event in events:
                row = dict(event)
                row["fields"] = json.dumps(event.get("fields", {}), ensure_ascii=False, default=str)
                writer.writerow(row)
    else:
        return {"ok": False, "error": "output_format must be 'json' or 'csv'"}
    return {"ok": True, "path": path, "format": output_format}


def _apply_sysmon_config(config_path: str, timeout: int = 30) -> dict[str, Any]:
    config_path = os.path.abspath(config_path)
    if not os.path.exists(config_path):
        return {"ok": False, "error": f"Sysmon config not found: {config_path}"}
    if not os.path.exists(args.sysmon_exe):
        return {"ok": False, "error": f"Sysmon executable not found: {args.sysmon_exe}"}
    completed = subprocess.run(
        [args.sysmon_exe, "-c", config_path],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return {
        "ok": completed.returncode == 0,
        "config_path": config_path,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _expand_observed_pids_from_events(
    events: list[dict[str, Any]],
    observed_pids: set[int],
    process_name: str | None = None,
    image_contains: str | None = None,
) -> None:
    """Expand a watched PID set using direct matches and Sysmon process-create parent links."""
    changed = True
    while changed:
        changed = False
        for event in events:
            fields = event.get("fields", {})
            process_id = _safe_int(fields.get("ProcessId") or event.get("process_id"))
            parent_process_id = _safe_int(fields.get("ParentProcessId") or event.get("parent_process_id"))
            direct_match = False
            if process_name or image_contains:
                direct_match = _matches_filters(
                    event,
                    process_name=process_name,
                    image_contains=image_contains,
                )
            child_match = event.get("event_id") == 1 and parent_process_id in observed_pids
            if process_id is not None and (direct_match or child_match) and process_id not in observed_pids:
                observed_pids.add(process_id)
                changed = True


def _summarize(events: list[dict[str, Any]]) -> dict[str, Any]:
    by_type = Counter(event.get("event_type") for event in events)
    by_image = Counter(event.get("image") or "<unknown>" for event in events)
    by_event_id = Counter(str(event.get("event_id")) for event in events)
    network = []
    files = []
    registry = []
    processes = []
    for event in events:
        fields = event.get("fields", {})
        event_id = event.get("event_id")
        if event_id in EVENT_GROUPS["network"]:
            network.append(
                {
                    "time_created": event.get("time_created"),
                    "image": event.get("image"),
                    "process_id": event.get("process_id"),
                    "destination": fields.get("DestinationHostname") or fields.get("DestinationIp") or fields.get("QueryName"),
                    "port": fields.get("DestinationPort"),
                    "protocol": fields.get("Protocol"),
                }
            )
        elif event_id in EVENT_GROUPS["file"]:
            files.append(
                {
                    "time_created": event.get("time_created"),
                    "image": event.get("image"),
                    "process_id": event.get("process_id"),
                    "target": fields.get("TargetFilename"),
                }
            )
        elif event_id in EVENT_GROUPS["registry"]:
            registry.append(
                {
                    "time_created": event.get("time_created"),
                    "image": event.get("image"),
                    "process_id": event.get("process_id"),
                    "target": fields.get("TargetObject"),
                    "details": fields.get("Details"),
                }
            )
        elif event_id == 1:
            processes.append(
                {
                    "time_created": event.get("time_created"),
                    "image": event.get("image"),
                    "process_id": event.get("process_id"),
                    "command_line": event.get("command_line"),
                    "parent_image": event.get("parent_image"),
                    "parent_process_id": event.get("parent_process_id"),
                }
            )
    return {
        "total_events": len(events),
        "by_event_type": dict(by_type.most_common()),
        "by_event_id": dict(by_event_id.most_common()),
        "top_images": dict(by_image.most_common(20)),
        "process_creations": processes[:50],
        "network_events": network[:50],
        "file_events": files[:50],
        "registry_events": registry[:50],
    }


@mcp.tool()
def get_status(log_name: str = args.default_log, source_name: str = args.source_name) -> dict[str, Any]:
    """Check whether the configured Windows Event Log channel can be queried."""
    status: dict[str, Any] = {
        "is_admin": _is_admin(),
        "default_log": args.default_log,
        "source_name": source_name,
        "log_name": log_name,
        "event_groups": {name: sorted(ids) for name, ids in EVENT_GROUPS.items()},
        "sysmon_event_types": SYSMON_EVENT_TYPES,
    }
    try:
        sample = _query_events(log_name, source_name, seconds=86400, event_ids=None, max_events=1, include_xml=False)
        status["ok"] = True
        status["sample_event_found"] = bool(sample)
        status["sample_event"] = sample[0] if sample else None
    except Exception as exc:
        status["ok"] = False
        status["error"] = str(exc)
        status["traceback"] = traceback.format_exc(limit=3)
    return status


@mcp.tool()
def get_recent_events(
    seconds: int = 300,
    max_events: int = 200000,
    event_ids: str = "",
    groups: str = "",
    deep: bool = False,
    filter_self_noise: bool = True,
    process_name: str = "",
    pid: int = 0,
    image_contains: str = "",
    text_contains: str = "",
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    include_xml: bool = False,
    output_file: str = "",
    output_dir: str = "",
    output_format: str = "json",
    output_report: str = "",
    return_events: bool = True,
) -> dict[str, Any]:
    """Return recent Windows/Sysmon events filtered by event id, group, process name, PID, or text."""
    try:
        ids = _split_csv_ints(event_ids)
        group_ids = _event_group_ids(groups, deep=deep)
        if ids and group_ids:
            ids = sorted(set(ids).intersection(group_ids))
        else:
            ids = ids or group_ids
        events = _query_events(log_name, source_name, seconds, ids, max_events, include_xml)
        events = _filter_events(
            events,
            process_name=process_name or None,
            pid=pid or None,
            image_contains=image_contains or None,
            text_contains=text_contains or None,
        )
        filtered_self_noise = 0
        if filter_self_noise:
            watched_pids = {int(pid)} if pid else None
            filtered_events = []
            for event in events:
                if _is_self_process_access(event, watched_pids):
                    filtered_self_noise += 1
                    continue
                filtered_events.append(event)
            events = filtered_events
        result = {
            "ok": True,
            "count": len(events),
            "filter_self_noise": filter_self_noise,
            "filtered_self_noise": filtered_self_noise,
            "return_events": return_events,
            "output_dir": output_dir or None,
            "events": events,
        }
        if not output_file and output_dir:
            output_file = _auto_output_file(output_dir, "recent-events", output_format)
        if output_file:
            try:
                result["output_file_result"] = _write_result_file(result, output_file, output_format)
            except Exception as exc:
                result["output_file_result"] = {"ok": False, "error": str(exc)}
        if output_report:
            try:
                result["output_report_result"] = _write_markdown_report(result, output_report)
            except Exception as exc:
                result["output_report_result"] = {"ok": False, "error": str(exc)}
        if not return_events:
            result = _strip_events_for_response(result)
        return result
    except Exception as exc:
        _log_debug(traceback.format_exc())
        return {"ok": False, "error": str(exc), "traceback": traceback.format_exc(limit=5)}


@mcp.tool()
def watch_process(
    seconds: int = 60,
    process_name: str = "",
    pid: int = 0,
    include_children: bool = True,
    sysmon_config_before: str = "",
    sysmon_config_after: str = "",
    sysmon_settle_seconds: float = 1.0,
    groups: str = "process,network,file,registry",
    deep: bool = False,
    filter_self_noise: bool = True,
    poll_interval: float = 1.0,
    max_events: int = 200000,
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    output_file: str = "",
    output_dir: str = "",
    output_format: str = "json",
    output_report: str = "",
    return_events: bool = True,
    capture_id: str = "",
) -> dict[str, Any]:
    """Watch a process name or PID, optionally including child processes, and return events plus summary."""
    seconds = max(1, int(seconds))
    poll_interval = min(max(0.25, float(poll_interval)), 10.0)
    sysmon_settle_seconds = min(max(0.0, float(sysmon_settle_seconds)), 10.0)
    group_ids = _event_group_ids(groups, deep=deep)
    if include_children:
        group_ids = sorted(set(group_ids or []).union({1}))
    config_before_result: dict[str, Any] | None = None
    config_after_result: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    before_applied = False
    seen: set[Any] = set()
    collected: list[dict[str, Any]] = []
    filtered_self_noise = 0
    observed_pids: set[int] = {int(pid)} if pid else set()

    try:
        if sysmon_config_before:
            config_before_result = _apply_sysmon_config(sysmon_config_before)
            if not config_before_result.get("ok"):
                return {
                    "ok": False,
                    "stage": "sysmon_config_before",
                    "sysmon_config_before_result": config_before_result,
                }
            before_applied = True
            if sysmon_settle_seconds:
                time.sleep(sysmon_settle_seconds)

        start = _utc_now()
        deadline = time.time() + seconds

        while time.time() < deadline and len(collected) < max_events and not _capture_stop_requested(capture_id):
            if include_children and observed_pids:
                for observed_pid in list(observed_pids):
                    observed_pids.update(_descendant_pids(observed_pid))
            window = int((_utc_now() - start).total_seconds()) + 5
            events = _query_events(log_name, source_name, window, group_ids, max_events, include_xml=False)
            if include_children:
                _expand_observed_pids_from_events(
                    events,
                    observed_pids,
                    process_name=process_name or None,
                )
            for event in events:
                created = _parse_time(event.get("time_created"))
                if created and created < start:
                    continue
                key = event.get("record_id") or json.dumps(event, sort_keys=True, default=str)
                if key in seen:
                    continue
                direct_match = _matches_filters(event, process_name=process_name or None, pid=pid or None)
                child_match = include_children and bool(observed_pids) and bool(_event_pids(event).intersection(observed_pids))
                if not direct_match and not child_match:
                    continue
                if filter_self_noise and _is_self_process_access(event, observed_pids):
                    filtered_self_noise += 1
                    seen.add(key)
                    continue
                seen.add(key)
                collected.append(event)
                if len(collected) >= max_events:
                    break
            if time.time() < deadline:
                time.sleep(poll_interval)
        actual_seconds = int((_utc_now() - start).total_seconds())
        stopped_by_request = _capture_stop_requested(capture_id)
        result = {
            "ok": True,
            "capture_id": capture_id or None,
            "requested_seconds": seconds,
            "watched_seconds": actual_seconds,
            "stopped_by_request": stopped_by_request,
            "process_name": process_name or None,
            "pid": pid or None,
            "include_children": include_children,
            "deep": deep,
            "filter_self_noise": filter_self_noise,
            "filtered_self_noise": filtered_self_noise,
            "return_events": return_events,
            "output_dir": output_dir or None,
            "sysmon_config_before": sysmon_config_before or None,
            "sysmon_config_before_result": config_before_result,
            "sysmon_config_after": sysmon_config_after or None,
            "sysmon_config_after_result": config_after_result,
            "observed_pids": sorted(observed_pids),
            "count": len(collected),
            "summary": _summarize(collected),
            "events": collected,
        }
    except Exception as exc:
        _log_debug(traceback.format_exc())
        result = {"ok": False, "error": str(exc), "traceback": traceback.format_exc(limit=5)}
    finally:
        if sysmon_config_after and (before_applied or not sysmon_config_before):
            config_after_result = _apply_sysmon_config(sysmon_config_after)
            _log_debug(f"watch_process sysmon_config_after_result={config_after_result!r}")
            if result is not None:
                result["sysmon_config_after"] = sysmon_config_after
                result["sysmon_config_after_result"] = config_after_result
        if output_file and result is not None:
            try:
                result["output_file_result"] = _write_result_file(result, output_file, output_format)
            except Exception as exc:
                result["output_file_result"] = {"ok": False, "error": str(exc)}
        if not output_file and output_dir and result is not None:
            stem = process_name or f"pid-{pid or 'unknown'}"
            output_file = _auto_output_file(output_dir, stem, output_format)
            try:
                result["output_file_result"] = _write_result_file(result, output_file, output_format)
            except Exception as exc:
                result["output_file_result"] = {"ok": False, "error": str(exc)}
        if output_report and result is not None:
            try:
                result["output_report_result"] = _write_markdown_report(result, output_report)
            except Exception as exc:
                result["output_report_result"] = {"ok": False, "error": str(exc)}
        if result is not None and not return_events:
            result = _strip_events_for_response(result)
    return result or {"ok": False, "error": "watch_process ended without a result"}


@mcp.tool()
def launch_and_watch(
    command: str,
    seconds: int = 60,
    args_text: str = "",
    cwd: str = "",
    sysmon_config_before: str = "",
    sysmon_config_after: str = "",
    sysmon_settle_seconds: float = 1.0,
    groups: str = "process,network,file,registry",
    deep: bool = False,
    filter_self_noise: bool = True,
    poll_interval: float = 1.0,
    max_events: int = 200000,
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    output_file: str = "",
    output_dir: str = "",
    output_format: str = "json",
    output_report: str = "",
    return_events: bool = True,
    capture_id: str = "",
) -> dict[str, Any]:
    """Launch a program and watch its PID/process tree for a bounded live window."""
    seconds = max(1, int(seconds))
    poll_interval = min(max(0.25, float(poll_interval)), 10.0)
    sysmon_settle_seconds = min(max(0.0, float(sysmon_settle_seconds)), 10.0)
    group_ids = _event_group_ids(groups, deep=deep)
    config_before_result: dict[str, Any] | None = None
    config_after_result: dict[str, Any] | None = None
    process: subprocess.Popen[Any] | None = None
    result: dict[str, Any] | None = None
    before_applied = False

    try:
        if sysmon_config_before:
            config_before_result = _apply_sysmon_config(sysmon_config_before)
            if not config_before_result.get("ok"):
                return {
                    "ok": False,
                    "stage": "sysmon_config_before",
                    "sysmon_config_before_result": config_before_result,
                }
            before_applied = True
            if sysmon_settle_seconds:
                time.sleep(sysmon_settle_seconds)

        if args_text:
            command_line = subprocess.list2cmdline([command]) + " " + args_text
            process = subprocess.Popen(command_line, cwd=cwd or None)
        else:
            process = subprocess.Popen([command], cwd=cwd or None)
        root_pid = int(process.pid)
        start = _utc_now()
        deadline = time.time() + seconds
        seen: set[Any] = set()
        collected: list[dict[str, Any]] = []
        filtered_self_noise = 0
        observed_pids = {root_pid}

        while time.time() < deadline and len(collected) < max_events and not _capture_stop_requested(capture_id):
            observed_pids.update(_descendant_pids(root_pid))
            window = int((_utc_now() - start).total_seconds()) + 10
            events = _query_events(log_name, source_name, window, group_ids, max_events, include_xml=False)
            _expand_observed_pids_from_events(events, observed_pids)
            for event in _filter_events_by_pids(events, observed_pids):
                created = _parse_time(event.get("time_created"))
                if created and created < start:
                    continue
                key = event.get("record_id") or json.dumps(event, sort_keys=True, default=str)
                if key in seen:
                    continue
                if filter_self_noise and _is_self_process_access(event, observed_pids):
                    filtered_self_noise += 1
                    seen.add(key)
                    continue
                seen.add(key)
                collected.append(event)
                if len(collected) >= max_events:
                    break
            if time.time() < deadline:
                time.sleep(poll_interval)

        actual_seconds = int((_utc_now() - start).total_seconds())
        stopped_by_request = _capture_stop_requested(capture_id)
        result = {
            "ok": True,
            "capture_id": capture_id or None,
            "command": command,
            "args_text": args_text,
            "requested_seconds": seconds,
            "watched_seconds": actual_seconds,
            "stopped_by_request": stopped_by_request,
            "deep": deep,
            "filter_self_noise": filter_self_noise,
            "filtered_self_noise": filtered_self_noise,
            "return_events": return_events,
            "output_dir": output_dir or None,
            "sysmon_config_before": sysmon_config_before or None,
            "sysmon_config_before_result": config_before_result,
            "sysmon_config_after": sysmon_config_after or None,
            "sysmon_config_after_result": config_after_result,
            "root_pid": root_pid,
            "observed_pids": sorted(observed_pids),
            "count": len(collected),
            "summary": _summarize(collected),
            "events": collected,
        }
    except Exception as exc:
        _log_debug(traceback.format_exc())
        result = {"ok": False, "error": str(exc), "traceback": traceback.format_exc(limit=5)}
    finally:
        if sysmon_config_after and (before_applied or not sysmon_config_before):
            config_after_result = _apply_sysmon_config(sysmon_config_after)
            _log_debug(f"sysmon_config_after_result={config_after_result!r}")
            if result is not None:
                result["sysmon_config_after"] = sysmon_config_after
                result["sysmon_config_after_result"] = config_after_result
        if output_file and result is not None:
            try:
                result["output_file_result"] = _write_result_file(result, output_file, output_format)
            except Exception as exc:
                result["output_file_result"] = {"ok": False, "error": str(exc)}
        if not output_file and output_dir and result is not None:
            output_file = _auto_output_file(output_dir, command, output_format)
            try:
                result["output_file_result"] = _write_result_file(result, output_file, output_format)
            except Exception as exc:
                result["output_file_result"] = {"ok": False, "error": str(exc)}
        if output_report and result is not None:
            try:
                result["output_report_result"] = _write_markdown_report(result, output_report)
            except Exception as exc:
                result["output_report_result"] = {"ok": False, "error": str(exc)}
        if result is not None and not return_events:
            result = _strip_events_for_response(result)
    return result or {"ok": False, "error": "launch_and_watch ended without a result"}


@mcp.tool()
def start_watch_capture(
    seconds: int = 600,
    process_name: str = "",
    pid: int = 0,
    include_children: bool = True,
    sysmon_config_before: str = "",
    sysmon_config_after: str = "",
    sysmon_settle_seconds: float = 1.0,
    groups: str = "process,network,file,registry",
    deep: bool = False,
    filter_self_noise: bool = True,
    poll_interval: float = 1.0,
    max_events: int = 200000,
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    output_file: str = "",
    output_dir: str = "captures",
    output_format: str = "json",
    output_report: str = "",
) -> dict[str, Any]:
    """Start a background capture for an existing PID/process tree and return immediately."""
    capture_id = uuid.uuid4().hex
    if not output_file:
        output_file = _auto_output_file(output_dir, process_name or f"pid-{pid or 'unknown'}", output_format)
    if not output_report and output_file:
        output_report = os.path.splitext(output_file)[0] + ".md"
    params = {
        "seconds": seconds,
        "process_name": process_name,
        "pid": pid,
        "include_children": include_children,
        "sysmon_config_before": sysmon_config_before,
        "sysmon_config_after": sysmon_config_after,
        "sysmon_settle_seconds": sysmon_settle_seconds,
        "groups": groups,
        "deep": deep,
        "filter_self_noise": filter_self_noise,
        "poll_interval": poll_interval,
        "max_events": max_events,
        "log_name": log_name,
        "source_name": source_name,
        "output_file": output_file,
        "output_format": output_format,
        "output_report": output_report,
        "return_events": False,
    }
    capture = {
        "capture_id": capture_id,
        "status": "starting",
        "kind": "watch_process",
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "seconds": seconds,
        "output_file": os.path.abspath(output_file),
        "output_dir": os.path.abspath(output_dir) if output_dir else None,
        "output_report": os.path.abspath(output_report) if output_report else None,
        "stop_requested": False,
        "params": {key: value for key, value in params.items() if key not in {"return_events"}},
    }
    with CAPTURE_LOCK:
        CAPTURES[capture_id] = capture
    thread = threading.Thread(
        target=_background_capture_runner,
        args=(capture_id, "watch_process", params),
        name=f"sysmon-live-capture-{capture_id[:8]}",
        daemon=True,
    )
    capture["thread"] = thread
    thread.start()
    return {"ok": True, **_capture_public_view(capture)}


@mcp.tool()
def start_launch_capture(
    command: str,
    seconds: int = 600,
    args_text: str = "",
    cwd: str = "",
    sysmon_config_before: str = "",
    sysmon_config_after: str = "",
    sysmon_settle_seconds: float = 1.0,
    groups: str = "process,network,file,registry",
    deep: bool = False,
    filter_self_noise: bool = True,
    poll_interval: float = 1.0,
    max_events: int = 200000,
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    output_file: str = "",
    output_dir: str = "captures",
    output_format: str = "json",
    output_report: str = "",
) -> dict[str, Any]:
    """Start a background capture by launching a process and return immediately."""
    capture_id = uuid.uuid4().hex
    if not output_file:
        output_file = _auto_output_file(output_dir, command, output_format)
    if not output_report and output_file:
        output_report = os.path.splitext(output_file)[0] + ".md"
    params = {
        "command": command,
        "seconds": seconds,
        "args_text": args_text,
        "cwd": cwd,
        "sysmon_config_before": sysmon_config_before,
        "sysmon_config_after": sysmon_config_after,
        "sysmon_settle_seconds": sysmon_settle_seconds,
        "groups": groups,
        "deep": deep,
        "filter_self_noise": filter_self_noise,
        "poll_interval": poll_interval,
        "max_events": max_events,
        "log_name": log_name,
        "source_name": source_name,
        "output_file": output_file,
        "output_format": output_format,
        "output_report": output_report,
        "return_events": False,
    }
    capture = {
        "capture_id": capture_id,
        "status": "starting",
        "kind": "launch_and_watch",
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "seconds": seconds,
        "output_file": os.path.abspath(output_file),
        "output_dir": os.path.abspath(output_dir) if output_dir else None,
        "output_report": os.path.abspath(output_report) if output_report else None,
        "stop_requested": False,
        "params": {key: value for key, value in params.items() if key not in {"return_events"}},
    }
    with CAPTURE_LOCK:
        CAPTURES[capture_id] = capture
    thread = threading.Thread(
        target=_background_capture_runner,
        args=(capture_id, "launch_and_watch", params),
        name=f"sysmon-live-capture-{capture_id[:8]}",
        daemon=True,
    )
    capture["thread"] = thread
    thread.start()
    return {"ok": True, **_capture_public_view(capture)}


@mcp.tool()
def get_capture_status(capture_id: str) -> dict[str, Any]:
    """Return current status for a background capture."""
    with CAPTURE_LOCK:
        capture = CAPTURES.get(capture_id)
        if not capture:
            return {"ok": False, "error": f"Unknown capture_id: {capture_id}"}
        return {"ok": True, **_capture_public_view(capture)}


@mcp.tool()
def stop_capture(capture_id: str) -> dict[str, Any]:
    """Request that a running background capture stop early."""
    with CAPTURE_LOCK:
        capture = CAPTURES.get(capture_id)
        if not capture:
            return {"ok": False, "error": f"Unknown capture_id: {capture_id}"}
        capture["stop_requested"] = True
        if capture.get("status") in {"starting", "running"}:
            capture["status"] = "stopping"
        return {"ok": True, **_capture_public_view(capture)}


@mcp.tool()
def get_capture_result(capture_id: str, include_result: bool = False) -> dict[str, Any]:
    """Return final summary and output paths for a background capture."""
    with CAPTURE_LOCK:
        capture = CAPTURES.get(capture_id)
        if not capture:
            return {"ok": False, "error": f"Unknown capture_id: {capture_id}"}
        return {"ok": True, **_capture_public_view(capture, include_result=include_result)}


@mcp.tool()
def list_captures() -> dict[str, Any]:
    """List background captures tracked by this MCP server process."""
    with CAPTURE_LOCK:
        captures = [_capture_public_view(capture) for capture in CAPTURES.values()]
    captures.sort(key=lambda item: item.get("created_at") or "")
    return {"ok": True, "count": len(captures), "captures": captures}


@mcp.tool()
def summarize_recent(
    seconds: int = 300,
    process_name: str = "",
    pid: int = 0,
    groups: str = "process,network,file,registry",
    deep: bool = False,
    filter_self_noise: bool = True,
    max_events: int = 200000,
    log_name: str = args.default_log,
    source_name: str = args.source_name,
    output_file: str = "",
    output_dir: str = "",
    output_format: str = "json",
    output_report: str = "",
) -> dict[str, Any]:
    """Summarize recent process, network, file, and registry activity."""
    ids = _event_group_ids(groups, deep=deep)
    result = get_recent_events(
        seconds=seconds,
        max_events=max_events,
        event_ids=",".join(str(event_id) for event_id in ids or []),
        process_name=process_name,
        pid=pid,
        deep=False,
        filter_self_noise=filter_self_noise,
        log_name=log_name,
        source_name=source_name,
    )
    if not result.get("ok"):
        return result
    events = result["events"]
    summary_result = {
        "ok": True,
        "seconds": seconds,
        "deep": deep,
        "filter_self_noise": filter_self_noise,
        "filtered_self_noise": result.get("filtered_self_noise", 0),
        "output_dir": output_dir or None,
        "count": len(events),
        "summary": _summarize(events),
    }
    if not output_file and output_dir:
        output_file = _auto_output_file(output_dir, process_name or f"recent-{pid or 'all'}", output_format)
    if output_file:
        try:
            summary_result["output_file_result"] = _write_result_file(summary_result, output_file, output_format)
        except Exception as exc:
            summary_result["output_file_result"] = {"ok": False, "error": str(exc)}
    if output_report:
        try:
            summary_result["output_report_result"] = _write_markdown_report(summary_result, output_report)
        except Exception as exc:
            summary_result["output_report_result"] = {"ok": False, "error": str(exc)}
    return summary_result


@mcp.tool()
def explain_event_ids() -> dict[str, Any]:
    """Return the Sysmon Event ID mapping and supported groups."""
    return {
        "sysmon_event_types": SYSMON_EVENT_TYPES,
        "groups": {name: sorted(ids) for name, ids in EVENT_GROUPS.items()},
        "examples": {
            "process_create": "event_ids='1'",
            "network_and_dns": "groups='network'",
            "file_and_registry": "groups='file,registry'",
        },
    }


if __name__ == "__main__":
    mcp.run()
