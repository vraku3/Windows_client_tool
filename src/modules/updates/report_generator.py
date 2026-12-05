"""Self-contained HTML maintenance report — Windows Update / winget / Store /
cleanup results plus run history, in one file. Styling matches the app's
existing system_report conventions so it looks consistent with the rest of
the app rather than importing a new palette.
"""
import html
import logging
import os
import socket
import re
from core.formatting import format_size as _fmt_size
from core.semantic_colors import CHROME_PALETTES, SEMANTIC_PALETTES
from datetime import datetime
from typing import List, Optional

logger = logging.getLogger(__name__)

_CHR_DARK = CHROME_PALETTES["dark"]
_SEM_DARK = SEMANTIC_PALETTES["dark"]

UPDATE_REPORT_CSS = f"""
  body {{font-family:Segoe UI,Arial,sans-serif;background:{_CHR_DARK['surface_inactive']};color:{_CHR_DARK['text']};margin:20px;}}
  h1 {{color:{_CHR_DARK['text']};margin-bottom:4px;}} h2 {{color:{_SEM_DARK['info']};border-bottom:1px solid {_CHR_DARK['outline']};padding-bottom:4px;margin-top:28px;}}
  .sub {{color:{_CHR_DARK['text_muted']};margin-bottom:20px;}}
  .cards {{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:8px;}}
  .card {{background:{_CHR_DARK['surface']};border:1px solid {_CHR_DARK['outline']};border-radius:8px;padding:12px 18px;min-width:180px;}}
  .card .k {{font-size:11px;color:{_CHR_DARK['text_muted']};text-transform:uppercase;letter-spacing:.04em;}}
  .card .v {{font-size:17px;font-weight:600;margin-top:4px;}}
  table {{border-collapse:collapse;width:100%;margin-bottom:16px;}}
  th {{background:{_CHR_DARK['surface_inactive']};color:{_CHR_DARK['text_muted']};text-align:left;padding:6px 10px;}}
  td {{padding:5px 10px;border-bottom:1px solid {_CHR_DARK['outline']};}}
  .ok {{color:{_SEM_DARK['success']};}} .warn {{color:{_SEM_DARK['warning']};}} .held {{opacity:.7;}}
  pre {{background:{_CHR_DARK['surface_inactive']};border:1px solid {_CHR_DARK['outline']};border-radius:6px;padding:10px;overflow-x:auto;white-space:pre-wrap;}}
"""


def _esc(v) -> str:
    return html.escape(str(v) if v is not None else "")


def _shown(value) -> str:
    return "-" if value is None else _esc(value)


def _restart(value) -> str:
    return "-" if value is None else "yes" if value else "no"


def _render_deferred_section(wu_deferred: dict) -> tuple[str, str]:
    try:
        from modules.updates.wu_categories import LABELS
    except Exception:
        logger.warning("_render_deferred_section: falling back after an error", exc_info=True)
        LABELS = {}
    deferred_items = sorted(
        ((LABELS.get(cat, cat), int(count)) for cat, count in wu_deferred.items() if count),
        key=lambda item: (-item[1], item[0]))
    deferred_total = sum(count for _label, count in deferred_items)
    deferred_text = ", ".join(f"{label} {count}" for label, count in deferred_items)
    deferred_card = (f'<div class="card"><div class="k">Deferred by settings</div>'
                     f'<div class="v warn">{deferred_total} - {_esc(deferred_text)}</div></div>'
                     if deferred_total else "")
    deferred_section = ("<h2>Deferred by settings</h2>"
                        "<table><tr><th>Category</th><th>Offers skipped</th></tr>"
                        + "".join(f"<tr><td>{_esc(label)}</td><td>{count}</td></tr>"
                                  for label, count in deferred_items)
                        + "</table><p>These offers were not installed because the category "
                          "gate is off in Updates - Settings.</p>") if deferred_total else ""
    return deferred_card, deferred_section


def _render_store_section(store_read_refused: bool, store_changed: list, store_previous_at: Optional[str], store_triggered: bool) -> tuple[str, str]:
    if store_read_refused:
        store_text = "scan triggered; installed versions unreadable"
    elif store_changed:
        store_text = (f"{len(store_changed)} app(s) changed since "
                      f"{store_previous_at or 'the previous run'}")
    elif store_triggered and store_previous_at:
        store_text = f"scan triggered; no version change since {store_previous_at}"
    elif store_triggered:
        store_text = "scan triggered; first version snapshot"
    else:
        store_text = "not run"
    store_section = ("<h2>Microsoft Store changes since the previous run</h2><ul>"
                     + "".join(f"<li>{_esc(line)}</li>" for line in store_changed)
                     + "</ul>") if store_changed else ""
    return store_text, store_section


def render_update_report_html(data: dict, history: List[dict]) -> str:
    """data keys (all optional): wu_results, wu_held, winget_results, store_triggered,
    cleanup_freed, cleanup_deleted, dism_output — see stage_runners.py outputs."""
    hostname = data.get("hostname") or socket.gethostname()
    generated = data.get("generated") or datetime.now().strftime("%A, %d %B %Y, %H:%M")

    wu_results = data.get("wu_results") or []
    wu_held = data.get("wu_held") or []
    wu_deferred = data.get("wu_deferred") or {}
    winget_results = data.get("winget_results") or []
    store_triggered = data.get("store_triggered")
    store_changed = data.get("store_changed") or []
    store_previous_at = data.get("store_previous_at")
    store_read_refused = bool(data.get("store_read_refused"))
    cleanup_freed = data.get("cleanup_freed", 0)
    cleanup_deleted = data.get("cleanup_deleted", 0)
    dism_output = data.get("dism_output")
    pending_restart = data.get("wu_pending_restart")

    wu_rows = "".join(
        f"<tr><td>{_esc(r.get('title'))}</td><td>{_esc(r.get('kb'))}</td>"
        f"<td class=\"{'ok' if r.get('success') else 'warn'}\">{_esc(r.get('message'))}</td></tr>"
        for r in wu_results
    ) + "".join(
        f"<tr><td>{_esc(r.get('title'))}</td><td>{_esc(r.get('kb'))}</td>"
        f"<td class=\"held\">{_esc(r.get('message') or 'held')}</td></tr>"
        for r in wu_held
    ) or "<tr><td colspan=3>No Windows Update installs this run.</td></tr>"

    wg_rows = "".join(
        f"<tr><td>{_esc(r.get('name'))}</td><td>{_esc(r.get('id'))}</td>"
        f"<td>{_esc(r.get('before'))}</td><td>{_esc(r.get('after'))}</td>"
        f"<td class=\"{'ok' if r.get('confirmed') else 'warn'}\">"
        f"{'CONFIRMED' if r.get('confirmed') else _esc(r.get('state') or 'UNCHANGED')}</td></tr>"
        for r in winget_results
    ) or "<tr><td colspan=5>No winget updates this run.</td></tr>"

    hist_rows = "".join(
        f"<tr><td>{_esc(e.get('ts'))}</td><td>{_esc(_fmt_size(e['freed'])) if e.get('freed') is not None else '-'}</td>"
        f"<td>{_shown(e.get('updates'))}</td><td>{_shown(e.get('pending_restart'))}</td>"
        f"<td>{_shown(e.get('apps_confirmed'))}</td><td>{_shown(e.get('apps_need_you'))}</td>"
        f"<td>{_restart(e.get('machine_restart_pending'))}</td></tr>"
        for e in list(history)[-20:][::-1]
    ) or "<tr><td colspan=7>No prior runs recorded.</td></tr>"

    deferred_card, deferred_section = _render_deferred_section(wu_deferred)
    store_text, store_section = _render_store_section(store_read_refused, store_changed, store_previous_at, store_triggered)

    held_suffix = f", {len(wu_held)} held" if wu_held else ""
    cards = f"""
      <div class="card"><div class="k">Windows Update</div>
        <div class="v {'ok' if all(r.get('success') for r in wu_results) or not wu_results else 'warn'}">
          {_shown(data.get('wu_installed'))}/{len(wu_results)} installed{held_suffix}; {_shown(pending_restart)} awaiting restart
          {f'; Restart required to finish {pending_restart} update(s)' if pending_restart else ''}</div></div>
      {deferred_card}
      <div class="card"><div class="k">Winget</div><div class="v">{_shown(data.get('apps_confirmed'))} confirmed updated; {_shown(data.get('apps_need_you'))} needing you / broken</div></div>
      <div class="card"><div class="k">Machine restart pending</div><div class="v">{_restart(data.get('machine_restart_pending'))}</div></div>
      <div class="card"><div class="k">Microsoft Store</div>
        <div class="v">{_esc(store_text)}</div></div>
      <div class="card"><div class="k">Cleanup freed</div>
        <div class="v ok">{_esc(_fmt_size(cleanup_freed))} ({_esc(cleanup_deleted)} items)</div></div>
    """

    dism_section = ""
    if dism_output:
        dism_output = "\n".join(line for line in dism_output.splitlines()
                                if not re.match(r"^\s*\[[=\s.]*\d+(?:\.\d+)?%[=\s.]*\]\s*$", line))
        dism_section = f"""
        <h2>DISM Component Store Cleanup</h2>
        <pre>{_esc(dism_output)}</pre>
        """

    cleanup_rows = "".join(
        f"<tr><td>{_esc(area.get('area'))}</td><td>{_esc(_fmt_size(area.get('freed', 0)))}</td>"
        f"<td>{_esc(area.get('left'))}</td></tr>" for area in data.get("cleanup_areas", []))
    cleanup_section = (f"<h2>Cleanup by area</h2><p>{_esc(data.get('cleanup_left', ''))}</p>"
                       "<table><tr><th>Area</th><th>Cleaned</th><th>Left and why</th></tr>"
                       f"{cleanup_rows}</table>") if cleanup_rows else ""

    from modules.updates.stage_runners import outstanding_text
    outstanding_section = "<pre>" + _esc(outstanding_text(data.get("outstanding") or {})) + "</pre>"

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Maintenance Report — {_esc(hostname)}</title>
<style>
{UPDATE_REPORT_CSS}
</style>
</head>
<body>
<h1>&#x1f6e0;&#xfe0f; Maintenance Report</h1>
<div class="sub">Generated: {_esc(generated)} &nbsp;|&nbsp; Host: <b>{_esc(hostname)}</b></div>
{outstanding_section}
<div class="cards">{cards}</div>

<h2>Windows Update</h2>
<table><tr><th>Title</th><th>KB</th><th>Result</th></tr>{wu_rows}</table>
{deferred_section}

<h2>Winget packages</h2>
<table><tr><th>Package</th><th>Id</th><th>Before</th><th>After</th><th>Result</th></tr>{wg_rows}</table>
{store_section}
{dism_section}
{cleanup_section}
<h2>Run history (last 20)</h2>
<table><tr><th>Date</th><th>Freed</th><th>Windows updates installed</th><th>Windows awaiting restart</th><th>Apps confirmed</th><th>Apps needing you / broken</th><th>Machine restart pending</th></tr>{hist_rows}</table>
</body></html>"""


def write_report(app_data_dir: str, html_text: str) -> Optional[str]:
    """Write the report to {app_data_dir}/updates/report-<timestamp>.html and
    return the full path — or None (logging a warning) if there isn't enough
    free space to safely write it, rather than failing partway through."""
    updates_dir = os.path.join(app_data_dir, "updates")
    os.makedirs(updates_dir, exist_ok=True)

    from core.disk_space import check_report_preflight
    reason = check_report_preflight(updates_dir)
    if reason:
        logger.warning("Skipping report write: %s", reason)
        return None

    filename = f"report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
    path = os.path.join(updates_dir, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_text)
    return path
