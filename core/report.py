"""Chain-of-custody report: one per case, written to reports/ after the
case is sealed (report references the seal hash, so it can't be inside
the sealed tree, that's why reports/ is excluded in Case.SEALED_TREE_EXCLUDE).
"""
from __future__ import annotations

import html
from pathlib import Path

from core.case import Case


def generate_html_report(case: Case, seal_path: Path) -> Path:
    seal_hash = Path(seal_path).read_text().strip()
    rows = []
    for item in case.data["evidence_items"]:
        rows.append(f"""
        <tr>
          <td>{html.escape(item['evidence_id'])}</td>
          <td>{html.escape(item['source_description'])}</td>
          <td>{html.escape(item['image_sha256'] or '')}</td>
          <td>{html.escape(item['imaging_started_at'] or '')}</td>
          <td>{html.escape(item['imaging_completed_at'] or '')}</td>
          <td>{len(item['bad_sectors'])}</td>
        </tr>""")

    out = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{html.escape(case.data['case_id'])} report</title></head>
<body>
<h1>{html.escape(case.data['case_id'])}</h1>
<p>Investigator: {html.escape(case.data['investigator'])}</p>
<p>Created: {html.escape(case.data['created_at'])}</p>
<p>Closed: {html.escape(case.data['closed_at'] or '')}</p>
<p>Seal (tree SHA-256): <code>{html.escape(seal_hash)}</code></p>
<h2>Evidence</h2>
<table border="1" cellpadding="4">
<tr><th>ID</th><th>Source</th><th>Image SHA-256</th><th>Imaging Started</th><th>Imaging Completed</th><th>Bad Sectors</th></tr>
{''.join(rows)}
</table>
<h2>Audit Log</h2>
<table border="1" cellpadding="4">
<tr><th>Timestamp</th><th>Action</th><th>Detail</th></tr>
{''.join(f"<tr><td>{html.escape(e['timestamp'])}</td><td>{html.escape(e['action'])}</td><td>{html.escape(e['detail'])}</td></tr>" for e in case.data['audit_log'])}
</table>
</body></html>
"""
    out_path = case.case_dir / "reports" / f"{case.data['case_id']}_report.html"
    out_path.write_text(out)
    return out_path
