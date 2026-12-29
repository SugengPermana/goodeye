"""Modul reporting: HTML self-contained, JSON, Markdown, dan laporan diff."""
from .report import (
    BRAND,
    BRAND_LINE,
    FORMATS,
    TAGLINE,
    build_report_data,
    generate_diff_report,
    generate_report,
    list_reports,
    render_html,
    render_json,
    render_markdown,
    resolve_report_file,
)

__all__ = [
    "BRAND", "TAGLINE", "BRAND_LINE", "FORMATS", "build_report_data",
    "render_html", "render_markdown", "render_json",
    "generate_report", "generate_diff_report", "list_reports", "resolve_report_file",
]
