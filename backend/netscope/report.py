"""The PDF report of one session.

Names come from the network, so all text is escaped before it reaches ReportLab,
whose paragraphs understand markup.
"""

from __future__ import annotations

import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from netscope import __version__

INK, SOFT, LINE = colors.HexColor("#16262b"), colors.HexColor("#54676d"), colors.HexColor("#d5dede")
ACCENT, SURFACE = colors.HexColor("#0b6666"), colors.HexColor("#eef3f3")
_SEVERITY = {
    "critical": colors.HexColor("#a3161f"), "high": colors.HexColor("#b4480c"),
    "medium": colors.HexColor("#7a5a00"), "info": colors.HexColor("#335a75"),
}  # fmt: skip
_LEVEL = {
    "good": ("Good", colors.HexColor("#0b6e4f")), "fair": ("Fair", colors.HexColor("#7a5a00")),
    "attention": ("Needs attention", colors.HexColor("#b4480c")),
    "risk": ("At risk", colors.HexColor("#a3161f")),
}  # fmt: skip
_WIDTH = A4[0] - 36 * mm - 12  # ReportLab frames keep 6 points free on each side
_ALERTS, _ROWS = 25, 30


def _style(name: str, size: float, **more) -> ParagraphStyle:
    options = {"fontName": "Helvetica", "leading": size * 1.4, "textColor": INK, **more}
    return ParagraphStyle(name, fontSize=size, **options)


_TITLE = _style("title", 22, fontName="Helvetica-Bold", spaceAfter=2)
_HEAD = _style("head", 13, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=5)
_TEXT = _style("text", 9)
_SMALL = _style("small", 8, textColor=SOFT)
_CELL = _style("cell", 8, wordWrap="CJK")  # breaks long names anywhere
_CELL_HEAD = _style("cellhead", 8, fontName="Helvetica-Bold", textColor=SOFT)


def _text(value: object, style: ParagraphStyle = _TEXT) -> Paragraph:
    """The built-in PDF fonts only know Western characters; others become '?'."""
    plain = " ".join(str(value).split()).replace("→", "to")
    return Paragraph(escape(plain.encode("cp1252", "replace").decode("cp1252")), style)


class _Bars(Flowable):
    """Horizontal bars with the name before and the amount behind."""

    def __init__(self, rows: list[tuple[str, int]]) -> None:
        super().__init__()
        self._rows = rows
        self.width, self.height = _WIDTH, 15 * len(rows)

    def draw(self) -> None:
        longest = max(size for _, size in self._rows) or 1
        canvas, y = self.canv, self.height
        for name, size in self._rows:
            y -= 15
            canvas.setFont("Helvetica", 8.5)
            canvas.setFillColor(INK)
            canvas.drawString(0, y + 4, name.encode("cp1252", "replace").decode("cp1252")[:34])
            length = max((self.width - 230) * size / longest, 1)
            canvas.setFillColor(ACCENT)
            canvas.rect(150, y + 2, length, 9, stroke=0, fill=1)
            canvas.setFillColor(SOFT)
            canvas.drawString(156 + length, y + 4, _size(size))


def build(data: dict) -> bytes:
    """`data` holds session, health, alerts, devices, services, places and encryption."""
    buffer = io.BytesIO()
    session = data["session"]
    document = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
        bottomMargin=20 * mm, title="NetScope network report", author="NetScope",
    )  # fmt: skip
    story = [
        _text("Network report", _TITLE),
        _text(_describe(session), _SMALL),
        Spacer(0, 8),
        _facts(session, data["devices"], data["alerts"]),
        *_health(data["health"]),
        *_alerts(data["alerts"]),
        *_traffic(data["services"], data["places"]),
        *_devices(data["devices"]),
        *_encryption(data["encryption"]),
        _text("About this report", _HEAD),
        _text(
            "NetScope only sees the traffic that reaches the computer it runs on. On a switched "
            "or wireless network that is mostly this computer's own traffic plus broadcasts, so a "
            "quiet report does not prove that every device is safe. Alerts are hints with "
            "evidence, not verdicts. Countries show where an address is registered, which is "
            "not always where the server stands."
        ),
    ]
    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def _footer(canvas, document) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(SOFT)
    made = datetime.now().strftime("%Y-%m-%d %H:%M")
    canvas.drawString(18 * mm, 11 * mm, f"NetScope {__version__}, made on {made}")
    canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, f"Page {document.page}")
    canvas.restoreState()


def _describe(session: dict) -> str:
    kinds = {
        "demo": "Demo with synthetic traffic, not a real network",
        "pcap": f"Capture file {session['source']}",
        "live": f"Live capture on {session['source']}",
        "discovery": "Network scan",
    }
    first, last = session["first_packet_at"], session["last_packet_at"]
    return kinds[session["mode"]] + (f", {_when(first)} to {_when(last)}" if first else "")


def _facts(session: dict, devices: list, alerts: list) -> Table:
    seconds = (session["last_packet_at"] or 0) - (session["first_packet_at"] or 0)
    facts = [
        ("Duration", _duration(seconds)), ("Data", _size(session["bytes"])),
        ("Packets", f"{session['packets']:,}"), ("Devices", len(devices)),
        ("Alerts", len(alerts)),
    ]  # fmt: skip
    big = _style("big", 13, fontName="Helvetica-Bold", alignment=TA_CENTER)
    label = _style("label", 7.5, textColor=SOFT, alignment=TA_CENTER)
    table = Table(
        [[_text(v, big) for _, v in facts], [_text(k, label) for k, _ in facts]],
        colWidths=[_WIDTH / len(facts)] * len(facts),
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SURFACE), ("TOPPADDING", (0, 0), (-1, 0), 9),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 9), ("ROUNDEDCORNERS", [5, 5, 5, 5]),
    ]))  # fmt: skip
    return table


def _health(health: dict | None) -> list:
    if health is None:
        return []
    word, color = _LEVEL[health["level"]]
    number = _style("score", 26, fontName="Helvetica-Bold", textColor=color, leading=28)
    parts = [
        _text("Health score", _HEAD),
        Table(
            [[_text(health["score"], number), _text(f"{word}. The score starts at 100 and loses "
              "points for each finding below.")]],
            colWidths=[22 * mm, _WIDTH - 22 * mm],
            style=[("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (0, 0), 0)],
        ),
    ]  # fmt: skip
    if health["lost"]:
        rows = [[f"-{item['points']}", item["title"], item["detail"]] for item in health["lost"]]
        parts.append(_table(["Points", "Finding", "What it means"], rows, [14, 52, 0]))
    if health["fine"]:
        parts += [Spacer(0, 5), _text("In order: " + "; ".join(health["fine"]) + ".", _SMALL)]
    return [KeepTogether(parts)]


def _alerts(alerts: list[dict]) -> list:
    parts = [_text("Alerts", _HEAD)]
    if not alerts:
        return [*parts, _text("No alerts were raised.")]
    order = list(_SEVERITY)
    ranked = sorted(alerts, key=lambda a: (a["reviewed"] or a["muted"], order.index(a["severity"])))
    for alert in ranked[:_ALERTS]:
        color = _SEVERITY[alert["severity"]]
        state = (
            "false alarm" if alert["verdict"] else "muted" if alert["muted"]
            else "reviewed" if alert["reviewed"] else "open"
        )  # fmt: skip
        title = _style("alert", 9.5, fontName="Helvetica-Bold", textColor=color)
        facts = "; ".join(f"{e['label']}: {e['observed']}" for e in alert["evidence"])
        cell = [
            _text(f"{alert['severity'].capitalize()}: {alert['title']}", title),
            _text(alert["summary"]),
            _text(facts, _SMALL),
            _text(f"{_when(alert['first_seen'])}, {state}", _SMALL),
        ]
        box = Table([[cell]], colWidths=[_WIDTH])
        box.setStyle(TableStyle([
            ("LINEBEFORE", (0, 0), (0, -1), 2.5, color), ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))  # fmt: skip
        parts += [box, Spacer(0, 5)]
    if len(ranked) > _ALERTS:
        parts.append(_text(f"{len(ranked) - _ALERTS} more alerts are not shown.", _SMALL))
    return parts


def _traffic(services: dict[str, int], places: dict) -> list:
    parts = []
    if services:
        top = list(services.items())[:10]
        parts.append(KeepTogether([_text("Traffic by service", _HEAD), _Bars(top)]))
    if places["places"]:
        rows = [(p["country"], p["bytes_sent"] + p["bytes_received"]) for p in places["places"]]
        title = "Traffic by country of registration"
        title += " (invented for the demo)" if places["invented"] else ""
        parts.append(KeepTogether([_text(title, _HEAD), _Bars(rows[:10])]))
    return parts


def _devices(devices: list[dict]) -> list:
    if not devices:
        return []
    ranked = sorted(devices, key=lambda d: -(d["bytes_sent"] + d["bytes_received"]))
    rows = [
        [
            d["label"] or d["hostname"] or "Unnamed", d["vendor"] or "Unknown",
            ", ".join(d["ips"][:2]), d["mac"], "yes" if d["trusted"] else "no",
            _size(d["bytes_sent"] + d["bytes_received"]),
        ]
        for d in ranked[:_ROWS]
    ]  # fmt: skip
    parts = [
        _text("Devices", _HEAD),
        _table(["Name", "Maker", "Address", "MAC", "Trusted", "Traffic"], rows,
               [38, 0, 33, 30, 15, 18]),
    ]  # fmt: skip
    if len(ranked) > _ROWS:
        parts.append(_text(f"{len(ranked) - _ROWS} more devices are not shown.", _SMALL))
    return parts


def _encryption(facts: dict) -> list:
    rows = [
        [f"{v['version']}{' (outdated)' if v['outdated'] else ''}", f"{v['connections']:,}"]
        for v in facts["tls"]["versions"]
    ]
    parts = [_text("Encryption", _HEAD)]
    if rows:
        parts.append(_table(["TLS version chosen by the server", "Connections"], rows, [0, 40]))
    if facts["readable"]:
        rows = [[r["service"], _size(r["bytes"]), r["why"]] for r in facts["readable"]]
        parts += [Spacer(0, 6), _table(["Readable service", "Data", "Why it matters"], rows,
                                       [32, 20, 0])]  # fmt: skip
    if not facts["tls"]["versions"] and not facts["readable"]:
        parts.append(_text("No TLS greeting and no unencrypted service was seen."))
    return [KeepTogether(parts)]


def _table(heading: list[str], rows: list[list], widths: list[float]) -> Table:
    """Widths in millimetres; 0 takes what is left."""
    rest = _WIDTH - sum(widths) * mm
    cells = [[_text(h, _CELL_HEAD) for h in heading]]
    cells += [[_text(value, _CELL) for value in row] for row in rows]
    table = Table(cells, colWidths=[w * mm or rest for w in widths], repeatRows=1)
    table.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))  # fmt: skip
    return table


def _when(moment: float | None) -> str:
    return datetime.fromtimestamp(moment).strftime("%Y-%m-%d %H:%M") if moment else "unknown"


def _duration(seconds: float) -> str:
    minutes, rest = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {rest} s"


def _size(size: float) -> str:
    for unit in ("B", "kB", "MB", "GB"):
        if size < 1000:
            return f"{size:.3g} {unit}" if size < 100 else f"{size:.0f} {unit}"
        size /= 1000
    return f"{size:.3g} TB"
