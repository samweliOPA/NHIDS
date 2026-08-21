"""Report Engine — generates PDF, CSV, JSON security reports"""
import json, csv, os, uuid, logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("report_engine")


# Report text used to hardcode model specifics (dataset, feature count,
# accuracy) as literal strings, which silently went stale the moment a model
# was retrained (verified: it still said "ADFA-LD · 1585 features" for the
# rootkit model after it was replaced with a 9-feature ADFA-WD-SAA model).
# These helpers pull the real metadata passed in via stats['dos_meta'] /
# stats['rootkit_meta'] (sourced from models/engine_config.json, updated by
# tools/train_rootkit_model.py whenever the model is retrained) so the report
# always describes whichever model is actually loaded.
def _model_tag(meta: dict | None) -> str:
    meta = meta or {}
    algo = meta.get('algorithm', 'Unknown')
    dataset = meta.get('dataset', 'unknown dataset')
    return f"{algo} · {dataset}"


def _model_status_line(loaded: bool, meta: dict | None) -> str:
    if not loaded:
        return "OFFLINE"
    meta = meta or {}
    algo = meta.get('algorithm', 'Unknown')
    acc = meta.get('accuracy')
    acc_str = f"{acc:.2f}% acc" if isinstance(acc, (int, float)) else "accuracy n/a"
    return f"LOADED — {algo} ({acc_str})"


def _features_line(meta: dict | None) -> str:
    meta = meta or {}
    n = meta.get('n_features', '?')
    dataset = meta.get('dataset', 'unknown dataset')
    return f"{n} ({dataset})"


def _model_meta_block(meta: dict | None) -> str:
    meta = meta or {}
    lines = [
        f"Dataset      : {meta.get('dataset', 'unknown')}",
        f"Features     : {meta.get('n_features', '?')}",
    ]
    for label, key in (("Accuracy", "accuracy"), ("Precision", "precision"),
                       ("Recall", "recall"), ("F1", "f1")):
        val = meta.get(key)
        if isinstance(val, (int, float)):
            lines.append(f"{label:<13}: {val:.2f}%")
    if meta.get('test_rows'):
        lines.append(f"Evaluated on : {meta['test_rows']} held-out rows "
                      f"(sessions never seen during training)")
    return "\n".join(lines)


REPORT_CONTENT = {
    "Executive Summary": lambda d: f"""
SUMMARY STATISTICS
------------------
Total Alerts   : {d['total']}
Unread         : {d['unread']}
Critical       : {d['critical']}
High           : {d['high']}
Medium         : {d['medium']}
Low            : {d['low']}

ATTACK TYPES
------------
DoS Alerts     : {d['dos']}
Rootkit Alerts : {d['rootkit']}

KEY FINDINGS
------------
{'[!] CRITICAL threats present — immediate action required.' if d['critical'] > 0 else '[OK] No critical threats.'}
{'[!] HIGH severity alerts present.' if d['high'] > 0 else '[OK] No high-severity alerts.'}

RECOMMENDATIONS
---------------
1. Review all CRITICAL and HIGH alerts immediately.
2. Validate DoS detections against network flow evidence.
3. Validate Rootkit alerts against syscall audit logs.
4. Export and preserve this report as forensic evidence.
""",
    "Detailed Analysis": lambda d: f"""
[1] ALERT BREAKDOWN
-------------------
Total    : {d['total']}    Unread : {d['unread']}
Critical : {d['critical']}    High   : {d['high']}
Medium   : {d['medium']}    Low    : {d['low']}

[2] ATTACK DISTRIBUTION
-----------------------
DoS Alerts     : {d['dos']}   ({_model_tag(d.get('dos_meta'))})
Rootkit Alerts : {d['rootkit']}  ({_model_tag(d.get('rootkit_meta'))})

[3] MODEL STATUS
----------------
DoS Model     : {_model_status_line(d.get('dos_loaded'), d.get('dos_meta'))}
Rootkit Model : {_model_status_line(d.get('rootkit_loaded'), d.get('rootkit_meta'))}
Features DoS  : {_features_line(d.get('dos_meta'))}
Features RK   : {_features_line(d.get('rootkit_meta'))}

[4] RECOMMENDATIONS
-------------------
1. Investigate CRITICAL alerts before session close.
2. Cross-reference DoS alerts with flow rate anomalies.
3. Cross-reference Rootkit alerts with process/parent-child context.
4. Archive this report as part of the incident record.
""",
    "Detection Report": lambda d: f"""
[DoS DETECTION — {_model_tag(d.get('dos_meta'))}]
{'-' * (16 + len(_model_tag(d.get('dos_meta'))))}
{_model_meta_block(d.get('dos_meta'))}
Total Alerts : {d['dos']}

Severity Breakdown:
  CRITICAL : {d['critical']}
  HIGH     : {d['high']}
  MEDIUM   : {d['medium']}
  LOW      : {d['low']}

[ROOTKIT DETECTION — {_model_tag(d.get('rootkit_meta'))}]
{'-' * (21 + len(_model_tag(d.get('rootkit_meta'))))}
{_model_meta_block(d.get('rootkit_meta'))}
Total Alerts : {d['rootkit']}

RECOMMENDATIONS
---------------
1. Validate DoS alerts against real flow-rate evidence.
2. Validate Rootkit detections against process/parent-child context.
3. Retrain models if false-positive rate exceeds 5%.
""",
    "Traffic Analysis": lambda d: f"""
[CAPTURE STATISTICS]
--------------------
Total Alerts      : {d['total']}
DoS Detections    : {d['dos']}
Rootkit Detections: {d['rootkit']}
Unacknowledged    : {d['unread']}

[ANOMALY INDICATORS]
--------------------
{'[!] DoS alerts detected — possible flood attack.' if d['dos'] > 0 else '[OK] No DoS anomaly signatures.'}
{'[!] Rootkit activity detected — review syscall logs.' if d['rootkit'] > 0 else '[OK] No rootkit anomaly signatures.'}

RECOMMENDATIONS
---------------
1. Enable live capture for real-time flow statistics.
2. Filter high-volume source IPs for DoS correlation.
3. Schedule automated traffic reports during peak hours.
""",
}

def build_text_report(report_type: str, stats: dict, file_path: str = None) -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    saved = f"\nSaved To : {file_path}\n" if file_path else ""
    body = REPORT_CONTENT.get(report_type, lambda d: "")(stats)
    return f"""
================================================================
           NHIDS — Network & Host Intrusion Detection System
                  SECURITY INTELLIGENCE REPORT
================================================================
  Report Type : {report_type}
  Generated   : {ts}{saved}
----------------------------------------------------------------
{body}
================================================================
  NHIDS · Hybrid DoS & Rootkit Detection Platform
  Generated automatically — handle as sensitive security data.
================================================================
""".strip()


def _severity_pie_chart(stats: dict):
    """A small severity-distribution pie + legend for the PDF report.

    Returns None when there's nothing to chart (no alerts yet) so callers can
    skip adding it rather than render an empty/misleading drawing.
    """
    from reportlab.graphics.shapes import Drawing, String
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.charts.legends import Legend
    from reportlab.lib import colors as rl_colors

    sev_colors = {
        'critical': rl_colors.HexColor('#EF4444'),
        'high':     rl_colors.HexColor('#F59E0B'),
        'medium':   rl_colors.HexColor('#7C3AED'),
        'low':      rl_colors.HexColor('#10B981'),
    }
    data, chart_colors, legend_labels = [], [], []
    for sev, color in sev_colors.items():
        val = int(stats.get(sev, 0) or 0)
        if val > 0:
            data.append(val)
            chart_colors.append(color)
            legend_labels.append(f"{sev.upper()} ({val})")

    if not data:
        return None

    d = Drawing(280, 140)
    pie = Pie()
    pie.x, pie.y = 15, 10
    pie.width = pie.height = 120
    pie.data = data
    pie.labels = None
    pie.simpleLabels = False
    for i, color in enumerate(chart_colors):
        pie.slices[i].fillColor = color
        pie.slices[i].strokeColor = rl_colors.white
        pie.slices[i].strokeWidth = 1.5
    d.add(pie)

    legend = Legend()
    legend.x, legend.y = 165, 95
    legend.dx = legend.dy = 8
    legend.fontName = 'Helvetica'
    legend.fontSize = 9
    legend.columnMaximum = 10
    legend.colorNamePairs = list(zip(chart_colors, legend_labels))
    d.add(legend)

    d.add(String(15, 128, "Severity Distribution", fontName='Helvetica-Bold', fontSize=9,
                 fillColor=rl_colors.HexColor('#334155')))
    return d


def generate_pdf(file_path: str, report_type: str, stats: dict, alerts: list,
                  include_charts: bool = True) -> bool:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch, mm
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                         Table, TableStyle, HRFlowable)
        from reportlab.lib.enums import TA_CENTER, TA_LEFT

        doc = SimpleDocTemplate(file_path, pagesize=A4,
                                rightMargin=20*mm, leftMargin=20*mm,
                                topMargin=20*mm, bottomMargin=20*mm)
        styles = getSampleStyleSheet()

        # Custom styles
        title_style = ParagraphStyle('Title2', parent=styles['Title'],
                                      fontSize=18, textColor=colors.HexColor('#00D4FF'),
                                      spaceAfter=4, alignment=TA_CENTER)
        subtitle_style = ParagraphStyle('Sub', parent=styles['Normal'],
                                         fontSize=10, textColor=colors.HexColor('#8BA3C7'),
                                         spaceAfter=12, alignment=TA_CENTER)
        heading_style = ParagraphStyle('H2', parent=styles['Heading2'],
                                        fontSize=12, textColor=colors.HexColor('#00D4FF'),
                                        spaceBefore=12, spaceAfter=6)
        normal_style = ParagraphStyle('N2', parent=styles['Normal'],
                                       fontSize=9, textColor=colors.HexColor('#334155'),
                                       spaceAfter=4, leading=14)
        mono_style   = ParagraphStyle('Mono', parent=styles['Code'],
                                       fontSize=8, textColor=colors.HexColor('#1A2332'),
                                       backColor=colors.HexColor('#F1F5F9'),
                                       leftIndent=8, spaceAfter=4)

        def sev_color(sev):
            return {'CRITICAL': '#EF4444','HIGH':'#F59E0B','MEDIUM':'#7C3AED','LOW':'#10B981'}.get(sev, '#64748B')

        story = []

        # ── Cover ──
        story.append(Spacer(1, 10*mm))
        story.append(Paragraph("NHIDS", title_style))
        story.append(Paragraph("Network & Host Intrusion Detection System", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#00D4FF')))
        story.append(Spacer(1, 4*mm))
        story.append(Paragraph(f"<b>{report_type}</b>", ParagraphStyle('RT',
                     parent=styles['Normal'], fontSize=14, alignment=TA_CENTER,
                     textColor=colors.HexColor('#0F172A'), spaceAfter=4)))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                     subtitle_style))
        story.append(Spacer(1, 6*mm))

        # ── Stats table ──
        story.append(Paragraph("Detection Statistics", heading_style))
        stat_data = [
            ['Metric', 'Count'],
            ['Total Alerts', str(stats.get('total',0))],
            ['Critical',     str(stats.get('critical',0))],
            ['High',         str(stats.get('high',0))],
            ['Medium',       str(stats.get('medium',0))],
            ['Low',          str(stats.get('low',0))],
            ['DoS Alerts',   str(stats.get('dos',0))],
            ['Rootkit Alerts', str(stats.get('rootkit',0))],
            ['Unacknowledged', str(stats.get('unread',0))],
        ]
        st = Table(stat_data, colWidths=[100*mm, 40*mm])
        st.setStyle(TableStyle([
            ('BACKGROUND', (0,0),(-1,0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR',  (0,0),(-1,0), colors.HexColor('#00D4FF')),
            ('FONTNAME',   (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0),(-1,-1), 9),
            ('BACKGROUND', (0,1),(-1,-1), colors.HexColor('#F8FAFC')),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#F1F5F9')]),
            ('GRID', (0,0),(-1,-1), 0.5, colors.HexColor('#CBD5E1')),
            ('ALIGN', (1,0),(1,-1), 'CENTER'),
            ('LEFTPADDING', (0,0),(-1,-1), 8),
            ('RIGHTPADDING', (0,0),(-1,-1), 8),
            ('TOPPADDING', (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
        ]))
        story.append(st)
        story.append(Spacer(1, 6*mm))

        # ── Severity chart (optional — Reports tab "Include Charts") ──
        if include_charts:
            chart = _severity_pie_chart(stats)
            if chart is not None:
                story.append(chart)
                story.append(Spacer(1, 4*mm))

        # ── Report body ──
        story.append(Paragraph("Analysis", heading_style))
        body_text = REPORT_CONTENT.get(report_type, lambda d: "")(stats)
        for line in body_text.strip().split('\n'):
            line = line.strip()
            if not line:
                story.append(Spacer(1, 2*mm))
            elif line.startswith('[') and line.endswith(']') or line.endswith('---') or line.endswith('---'):
                story.append(Paragraph(f"<b>{line}</b>", ParagraphStyle('SH',
                             parent=styles['Normal'], fontSize=9,
                             textColor=colors.HexColor('#475569'), spaceAfter=2)))
            else:
                story.append(Paragraph(line, normal_style))

        # ── Alerts table ──
        if alerts:
            story.append(Spacer(1, 6*mm))
            story.append(Paragraph("Recent Alerts", heading_style))
            tbl_data = [['Alert ID','Time','Type','Severity','Source IP','Confidence']]
            for a in alerts[:30]:
                tbl_data.append([
                    a.get('alert_id','')[:14],
                    a.get('timestamp',''),
                    a.get('detection_type',''),
                    a.get('severity',''),
                    a.get('source_ip',''),
                    f"{a.get('confidence',0):.1f}%",
                ])
            at = Table(tbl_data, colWidths=[35*mm,22*mm,22*mm,22*mm,35*mm,22*mm])
            row_styles = [
                ('BACKGROUND', (0,0),(-1,0), colors.HexColor('#0F172A')),
                ('TEXTCOLOR',  (0,0),(-1,0), colors.HexColor('#00D4FF')),
                ('FONTNAME',   (0,0),(-1,0), 'Helvetica-Bold'),
                ('FONTSIZE',   (0,0),(-1,-1), 8),
                ('GRID', (0,0),(-1,-1), 0.5, colors.HexColor('#CBD5E1')),
                ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#F1F5F9')]),
                ('LEFTPADDING', (0,0),(-1,-1), 4),
                ('TOPPADDING',  (0,0),(-1,-1), 4),
                ('BOTTOMPADDING',(0,0),(-1,-1), 4),
            ]
            # Color severity cells
            for i, row in enumerate(tbl_data[1:], 1):
                sev = row[3]
                c = sev_color(sev)
                row_styles.append(('TEXTCOLOR', (3,i),(3,i), colors.HexColor(c)))
                row_styles.append(('FONTNAME', (3,i),(3,i), 'Helvetica-Bold'))
            at.setStyle(TableStyle(row_styles))
            story.append(at)

        # ── Footer ──
        story.append(Spacer(1, 8*mm))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor('#CBD5E1')))
        story.append(Paragraph("NHIDS · Hybrid DoS & Rootkit Detection Platform · Confidential",
                     ParagraphStyle('Footer', parent=styles['Normal'], fontSize=7,
                                    textColor=colors.HexColor('#94A3B8'), alignment=TA_CENTER,
                                    spaceBefore=4)))

        doc.build(story)
        return True
    except Exception as e:
        logger.exception("PDF generation failed: %s", e)
        return False


def generate_csv(file_path: str, alerts: list) -> bool:
    try:
        fields = ['alert_id','timestamp','detection_type','attack_type','severity',
                  'confidence','source_ip','dest_ip','protocol','model','acknowledged']
        with open(file_path, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
            w.writeheader()
            w.writerows(alerts)
        return True
    except Exception as e:
        logger.error("CSV generation failed: %s", e)
        return False


def generate_json(file_path: str, report_type: str, stats: dict, alerts: list) -> bool:
    try:
        payload = {
            'report_type': report_type,
            'generated_at': datetime.now().isoformat(),
            'statistics': stats,
            'alerts': alerts,
        }
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2, default=str)
        return True
    except Exception as e:
        logger.error("JSON generation failed: %s", e)
        return False
