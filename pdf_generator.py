import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from database import get_db_connection

def generate_pdf_report(output_path):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get stats
    cursor.execute('SELECT COUNT(*) as total FROM security_logs')
    total_requests = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as total FROM security_logs WHERE action_taken = 'Blocked'")
    blocked_requests = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as total FROM security_logs WHERE risk_level = 'Critical'")
    critical_threats = cursor.fetchone()['total'] or 0

    # Get recent logs (up to 30)
    cursor.execute('SELECT timestamp, ip_address, attack_type, risk_level, action_taken FROM security_logs ORDER BY id DESC LIMIT 30')
    logs = cursor.fetchall()
    conn.close()
    
    # Setup document
    doc = SimpleDocTemplate(output_path, pagesize=letter,
                            rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    story = []
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=24,
        textColor=colors.HexColor('#0F172A'), # slate-900
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        textColor=colors.HexColor('#64748B'), # slate-500
        spaceAfter=25
    )
    
    heading_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=14,
        textColor=colors.HexColor('#1E293B'),
        spaceBefore=15,
        spaceAfter=10
    )
    
    body_style = ParagraphStyle(
        'BodyText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        textColor=colors.HexColor('#334155'),
        spaceAfter=8
    )

    # Document Header
    story.append(Paragraph("Security Inspection & WAF Activity Report", title_style))
    story.append(Paragraph(f"Generated automatically on: {os.path.basename(output_path).replace('report_', '').replace('.pdf', '')}", subtitle_style))
    story.append(Spacer(1, 10))
    
    # Stats Table
    story.append(Paragraph("Executive Summary Statistics", heading_style))
    
    stats_data = [
        [Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Value</b>", body_style), Paragraph("<b>Status / Description</b>", body_style)],
        [Paragraph("Total Inspected Requests", body_style), str(total_requests), Paragraph("All analyzed client transactions", body_style)],
        [Paragraph("Attacks Blocked", body_style), str(blocked_requests), Paragraph("High & Critical risk queries auto-blocked", body_style)],
        [Paragraph("Critical Threats Prevented", body_style), str(critical_threats), Paragraph("Immediate execution vectors neutralized", body_style)]
    ]
    
    stats_table = Table(stats_data, colWidths=[200, 100, 230])
    stats_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#F1F5F9')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#0F172A')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('BOTTOMPADDING', (0,0), (-1,0), 8),
        ('BACKGROUND', (0,1), (-1,-1), colors.HexColor('#F8FAFC')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E2E8F0')),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 20))
    
    # Recent Log Table
    story.append(Paragraph("Recent Blocked/Logged Attack Records", heading_style))
    
    log_data = [
        [
            Paragraph("<b>Timestamp</b>", body_style),
            Paragraph("<b>Client IP</b>", body_style),
            Paragraph("<b>Attack Type</b>", body_style),
            Paragraph("<b>Risk Level</b>", body_style),
            Paragraph("<b>Action</b>", body_style)
        ]
    ]
    
    for log in logs:
        # Style critical elements with appropriate colors
        risk_color = '#000000'
        if log['risk_level'] == 'Critical':
            risk_color = '#EF4444' # red-500
        elif log['risk_level'] == 'High':
            risk_color = '#F97316' # orange-500
        elif log['risk_level'] == 'Medium':
            risk_color = '#F59E0B' # amber-500
        else:
            risk_color = '#10B981' # emerald-500
            
        action_color = '#10B981' if log['action_taken'] == 'Allowed' else '#EF4444'
        
        log_data.append([
            Paragraph(log['timestamp'], body_style),
            Paragraph(log['ip_address'], body_style),
            Paragraph(log['attack_type'], body_style),
            Paragraph(f"<font color='{risk_color}'><b>{log['risk_level']}</b></font>", body_style),
            Paragraph(f"<font color='{action_color}'><b>{log['action_taken']}</b></font>", body_style)
        ])
        
    log_table = Table(log_data, colWidths=[120, 100, 130, 90, 90])
    log_table_style = TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#FFFFFF')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E2E8F0')),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ])
    
    # Alternate row colors
    for i in range(1, len(log_data)):
        if i % 2 == 0:
            log_table_style.add('BACKGROUND', (0, i), (-1, i), colors.HexColor('#F8FAFC'))
            
    log_table.setStyle(log_table_style)
    story.append(log_table)
    
    # Build Document
    doc.build(story)
