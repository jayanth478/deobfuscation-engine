import os
import tempfile
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file
import database
import waf
import pdf_generator

app = Flask(__name__)

# Ensure the database is initialized on startup
database.init_db()

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    """
    Interactive tester endpoint.
    Parses a payload, runs the WAF inspection, logs the result to the database,
    and returns details to the dashboard.
    """
    data = request.get_json() or {}
    payload = data.get('payload', '')
    ip_address = request.remote_addr or '127.0.0.1'
    
    # Run detection pipeline
    result = waf.ThreatDetector.inspect(payload)
    
    # Log the inspection event to database
    database.log_request(
        ip_address=ip_address,
        payload=result['original_payload'],
        decoded_payload=result['decoded_payload'],
        attack_type=result['attack_type'],
        risk_score=result['risk_score'],
        risk_level=result['risk_level'],
        action_taken=result['action_taken']
    )
    
    return jsonify({
        'status': 'success',
        'data': result
    })

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """
    Returns recent security logs for the dashboard.
    """
    try:
        logs = database.get_logs(limit=100)
        return jsonify({
            'status': 'success',
            'data': logs
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """
    Returns aggregated stats for the dashboard.
    """
    try:
        stats = database.get_stats()
        return jsonify({
            'status': 'success',
            'data': stats
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/report', methods=['GET'])
def download_report():
    """
    Generates a PDF report dynamically and streams it to the user.
    """
    filename = f"report_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}.pdf"
    temp_dir = tempfile.gettempdir()
    filepath = os.path.join(temp_dir, filename)
    
    try:
        pdf_generator.generate_pdf_report(filepath)
        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename,
            mimetype='application/pdf'
        )
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f"PDF generation failed: {str(e)}"
        }), 500

@app.route('/api/protected', methods=['GET', 'POST'])
def protected():
    """
    Simulated Protected Backend Endpoint.
    Acts as an inline inspection layer. Inspects all inputs (GET, POST, Cookies, JSON).
    If a critical threat is found, the WAF blocks it in real time.
    """
    ip_address = request.remote_addr or '127.0.0.1'
    payloads = []
    
    # Capture query string values
    for k, v in request.args.items():
        payloads.append((f"Query parameter '{k}'", v))
        
    # Capture form post data
    for k, v in request.form.items():
        payloads.append((f"Form parameter '{k}'", v))
        
    # Capture JSON values
    if request.is_json:
        try:
            def extract_json_vals(data, prefix=''):
                items = []
                if isinstance(data, dict):
                    for k, v in data.items():
                        items.extend(extract_json_vals(v, f"{prefix}{k}."))
                elif isinstance(data, list):
                    for i, val in enumerate(data):
                        items.extend(extract_json_vals(val, f"{prefix}{i}."))
                else:
                    items.append((prefix.rstrip('.'), str(data)))
                return items
                
            json_items = extract_json_vals(request.json)
            for k, v in json_items:
                payloads.append((f"JSON property '{k}'", v))
        except Exception:
            pass
            
    # Capture cookies (excluding Flask session)
    for k, v in request.cookies.items():
        if k != 'session':
            payloads.append((f"Cookie '{k}'", v))
            
    # Capture critical headers
    for h in ['User-Agent', 'Referer', 'X-Forwarded-For']:
        val = request.headers.get(h)
        if val:
            payloads.append((f"Header '{h}'", val))
            
    # Scan payloads
    highest_score = 0
    worst_result = None
    
    for source, val in payloads:
        if not val.strip():
            continue
            
        result = waf.ThreatDetector.inspect(val)
        
        # Log to the database if any indicator was triggered (risk score > 0)
        if result['risk_score'] > 0:
            database.log_request(
                ip_address=ip_address,
                payload=f"[{source}] {result['original_payload']}",
                decoded_payload=result['decoded_payload'],
                attack_type=result['attack_type'],
                risk_score=result['risk_score'],
                risk_level=result['risk_level'],
                action_taken=result['action_taken']
            )
            
        if result['risk_score'] > highest_score:
            highest_score = result['risk_score']
            worst_result = result
            
    # Real-time blocking decision
    if worst_result and worst_result['action_taken'] == 'Blocked':
        return jsonify({
            'status': 'blocked',
            'message': 'Request blocked by Antigravity WAF due to high security risk.',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'details': {
                'detected_attack': worst_result['attack_type'],
                'risk_level': worst_result['risk_level'],
                'risk_score': worst_result['risk_score'],
                'findings': worst_result['findings']
            }
        }), 403
        
    return jsonify({
        'status': 'allowed',
        'message': 'Success: Request passed security inspection and reached the protected server.',
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    })

if __name__ == '__main__':
    # Start on standard port 5000
    app.run(debug=True, host='0.0.0.0', port=5000)
