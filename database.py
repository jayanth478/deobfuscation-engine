import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), 'logs.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            payload TEXT NOT NULL,
            decoded_payload TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            action_taken TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def log_request(ip_address, payload, decoded_payload, attack_type, risk_score, risk_level, action_taken):
    conn = get_db_connection()
    cursor = conn.cursor()
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute('''
        INSERT INTO security_logs 
        (timestamp, ip_address, payload, decoded_payload, attack_type, risk_score, risk_level, action_taken)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, ip_address, payload, decoded_payload, attack_type, risk_score, risk_level, action_taken))
    conn.commit()
    conn.close()

def get_logs(limit=100):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM security_logs ORDER BY id DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    stats = {}
    
    # General counts
    cursor.execute('SELECT COUNT(*) as total FROM security_logs')
    stats['total_requests'] = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as total FROM security_logs WHERE action_taken = 'Blocked'")
    stats['total_blocked'] = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as total FROM security_logs WHERE action_taken = 'Allowed'")
    stats['total_allowed'] = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as total FROM security_logs WHERE risk_level = 'Critical'")
    stats['critical_threats'] = cursor.fetchone()['total'] or 0

    # Risk level distribution
    cursor.execute('SELECT risk_level, COUNT(*) as count FROM security_logs GROUP BY risk_level')
    stats['risk_distribution'] = {row['risk_level']: row['count'] for row in cursor.fetchall()}
    # Ensure all risk levels exist in dict
    for level in ['Low', 'Medium', 'High', 'Critical']:
        if level not in stats['risk_distribution']:
            stats['risk_distribution'][level] = 0
            
    # Attack type distribution
    cursor.execute('SELECT attack_type, COUNT(*) as count FROM security_logs WHERE attack_type != \'None\' GROUP BY attack_type')
    stats['attack_distribution'] = {row['attack_type']: row['count'] for row in cursor.fetchall()}
    for atype in ['SQL Injection', 'XSS', 'Command Injection']:
        if atype not in stats['attack_distribution']:
            stats['attack_distribution'][atype] = 0
            
    conn.close()
    return stats
