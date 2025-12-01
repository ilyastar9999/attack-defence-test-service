from flask import Flask, request, jsonify
import sqlite3
import re

app = Flask(__name__)
DATABASE = 'flags.db'

def init_db():
    """Initialize the database and create the flags table if it doesn't exist."""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS flags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flag TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

@app.route('/')
def get_all_flags():
    """Get all flags from the database."""
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute('SELECT id, flag, timestamp FROM flags ORDER BY timestamp DESC')
        rows = cursor.fetchall()
        conn.close()
        
        flags = [{'id': row[0], 'flag': row[1], 'timestamp': row[2]} for row in rows]
        return jsonify({'flags': flags, 'count': len(flags)}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/put', methods=['PUT', 'POST'])
def add_flags():
    """Add a new flag to the database."""
    try:
        data = request.get_json()
        if not data or 'flag' not in data:
            return jsonify({'error': 'Flag is required'}), 400
        
        flag = data['flag']
        # Enforce A/D flag format: 31 alnum chars followed by '='
        if not isinstance(flag, str) or not re.fullmatch(r"[A-Za-z0-9]{31}=", flag):
            return jsonify({'error': 'Invalid flag format'}), 400
        
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO flags (flag) VALUES (?)', (flag,))
        conn.commit()
        flag_id = cursor.lastrowid
        conn.close()
        
        return jsonify({'message': 'Flag added successfully', 'id': flag_id}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == "__main__":
    init_db()
    app.run('0.0.0.0', 5000, debug=True)