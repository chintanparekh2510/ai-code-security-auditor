#!/usr/bin/env python3
"""
Example vulnerable code for testing the AI Code Security Auditor
This file intentionally contains security vulnerabilities for demonstration
"""

import os
import subprocess
import pickle
import sqlite3
import hashlib
import random
from flask import Flask, request, render_template_string

app = Flask(__name__)

# VULNERABILITY: Hardcoded credentials (CWE-798)
API_KEY = "sk-FAKE1234567890abcdef1234567890abcdef"
AWS_ACCESS_KEY_ID = "AKIAFAKEEXAMPLEKEY"
AWS_SECRET_ACCESS_KEY = "FAKESECRETKEY/THISISFAKEFORTESTING"
DATABASE_PASSWORD = "admin123"

# VULNERABILITY: Hardcoded database connection string
DB_CONNECTION = "mongodb://admin:password123@example.com:27017/mydb"

# VULNERABILITY: Weak cryptography (CWE-327)
def hash_password(password):
    """Insecure password hashing using MD5"""
    return hashlib.md5(password.encode()).hexdigest()

# VULNERABILITY: SQL Injection (CWE-89)
@app.route('/user/<username>')
def get_user(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Direct string concatenation in SQL query
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    
    result = cursor.fetchone()
    conn.close()
    return str(result)

# VULNERABILITY: Command Injection (CWE-78)
@app.route('/ping')
def ping_host():
    host = request.args.get('host', 'google.com')
    
    # Directly passing user input to system command
    result = os.system(f"ping -c 4 {host}")
    
    # Also vulnerable subprocess usage
    output = subprocess.check_output("ping -c 4 " + host, shell=True)
    
    return output.decode()

# VULNERABILITY: Path Traversal (CWE-22)
@app.route('/read_file')
def read_file():
    filename = request.args.get('file')
    
    # No validation of file path
    with open(filename, 'r') as f:
        content = f.read()
    
    return content

# VULNERABILITY: Insecure Deserialization (CWE-502)
@app.route('/load_data', methods=['POST'])
def load_data():
    data = request.get_data()
    
    # Unpickling untrusted data
    obj = pickle.loads(data)
    
    return str(obj)

# VULNERABILITY: Server-Side Template Injection
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    
    # Direct template rendering with user input
    template = f"<h1>Hello {{{{ {name} }}}}</h1>"
    return render_template_string(template)

# VULNERABILITY: Use of eval() with user input (CWE-95)
@app.route('/calculate')
def calculate():
    expression = request.args.get('expr', '1+1')
    
    # Evaluating user input
    result = eval(expression)
    
    return str(result)

# VULNERABILITY: Weak random number generation (CWE-338)
def generate_session_token():
    """Generate insecure session token"""
    # Using weak random for security-critical operation
    return ''.join([str(random.randint(0, 9)) for _ in range(16)])

# VULNERABILITY: Exception handling that reveals sensitive info
@app.route('/admin')
def admin_panel():
    try:
        # Some admin operation
        check_admin_privileges()
    except Exception as e:
        # Exposing full exception details
        return f"Error: {str(e)}\nStack trace: {traceback.format_exc()}"

# VULNERABILITY: Race condition in file operations (CWE-362)
def update_balance(user_id, amount):
    """Update user balance with race condition vulnerability"""
    # Read balance
    with open(f'balances/{user_id}.txt', 'r') as f:
        balance = float(f.read())
    
    # Race condition window here
    
    # Write new balance
    with open(f'balances/{user_id}.txt', 'w') as f:
        f.write(str(balance + amount))

# VULNERABILITY: Using assert for security checks (CWE-617)
def process_payment(amount, user_authenticated):
    # Assert can be disabled with -O flag
    assert user_authenticated, "User must be authenticated"
    
    # Process payment
    return "Payment processed"

# VULNERABILITY: XML External Entity (XXE) injection
import xml.etree.ElementTree as ET

@app.route('/parse_xml', methods=['POST'])
def parse_xml():
    xml_data = request.data
    
    # Parsing XML without disabling external entities
    root = ET.fromstring(xml_data)
    
    return "XML processed"

# VULNERABILITY: Insufficient input validation
@app.route('/transfer')
def transfer_funds():
    amount = request.args.get('amount')
    to_account = request.args.get('to')
    
    # No validation of amount (could be negative)
    # No validation of account format
    
    process_transfer(amount, to_account)
    return "Transfer complete"

# VULNERABILITY: Try-except pass pattern
def risky_operation():
    try:
        # Some operation that might fail
        perform_critical_operation()
    except:
        # Silently ignoring all exceptions
        pass

# VULNERABILITY: Using exec with user input
@app.route('/execute')
def execute_code():
    code = request.args.get('code')
    
    # Executing arbitrary code
    exec(code)
    
    return "Code executed"

# VULNERABILITY: Improper authentication check
@app.route('/sensitive_data')
def get_sensitive_data():
    # Checking for admin in URL instead of proper auth
    if 'admin' in request.url:
        return "Secret data: ..."
    else:
        return "Access denied"

if __name__ == '__main__':
    # VULNERABILITY: Debug mode enabled in production
    app.run(debug=True, host='0.0.0.0')
