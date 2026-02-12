from flask import Flask, request, render_template_string
import os
import subprocess
import pickle
import base64

app = Flask(__name__)

# Hardcoded secrets
API_KEY = "sk-proj-abc123xyz789secretkey"
DATABASE_URL = "postgresql://admin:password123@db.example.com/prod"

@app.route('/search')
def search():
    query = request.args.get('q', '')
    # XSS vulnerability - directly rendering user input
    html = f"<h1>Search Results for: {query}</h1>"
    return render_template_string(html)

@app.route('/download')
def download_file():
    filename = request.args.get('file', '')
    # Path traversal vulnerability
    filepath = os.path.join('/var/www/files', filename)
    with open(filepath, 'r') as f:
        return f.read()

@app.route('/execute')
def execute_command():
    cmd = request.args.get('cmd', 'ls')
    # Command injection vulnerability
    result = subprocess.check_output(cmd, shell=True)
    return result.decode()

@app.route('/load_session')
def load_session():
    data = request.args.get('session', '')
    # Insecure deserialization
    session = pickle.loads(base64.b64decode(data))
    return str(session)

if __name__ == '__main__':
    app.run(debug=True)
