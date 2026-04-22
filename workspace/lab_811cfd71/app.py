from flask import Flask, request, render_template_string
import os

app = Flask(__name__)

index_html = '''<!DOCTYPE html>
<html>
<head>
    <style>
        body { background: #1a1a2e; color: #f8f8f2; font-family: Arial, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .card { background: #2d2d3f; padding: 2rem; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); width: 300px; }
        input, button { width: 100%; padding: 0.5rem; margin: 0.5rem 0; border-radius: 4px; border: none; }
        button { background: #6272a4; color: white; cursor: pointer; }
        button:hover { background: #44475a; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Network Ping Utility</h2>
        <form action="/ping" method="post">
            <input type="text" name="host" placeholder="Enter host" required>
            <button type="submit">Ping Host</button>
        </form>
    </div>
</body>
</html>'''

ping_html = '''<!DOCTYPE html>
<html>
<head>
    <style>
        body { background: #1a1a2e; color: #f8f8f2; font-family: Arial, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .card { background: #2d2d3f; padding: 2rem; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); width: 300px; }
        pre { background: #44475a; color: #f8f8f2; padding: 1rem; border-radius: 4px; font-family: monospace; }
        a { color: #6272a4; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Ping Results</h2>
        <pre>{{ output }}</pre>
        <a href="/">Back</a>
    </div>
</body>
</html>'''

@app.route('/', methods=['GET'])
def index():
    return render_template_string(index_html)

@app.route('/ping', methods=['POST'])
def ping():
    host = request.form.get('host')
    output = os.popen(f"ping -c 1 {host}").read()  # VULNERABLE: OS Command Injection
    return render_template_string(ping_html, output=output)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)