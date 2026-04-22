from flask import Flask, request, render_template_string
import os

app = Flask(__name__)

@app.route('/')
def index():
    return render_template_string('''
<html>
<head>
    <style>
        body { background-color: #1a1a2e; color: #f8f8f2; font-family: monospace; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .card { background: #16161e; border-radius: 10px; padding: 20px; }
        input, button { width: 100%; padding: 10px; margin: 10px 0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <h1>Network Diagnostic Tool</h1>
            <form method="POST" action="/ping">
                <input type="text" name="host" placeholder="Enter host to ping" required>
                <button type="submit">Ping Host</button>
            </form>
        </div>
    </div>
</body>
</html>''')

@app.route('/ping', methods=['POST'])
def ping():
    host = request.form.get('host')
    # VULNERABLE: Command Injection via string interpolation
    output = os.popen(f"ping -c 1 {host}").read()
    return render_template_string(f'''
<html>
<head>
    <style>
        body {{ background-color: #1a1a2e; color: #f8f8f2; font-family: monospace; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .card {{ background: #16161e; border-radius: 10px; padding: 20px; }}
        pre {{ background: #0f0f15; padding: 10px; border-radius: 5px; white-space: pre-wrap; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <h2>Ping Results</h2>
            <pre>{output}</pre>
        </div>
    </div>
</body>
</html>''')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)"