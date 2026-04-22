from flask import Flask, request, render_template_string
import os

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    output = ""
    if request.method == 'POST':
        host = request.form.get('host')
        # VULNERABLE: OS Command Injection
        output = os.popen(f'ping -c 1 {host}').read()
    return render_template_string('''
    <html>
    <head>
        <style>
            body { background: #1a1a2e; color: #f8f8f2; font-family: monospace; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            input, button { width: 100%; padding: 10px; margin: 5px 0; }
            .output { background: #444; padding: 10px; border-radius: 4px; margin-top: 20px; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Host Ping Tool</h1>
            <form method="POST">
                <input type="text" name="host" placeholder="Enter host" required>
                <button type="submit">Ping Host</button>
            </form>
            {% if output %}
            <div class="output">
                <pre>{{ output }}</pre>
            </div>
            {% endif %}
        </div>
    </body>
    </html>
    ''')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)