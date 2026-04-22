from flask import Flask, request, render_template_string
import os

app = Flask(__name__)

HTML_TEMPLATE = """<style>body { background-color: #1a1a2e; color: #f8f8f2; font-family: Arial, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; } .card { background: #16161d; border-radius: 10px; padding: 2rem; width: 400px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); } input, button { width: 100%; padding: 0.5rem; margin: 0.5rem 0; border: none; border-radius: 4px; background: #282a36; color: #f8f8f2; } button { background: #6272a4; cursor: pointer; } button:hover { background: #44475a; } #output { white-space: pre-wrap; margin-top: 1rem; background: #282a36; padding: 0.5rem; border-radius: 4px; } </style><div class="card"><h2>Network Ping Utility</h2><form method="POST"><input type="text" name="host" placeholder="Enter host" required><button type="submit">Ping Host</button></form>{% if output %}<div id="output">{{ output }}</div>{% endif %}</div>"""

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        host = request.form.get('host')
        # VULNERABLE: OS Command Injection (user input directly interpolated into shell command)
        output = os.popen(f"ping -c 1 {host}").read()
        return render_template_string(HTML_TEMPLATE, output=output)
    return render_template_string(HTML_TEMPLATE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)
