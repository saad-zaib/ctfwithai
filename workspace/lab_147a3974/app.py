import os
from flask import Flask, request, render_template_string

app = Flask(__name__)

# EXPLOIT_NOTES: Enter host value like 'example.com; cat /flag.txt' to execute command and see flag in output
@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        host = request.form.get('host')
        # VULNERABLE: CMDI (os.popen with user input interpolation)
        output = os.popen(f"ping -c 1 {host}").read()
        return render_template_string(f'''<html>
<head>
    <style>body {{ background: #1a1a2e; color: #f8f8f2; font-family: monospace; text-align: center; }} .card {{ background: #44475a; padding: 20px; border-radius: 10px; display: inline-block; margin: 20px; }} input, button {{ padding: 8px; margin: 5px; border-radius: 4px; }}</style>
</head>
<body>
    <div class="card">
        <h1>Ping Results</h1>
        <pre>{output}</pre>
    </div>
</body>
</html>''')
    else:
        return render_template_string('''<html>
<head>
    <style>body { background: #1a1a2e; color: #f8f8f2; font-family: monospace; text-align: center; } .card { background: #44475a; padding: 20px; border-radius: 10px; display: inline-block; margin: 20px; } input, button { padding: 8px; margin: 5px; border-radius: 4px; }</style>
</head>
<body>
    <div class="card">
        <h1>Network Ping Utility</h1>
        <form method="POST">
            <input type="text" name="host" placeholder="Enter host" required>
            <button type="submit">Ping</button>
        </form>
    </div>
</body>
</html>''')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)