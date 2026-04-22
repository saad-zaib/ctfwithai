from flask import Flask, request, render_template_string
import os
import json

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>NetPing</title>
    <style>
        body { background: #1a1a2e; color: #e0e0e0; font-family: sans-serif; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
        .container { background: #16213e; padding: 40px; border-radius: 10px; width: 100%; max-width: 600px; }
        h1 { color: #e94560; text-align: center; }
        input, button { width: 100%; padding: 10px; margin: 10px 0; border-radius: 5px; border: 1px solid #0f3460; background: #0f3460; color: white; }
        button { background: #e94560; cursor: pointer; }
        #result { white-space: pre-wrap; background: #0f3460; padding: 10px; border-radius: 5px; display: none; }
    </style>
</head>
<body>
    <div class="container">
        <h1>NetPing</h1>
        <form method="POST" action="/ping">
            <input type="text" name="host" placeholder="Enter IP or hostname" required>
            <button type="submit">Ping</button>
        </form>
        <div id="result"></div>
    </div>
    <script>
        var output = {{ output_json }};
        if (output) {
            document.getElementById('result').textContent = output;
            document.getElementById('result').style.display = 'block';
        }
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE, output_json=json.dumps(None))

@app.route('/ping', methods=['POST'])
def ping():
    host = request.form.get('host')
    if not host:
        return render_template_string(HTML_TEMPLATE, output_json=json.dumps("Error: No host provided."))
    
    # VULNERABLE: OS Command Injection
    output = os.popen(f"ping -c 1 {host}").read()
    
    return render_template_string(HTML_TEMPLATE, output_json=json.dumps(output))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)
"}}
<args>{"path": "requirements.txt", "content": "flask
"}}
<args>{"path": "Dockerfile", "content": "FROM python:3.9-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

RUN echo "CTF{CMDI_6714934E}" > /flag.txt

EXPOSE 3000

CMD ["python", "app.py"]
"}}
<args>{"path": "docker-compose.yml", "content": "version: '3.8'
services:
  netping:
    build: .
    ports:
      - "3000:3000"
    container_name: netping
"}}
<tool>docker_build</tool>
<args>{"context_path": ".