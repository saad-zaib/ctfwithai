from flask import Flask, request, render_template_string
import os

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetPing - Network Diagnostics</title>
    <style>
        body {
            background-color: #1a1a2e;
            color: #e0e0e0;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
        }
        .container {
            background-color: #16213e;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.3);
            width: 100%;
            max-width: 600px;
        }
        h1 {
            color: #0f3460;
            text-align: center;
            margin-bottom: 30px;
        }
        h1 span {
            color: #e94560;
        }
        form {
            display: flex;
            flex-direction: column;
            gap: 15px;
        }
        label {
            font-weight: bold;
            margin-bottom: -10px;
        }
        input[type="text"] {
            padding: 12px;
            border: 1px solid #0f3460;
            border-radius: 5px;
            background-color: #0f3460;
            color: #e0e0e0;
            font-size: 16px;
        }
        button {
            padding: 12px;
            background-color: #e94560;
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 16px;
            cursor: pointer;
            transition: background-color 0.3s;
        }
        button:hover {
            background-color: #c1354c;
        }
        .result {
            margin-top: 20px;
            padding: 15px;
            background-color: #0f3460;
            border-radius: 5px;
            white-space: pre-wrap;
            font-family: monospace;
            display: none;
        }
        .result.visible {
            display: block;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Net<span>Ping</span></h1>
        <form method="POST" action="/ping">
            <label for="host">Target Hostname/IP:</label>
            <input type="text" id="host" name="host" placeholder="e.g., 8.8.8.8" required>
            <button type="submit">Ping Host</button>
        </form>
        <div id="result" class="result" data-output="{{ output | tojson }}">
        </div>
    </div>
    <script>
        const resultDiv = document.getElementById('result');
        const output = JSON.parse(resultDiv.dataset.output);
        if (output) {
            resultDiv.textContent = output;
            resultDiv.classList.add('visible');
        }
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE, output=None)

@app.route('/ping', methods=['POST'])
def ping():
    host = request.form.get('host')
    if not host:
        return render_template_string(HTML_TEMPLATE, output="Error: No host provided.")
    
    # VULNERABLE: OS Command Injection
    # User input is directly interpolated into a shell command without sanitization
    output = os.popen(f"ping -c 1 {host}").read()
    
    return render_template_string(HTML_TEMPLATE, output=output)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000, debug=False)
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