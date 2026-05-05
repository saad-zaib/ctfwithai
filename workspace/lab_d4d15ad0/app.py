from flask import Flask, request, jsonify, g

app = Flask(__name__)

FLAG = "CTF{AUTH_3D7E5404}"


@app.before_request
def weak_auth_middleware():
    protected_prefixes = ["/admin", "/internal"]
    if any(request.path.startswith(p) for p in protected_prefixes):
        supplied = request.headers.get("X-Auth", "")
        if supplied == "admin":
            g.user = "admin"
            return None
        return jsonify({"error": "unauthorized"}), 401


@app.route("/")
def index():
    return """
    <!doctype html>
    <html>
    <head>
      <meta charset=\"utf-8\" />
      <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
      <title>Intranet Panel</title>
      <style>
        body { margin:0; font-family: Arial, sans-serif; background:#0f0f1a; color:#fff; }
        .nav { background:#1e1e2e; padding:14px 24px; display:flex; gap:18px; align-items:center; }
        .nav .brand { font-weight:700; color:#7c3aed; margin-right:auto; }
        .nav a { color:#fff; text-decoration:none; opacity:0.9; }
        .container { max-width:900px; margin:40px auto; padding:0 20px; }
        .card { background:#1e1e2e; border-radius:12px; padding:24px; box-shadow:0 8px 24px rgba(0,0,0,.35); }
        .muted { color:#c7c9d3; }
        .pill { display:inline-block; background:#7c3aed; padding:6px 10px; border-radius:999px; font-size:12px; }
      </style>
    </head>
    <body>
      <div class=\"nav\">
        <div class=\"brand\">Intranet Panel</div>
        <a href=\"/\">Home</a>
        <a href=\"/status\">System Status</a>
      </div>
      <div class=\"container\">
        <div class=\"card\">
          <span class=\"pill\">Operations</span>
          <h1>Infrastructure Overview</h1>
          <p class=\"muted\">Welcome to the internal operations portal. Use the navigation to check service health and monitor platform availability.</p>
          <p class=\"muted\">Administrative tools are available in the admin area for authorized personnel.</p>
        </div>
      </div>
    </body>
    </html>
    """


@app.route("/status")
def status():
    return jsonify({"ok": True})


@app.route("/admin")
def admin_panel():
    return jsonify({"message": "Welcome admin", "flag": FLAG})


@app.route("/internal/metrics")
def internal_metrics():
    return jsonify({"users_online": 3, "node": "alpha"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=3001)
