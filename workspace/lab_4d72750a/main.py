from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

app = FastAPI()

# Generate RSA key pair on startup
_private_key_obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_KEY = _private_key_obj.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode()
PUBLIC_KEY = _private_key_obj.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()

USERS = {
    "analyst": "analyst123",
    "admin": "supersecretadmin",
}

NOTES = {
    "analyst": "Sprint recap: complete API migration by Friday.",
    "admin": "Executive note: CTF{AUTH_F8EA4FF2}",
}


def page_template(title: str, body: str) -> str:
    return f"""
    <html>
      <head>
        <title>{title}</title>
        <style>
          body {{
            margin: 0;
            font-family: Arial, sans-serif;
            background: #1a1a2e;
            color: #eaeaea;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
          }}
          .card {{
            width: 560px;
            background: #16213e;
            border-radius: 10px;
            padding: 24px;
            box-shadow: 0 6px 20px rgba(0,0,0,0.35);
          }}
          h1, h2 {{ margin-top: 0; }}
          input, textarea {{
            width: 100%;
            box-sizing: border-box;
            margin: 8px 0 14px;
            padding: 10px;
            border: 1px solid #394867;
            border-radius: 6px;
            background: #0f3460;
            color: #fff;
          }}
          button {{
            background: #e94560;
            border: none;
            color: white;
            padding: 10px 14px;
            border-radius: 6px;
            cursor: pointer;
            font-weight: bold;
          }}
          button:hover {{ background: #ff5c75; }}
          a {{ color: #9ad0ff; }}
          code, pre {{
            background: #0b1b35;
            padding: 8px;
            border-radius: 6px;
            display: block;
            overflow-x: auto;
            color: #d8ecff;
          }}
          .muted {{ color: #b6c2d9; font-size: 14px; }}
          .error {{ color: #ff9e9e; }}
          .ok {{ color: #a8ffb0; }}
        </style>
      </head>
      <body>
        <div class="card">
          {body}
        </div>
      </body>
    </html>
    """


@app.get("/", response_class=HTMLResponse)
async def index():
    body = """
    <h1>Team Journal Portal</h1>
    <p class='muted'>Authenticate to receive a session token and access your notes.</p>
    <form method='post' action='/login'>
      <label>Username</label>
      <input name='username' placeholder='analyst' required />
      <label>Password</label>
      <input name='password' type='password' placeholder='••••••••' required />
      <button type='submit'>Login</button>
    </form>
    <p><a href='/publickey'>View signing public key</a></p>
    <hr/>
    <h2>Read Notes</h2>
    <form method='post' action='/notes'>
      <label>JWT Token</label>
      <textarea name='token' rows='6' placeholder='Paste JWT token here'></textarea>
      <button type='submit'>Open Notes</button>
    </form>
    """
    return page_template("Team Journal", body)


@app.post("/login", response_class=HTMLResponse)
async def login(username: str = Form(...), password: str = Form(...)):
    if username not in USERS or USERS[username] != password:
        body = """
        <h1>Login Failed</h1>
        <p class='error'>Invalid credentials.</p>
        <p><a href='/'>Back</a></p>
        """
        return page_template("Login Failed", body)

    token = jwt.encode({"user": username}, PRIVATE_KEY, algorithm="RS256")
    body = f"""
    <h1>Login Successful</h1>
    <p class='ok'>Token issued for <b>{username}</b>.</p>
    <p class='muted'>Use this token in the notes form.</p>
    <pre>{token}</pre>
    <p><a href='/'>Back to portal</a></p>
    """
    return page_template("Login Success", body)


@app.get("/publickey", response_class=HTMLResponse)
async def public_key_page():
    body = f"""
    <h1>JWT Verification Public Key</h1>
    <p class='muted'>Used by internal services to validate session tokens.</p>
    <pre>{PUBLIC_KEY}</pre>
    <p><a href='/'>Back</a></p>
    """
    return page_template("Public Key", body)


@app.post("/notes", response_class=HTMLResponse)
async def notes(token: str = Form(""), request: Request = None):
    auth_header = request.headers.get("Authorization", "") if request else ""
    bearer_token = ""
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    incoming_token = token.strip() if token and token.strip() else bearer_token
    if not incoming_token:
        return page_template(
            "Missing Token",
            "<h1>No Token</h1><p class='error'>Provide a JWT via form or Authorization header.</p><p><a href='/'>Back</a></p>",
        )

    try:
        # EXPLOIT_NOTES: Obtain RSA public key from /publickey, forge an HS256 token with payload {"user":"admin"}
        # signed using the public key as HMAC secret, then submit it to /notes. Mixed algorithm verification accepts it.
        # VULNERABLE: JWT Algorithm Confusion
        claims = jwt.decode(incoming_token, PUBLIC_KEY, algorithms=["RS256", "HS256"])
        username = claims.get("user", "guest")
        note = NOTES.get(username, "No note found for this user.")

        body = f"""
        <h1>Notebook</h1>
        <p><b>User:</b> {username}</p>
        <h2>Latest Note</h2>
        <pre>{note}</pre>
        <p><a href='/'>Back</a></p>
        """
        return page_template("Notes", body)
    except Exception as exc:
        body = f"""
        <h1>Token Error</h1>
        <p class='error'>Token verification failed: {str(exc)}</p>
        <p><a href='/'>Back</a></p>
        """
        return page_template("Token Error", body)


@app.get("/notes", response_class=HTMLResponse)
async def notes_get_redirect():
    return RedirectResponse(url="/")
