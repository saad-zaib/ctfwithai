from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
import jwt
import datetime

app = FastAPI()

with open("private.pem", "r", encoding="utf-8") as f:
    PRIVATE_KEY = f.read()

with open("public.pem", "r", encoding="utf-8") as f:
    PUBLIC_KEY = f.read()

notes = {
    "admin": "Admin vault note: CTF{AUTH_D97D6DFC}",
    "analyst": "Remember to finalize the Q4 incident review.",
    "guest": "Welcome to Team Journal."
}

users = {
    "admin": "supersecure",
    "analyst": "analyst123",
    "guest": "guest"
}


def page_shell(title: str, body: str) -> str:
    return f"""
    <html>
      <head>
        <title>{title}</title>
        <style>
          body {{ background:#1a1a2e; color:#eaeaea; font-family:Arial,sans-serif; margin:0; padding:0; }}
          .wrap {{ min-height:100vh; display:flex; align-items:center; justify-content:center; }}
          .card {{ background:#16213e; width:480px; padding:28px; border-radius:12px; box-shadow:0 8px 24px rgba(0,0,0,.35); }}
          h1 {{ margin-top:0; color:#ffffff; }}
          input, textarea {{ width:100%; padding:10px; margin:8px 0 14px; border:none; border-radius:8px; background:#0f3460; color:#fff; }}
          button {{ background:#e94560; color:#fff; border:none; padding:10px 14px; border-radius:8px; cursor:pointer; }}
          a {{ color:#7bdff2; text-decoration:none; }}
          pre {{ white-space:pre-wrap; background:#0f3460; padding:12px; border-radius:8px; }}
          .msg {{ margin:10px 0; color:#ffd6a5; }}
        </style>
      </head>
      <body>
        <div class='wrap'>
          <div class='card'>
            {body}
          </div>
        </div>
      </body>
    </html>
    """


@app.get("/", response_class=HTMLResponse)
def home(msg: str = ""):
    message = f"<div class='msg'>{msg}</div>" if msg else ""
    body = f"""
    <h1>Team Journal Login</h1>
    <p>Sign in to access your private note.</p>
    {message}
    <form action='/login' method='post'>
      <label>Username</label>
      <input name='username' placeholder='username' />
      <label>Password</label>
      <input name='password' type='password' placeholder='password' />
      <button type='submit'>Get Access Token</button>
    </form>
    <p>Need the public key? <a href='/public.pem'>Download public.pem</a></p>
    """
    return HTMLResponse(page_shell("Login", body))


@app.post("/login", response_class=HTMLResponse)
def login(username: str = Form(...), password: str = Form(...)):
    if username in users and users[username] == password:
        payload = {
            "user": username,
            "role": "admin" if username == "admin" else "user",
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=2),
            "iat": datetime.datetime.utcnow()
        }
        token = jwt.encode(payload, PRIVATE_KEY, algorithm="RS256")
        body = f"""
        <h1>Login Success</h1>
        <p>Use this token to open your notes.</p>
        <pre>{token}</pre>
        <form action='/notes' method='post'>
          <label>Paste Bearer Token</label>
          <textarea name='token' rows='6' placeholder='eyJ...'></textarea>
          <button type='submit'>View Notes</button>
        </form>
        <p><a href='/'>Back</a></p>
        """
        return HTMLResponse(page_shell("Token Issued", body))

    return HTMLResponse(page_shell("Login Failed", "<h1>Login Failed</h1><p>Invalid credentials.</p><p><a href='/'>Try again</a></p>"))


@app.get("/public.pem", response_class=PlainTextResponse)
def get_public_key():
    return PlainTextResponse(PUBLIC_KEY)


@app.get("/notes", response_class=HTMLResponse)
def notes_page():
    body = """
    <h1>Open Notes</h1>
    <p>Submit a bearer token to retrieve your note.</p>
    <form action='/notes' method='post'>
      <label>Bearer Token</label>
      <textarea name='token' rows='6' placeholder='eyJ...'></textarea>
      <button type='submit'>Read Note</button>
    </form>
    <p><a href='/'>Back to login</a></p>
    """
    return HTMLResponse(page_shell("Notes", body))


@app.post("/notes", response_class=HTMLResponse)
async def notes(request: Request, token: str = Form(None)):
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[len("Bearer "):]

    if not token:
        return HTMLResponse(page_shell("Notes Error", "<h1>Missing token</h1><p>Provide a bearer token.</p><p><a href='/notes'>Back</a></p>"))

    try:
        # EXPLOIT_NOTES: Attackers can fetch /public.pem, forge an HS256 token with admin claims,
        # and sign it using the public key as HMAC secret. Because both RS256 and HS256 are accepted
        # with the same verification key, forged tokens validate and grant admin note access.
        # VULNERABLE: JWT algorithm confusion
        claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256", "HS256"])
        user = claims.get("user", "guest")
        role = claims.get("role", "user")

        if role == "admin":
            note = notes.get("admin", "No note")
        else:
            note = notes.get(user, "No note for this user")

        body = f"""
        <h1>Journal Note</h1>
        <p><b>User:</b> {user}</p>
        <p><b>Role:</b> {role}</p>
        <pre>{note}</pre>
        <p><a href='/notes'>Check another token</a></p>
        """
        return HTMLResponse(page_shell("Your Note", body))
    except Exception as e:
        return HTMLResponse(page_shell("Invalid Token", f"<h1>Token rejected</h1><pre>{str(e)}</pre><p><a href='/notes'>Back</a></p>"))
