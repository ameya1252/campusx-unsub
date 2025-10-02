import os, hmac, hashlib, sqlite3, csv, io
from datetime import datetime, timezone
from flask import Flask, request, redirect, url_for, render_template_string, abort, Response

APP_SECRET = os.getenv("APP_SECRET", "change-me")  # set in env!
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("ADMIN_PASS", "changeme")

DB_PATH = os.getenv("DB_PATH", "unsubscribes.db")

app = Flask(__name__)

# --- DB setup ---
def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS unsubscribes(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              email TEXT NOT NULL,
              source TEXT NOT NULL,         -- 'link', 'form', 'one-click'
              ip TEXT,
              user_agent TEXT,
              created_at TEXT NOT NULL
            )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_email ON unsubscribes(email)")
init_db()

def save_unsub(email:str, source:str, ip:str, ua:str):
    email = (email or "").strip().lower()
    if not email or "@" not in email:
        return False
    ts = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as con:
        con.execute(
            "INSERT INTO unsubscribes(email, source, ip, user_agent, created_at) VALUES (?,?,?,?,?)",
            (email, source, ip, ua, ts)
        )
    return True

def valid_token(email:str, token:str) -> bool:
    if not email or not token:
        return False
    mac = hmac.new(APP_SECRET.encode(), email.strip().lower().encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, token)

def sign(email:str) -> str:
    return hmac.new(APP_SECRET.encode(), email.strip().lower().encode(), hashlib.sha256).hexdigest()

# --- Templates (inline for simplicity) ---
BASE_CSS = "font-family:system-ui,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:680px;margin:40px auto;line-height:1.6"
TPL_FORM = f"""
<!doctype html>
<title>Unsubscribe</title>
<div style="{BASE_CSS}">
  <h1>Unsubscribe from CampusX emails</h1>
  <p>Enter your USC email (or the email you used) to stop receiving messages.</p>
  <form method="post" style="margin-top:16px">
    <input name="email" type="email" placeholder="you@usc.edu" required
           style="padding:10px 12px;width:320px;max-width:100%">
    <button type="submit" style="padding:10px 14px;margin-left:8px">Unsubscribe</button>
  </form>
  <p style="color:#666;font-size:12px;margin-top:16px">We’ll record your request and remove you from future sends.</p>
</div>
"""

TPL_OK = f"""
<!doctype html>
<title>Unsubscribed</title>
<div style="{BASE_CSS}">
  <h1>You're unsubscribed ✅</h1>
  <p>We recorded your request. You won't receive future updates from CampusX.</p>
  <p style="color:#666;font-size:12px">If this was a mistake, reply to the last email and we'll re-add you.</p>
</div>
"""

TPL_ERR = f"""
<!doctype html>
<title>Oops</title>
<div style="{BASE_CSS}">
  <h1>Something went wrong</h1>
  <p>Please enter your email below.</p>
  <a href="/unsubscribe">Go back</a>
</div>
"""

# --- Routes ---
@app.get("/unsubscribe")
def unsubscribe_get():
    email = request.args.get("email", "").strip().lower()
    token = request.args.get("token", "")
    # one-click: if token matches, store immediately
    if email and token and valid_token(email, token):
        save_unsub(email, "link", request.remote_addr or "", request.headers.get("User-Agent",""))
        return render_template_string(TPL_OK)
    # else show form
    return render_template_string(TPL_FORM)

@app.post("/unsubscribe")
def unsubscribe_post():
    email = (request.form.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return render_template_string(TPL_ERR), 400
    save_unsub(email, "form", request.remote_addr or "", request.headers.get("User-Agent",""))
    return render_template_string(TPL_OK)

# RFC 8058 one-click (List-Unsubscribe-Post: List-Unsubscribe=One-Click)
@app.post("/unsubscribe/one-click")
def unsubscribe_one_click():
    # Providers usually POST without a body; email may be in header or list-id context.
    # For simple use, allow ?email=... on URL too.
    email = (request.args.get("email") or "").strip().lower()
    if not email:
        # optionally parse from custom header if you add it when sending
        email = (request.headers.get("X-Unsubscribe-Email") or "").strip().lower()
    if not email:
        return ("", 204)  # silently succeed per spec
    save_unsub(email, "one-click", request.remote_addr or "", request.headers.get("User-Agent",""))
    return ("", 204)

# Basic-protected CSV export of unsubscribes
def _check_auth(auth):
    return auth and auth.username == ADMIN_USER and auth.password == ADMIN_PASS

@app.get("/admin/export.csv")
def export_csv():
    auth = request.authorization
    if not _check_auth(auth):
        return Response("Auth required", 401, {"WWW-Authenticate": 'Basic realm="Unsubs"'})
    with sqlite3.connect(DB_PATH) as con:
        rows = con.execute("SELECT email,source,ip,user_agent,created_at FROM unsubscribes ORDER BY created_at DESC").fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["email","source","ip","user_agent","created_at"])
    for r in rows:
        w.writerow(r)
    data = buf.getvalue()
    return Response(
        data,
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": "attachment; filename=unsubscribes.csv"
        }
    )

@app.get("/")
def health():
    return "OK", 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
