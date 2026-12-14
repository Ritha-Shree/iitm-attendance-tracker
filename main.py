import csv
import io
import os
import secrets
import time
import pyotp
from dotenv import load_dotenv
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Depends, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
from authlib.integrations.starlette_client import OAuth
from database import get_db, init_db

load_dotenv()

app = FastAPI(title="IITM Anti-Proxy Attendance Tracker")
app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="*")
app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", "fallback_secret_key_2026"),
)
init_db()

templates = Jinja2Templates(directory="templates")

# UPDATED: Allow both student smail and alumni Google Workspace domains
ALLOWED_DOMAINS = ("@smail.iitm.ac.in", "@alumni.iitm.ac.in")

# --- ADMIN SESSION DEPENDENCY ---
def verify_admin(request: Request):
    if not request.session.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin login required",
        )
    return True

# --- GOOGLE OAUTH SETUP ---
oauth = OAuth()
oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

# 60-second rotating TOTP interval
TOTP_INTERVAL = 60

def get_totp(secret_seed: str) -> pyotp.TOTP:
    return pyotp.TOTP(secret_seed, interval=TOTP_INTERVAL)

# --- STUDENT AUTH ROUTES ---
@app.get("/login")
async def login(request: Request):
    redirect_uri = request.url_for("auth_callback")
    # UPDATED: Removed hd="smail.iitm.ac.in" so @alumni.iitm.ac.in can also authenticate
    return await oauth.google.authorize_redirect(request, redirect_uri)

@app.get("/auth/callback")
async def auth_callback(request: Request):
    token = await oauth.google.authorize_access_token(request)
    user_info = token.get("userinfo")
    email = user_info.get("email", "").lower()

    # UPDATED: Enforce both @smail.iitm.ac.in and @alumni.iitm.ac.in
    if not email.endswith(ALLOWED_DOMAINS):
        raise HTTPException(
            status_code=403,
            detail="Access denied: Please sign in using your official @smail.iitm.ac.in or @alumni.iitm.ac.in account.",
        )

    roll_number = email.split("@")[0].upper()
    request.session["user"] = {
        "email": email,
        "name": user_info.get("name", roll_number),
        "roll_number": roll_number,
    }
    return RedirectResponse(url="/")

@app.get("/logout")
def logout(request: Request):
    request.session.pop("user", None)
    return RedirectResponse(url="/")

# --- ADMIN AUTH & WEBPAGE ROUTES ---
@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    if not request.session.get("is_admin"):
        return templates.TemplateResponse(
            request=request, name="admin_login.html", context={"error": None}
        )
    # NEW: Pass live student portal URL to admin.html for QR code generation
    student_url = str(request.base_url).rstrip("/") + "/"
    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={"student_url": student_url},
    )

@app.post("/admin/login", response_class=HTMLResponse)
def admin_login(request: Request, username: str = Form(...), password: str = Form(...)):
    expected_user = os.getenv("ADMIN_USERNAME", "admin").encode("utf-8")
    expected_pass = os.getenv("ADMIN_PASSWORD", "iitm_instructor_2026").encode("utf-8")

    is_user_ok = secrets.compare_digest(username.strip().encode("utf-8"), expected_user)
    is_pass_ok = secrets.compare_digest(password.encode("utf-8"), expected_pass)

    if is_user_ok and is_pass_ok:
        request.session["is_admin"] = True
        return RedirectResponse(url="/admin", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="admin_login.html",
        context={"error": "Invalid username or password."},
        status_code=401,
    )

@app.get("/admin/logout")
def admin_logout(request: Request):
    request.session.pop("is_admin", None)
    return RedirectResponse(url="/admin")

@app.get("/", response_class=HTMLResponse)
def student_page(request: Request):
    user = request.session.get("user")
    return templates.TemplateResponse(request=request, name="index.html", context={"user": user})

# --- 1. UPLOAD STUDENT ROSTER (CSV) ---
@app.post("/api/students/upload")
async def upload_students(file: UploadFile = File(...), _: bool = Depends(verify_admin)):
    content = await file.read()
    decoded = content.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(decoded))

    conn = get_db()
    cursor = conn.cursor()
    added = 0

    for row in reader:
        roll = row.get("roll_number", "").strip().upper()
        name = row.get("full_name", "").strip()
        smail = row.get("smail_id", "").strip().lower()
        if roll and name and smail:
            cursor.execute(
                """
                INSERT INTO students (roll_number, full_name, smail_id)
                VALUES (?, ?, ?)
                ON CONFLICT(roll_number) DO UPDATE SET
                    full_name=excluded.full_name,
                    smail_id=excluded.smail_id
                """,
                (roll, name, smail),
            )
            added += 1

    conn.commit()
    conn.close()
    return {"message": f"Successfully uploaded/updated {added} students."}

# --- 2. START A NEW CLASS SESSION ---
@app.post("/api/sessions/start")
def start_session(
    class_number: str = Form(...),
    session_date: str = Form(...),
    _: bool = Depends(verify_admin),
):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE class_sessions SET status = 'CLOSED' WHERE status = 'OPEN'")

    secret_seed = pyotp.random_base32()
    cursor.execute(
        """
        INSERT INTO class_sessions (class_number, session_date, secret_seed, status)
        VALUES (?, ?, ?, 'OPEN')
        """,
        (class_number.strip(), session_date.strip(), secret_seed),
    )
    session_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return {
        "session_id": session_id,
        "class_number": class_number,
        "session_date": session_date,
        "status": "OPEN",
    }

# --- 3. STOP ACTIVE CLASS SESSION ---
@app.post("/api/sessions/stop")
def stop_session(_: bool = Depends(verify_admin)):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE class_sessions SET status = 'CLOSED' WHERE status = 'OPEN'")
    conn.commit()
    conn.close()
    return {"message": "All active class sessions closed."}

# --- 4. GET CURRENT ROTATING CODE (PROJECTOR VIEW) ---
@app.get("/api/sessions/active-code")
def get_active_code(_: bool = Depends(verify_admin)):
    conn = get_db()
    session = conn.execute(
        "SELECT * FROM class_sessions WHERE status = 'OPEN' ORDER BY session_id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    if not session:
        return {"active": False, "message": "No class session is currently open."}

    totp = get_totp(session["secret_seed"])
    current_code = totp.now()
    seconds_remaining = TOTP_INTERVAL - (int(time.time()) % TOTP_INTERVAL)

    return {
        "active": True,
        "session_id": session["session_id"],
        "class_number": session["class_number"],
        "session_date": session["session_date"],
        "code": current_code,
        "seconds_remaining": seconds_remaining,
    }

# --- 5. MARK STUDENT ATTENDANCE (OAUTH-VERIFIED + ROTATING CODE) ---
@app.post("/api/attendance/mark")
def mark_attendance(request: Request, code: str = Form(...)):
    user = request.session.get("user")
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Please sign in with your @smail.iitm.ac.in or @alumni.iitm.ac.in account first.",
        )

    roll = user["roll_number"]
    smail = user["email"]
    submitted_code = code.strip()

    conn = get_db()
    cursor = conn.cursor()

    session = cursor.execute(
        "SELECT * FROM class_sessions WHERE status = 'OPEN' ORDER BY session_id DESC LIMIT 1"
    ).fetchone()
    if not session:
        conn.close()
        raise HTTPException(status_code=400, detail="Attendance window is currently CLOSED.")

    totp = get_totp(session["secret_seed"])
    if not totp.verify(submitted_code, valid_window=0):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid or expired class code. Look at the live screen.")

    student = cursor.execute(
        "SELECT * FROM students WHERE roll_number = ? AND smail_id = ?",
        (roll, smail),
    ).fetchone()
    if not student:
        conn.close()
        raise HTTPException(status_code=403, detail=f"{smail} is not enrolled in this course roster.")

    existing = cursor.execute(
        "SELECT * FROM attendance_logs WHERE session_id = ? AND roll_number = ?",
        (session["session_id"], roll),
    ).fetchone()
    if existing:
        conn.close()
        return {"message": f"Already marked PRESENT for {student['full_name']} ({roll})."}

    cursor.execute(
        """
        INSERT INTO attendance_logs (session_id, roll_number, status)
        VALUES (?, ?, 'PRESENT')
        """,
        (session["session_id"], roll),
    )
    conn.commit()
    conn.close()

    return {
        "message": f"Attendance marked PRESENT for {student['full_name']} ({roll}) - {session['class_number']} ({session['session_date']})."
    }

# --- 5B. ADMIN MANUAL OVERRIDE ---
@app.post("/api/attendance/manual-override")
def manual_override(
    roll_number: str = Form(...),
    session_id: int = Form(None),
    _: bool = Depends(verify_admin),
):
    roll = roll_number.strip().upper()
    conn = get_db()
    cursor = conn.cursor()

    if session_id:
        session = cursor.execute(
            "SELECT * FROM class_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
    else:
        session = cursor.execute(
            "SELECT * FROM class_sessions ORDER BY session_id DESC LIMIT 1"
        ).fetchone()

    if not session:
        conn.close()
        raise HTTPException(status_code=404, detail="No class session found. Start a session first.")

    student = cursor.execute(
        "SELECT * FROM students WHERE roll_number = ?", (roll,)
    ).fetchone()
    if not student:
        conn.close()
        raise HTTPException(status_code=404, detail=f"Roll number {roll} is not in the course roster.")

    existing = cursor.execute(
        "SELECT * FROM attendance_logs WHERE session_id = ? AND roll_number = ?",
        (session["session_id"], roll),
    ).fetchone()

    if existing:
        cursor.execute(
            "UPDATE attendance_logs SET status = 'PRESENT (Manual)' WHERE session_id = ? AND roll_number = ?",
            (session["session_id"], roll),
        )
    else:
        cursor.execute(
            "INSERT INTO attendance_logs (session_id, roll_number, status) VALUES (?, ?, 'PRESENT (Manual)')",
            (session["session_id"], roll),
        )

    conn.commit()
    conn.close()
    return {
        "message": f"Manually marked PRESENT for {student['full_name']} ({roll}) in {session['class_number']}."
    }

# --- 6. EXPORT ATTENDANCE AS CSV ---
@app.get("/api/attendance/export/{session_id}", response_class=PlainTextResponse)
def export_attendance(session_id: int, _: bool = Depends(verify_admin)):
    conn = get_db()
    rows = conn.execute(
        """
        SELECT s.roll_number, s.full_name, s.smail_id,
               COALESCE(a.status, 'ABSENT') AS status,
               COALESCE(a.marked_at, '-') AS marked_at
        FROM students s
        LEFT JOIN attendance_logs a
            ON s.roll_number = a.roll_number AND a.session_id = ?
        ORDER BY s.roll_number
        """,
        (session_id,),
    ).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Roll Number", "Name", "Smail ID", "Status", "Marked At"])
    for r in rows:
        writer.writerow([r["roll_number"], r["full_name"], r["smail_id"], r["status"], r["marked_at"]])

    return output.getvalue()