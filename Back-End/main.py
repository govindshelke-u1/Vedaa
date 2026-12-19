import hashlib
import hmac
import os
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import mysql.connector
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "port": int(os.environ.get("DB_PORT", "3306")),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "prepspace_rrb"),
}
if os.environ.get("DB_SSL") == "1":
    import certifi
    DB_CONFIG["ssl_ca"] = certifi.where()
    DB_CONFIG["ssl_verify_identity"] = True

# Protects /api/admin/* (used by User-Data.html).
#  - If PREPSPACE_ADMIN_KEY is set, requests must send it in the X-Admin-Key header.
#  - If it is NOT set, the admin endpoints only answer requests coming from this
#    machine (localhost), so nobody else on the network can read user data.
ADMIN_KEY = os.environ.get("PREPSPACE_ADMIN_KEY", "")

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_conn():
    return mysql.connector.connect(**DB_CONFIG)


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Schema bootstrap: adds the `users` table and `attempts.user_id` if missing,
# so an existing database is upgraded automatically on first start.
# ---------------------------------------------------------------------------
def ensure_schema():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id VARCHAR(64) PRIMARY KEY,
            username VARCHAR(20) NOT NULL,
            name VARCHAR(120) NOT NULL,
            email VARCHAR(160) NOT NULL,
            mobile VARCHAR(30) NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login_at DATETIME NULL,
            UNIQUE KEY uq_users_username (username),
            UNIQUE KEY uq_users_email (email)
        )
        """
    )

    cur.execute(
        """
        SELECT COUNT(*) FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'attempts' AND COLUMN_NAME = 'user_id'
        """,
        (DB_CONFIG["database"],),
    )
    if cur.fetchone()[0] == 0:
        cur.execute("ALTER TABLE attempts ADD COLUMN user_id VARCHAR(64) NULL AFTER test_id")
        cur.execute("ALTER TABLE attempts ADD INDEX idx_att_user (user_id)")
        cur.execute(
            "ALTER TABLE attempts ADD CONSTRAINT fk_att_user "
            "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
        )

    conn.commit()
    cur.close()
    conn.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    if os.environ.get("SKIP_SCHEMA_CHECK") != "1":
        ensure_schema()
    yield


app = FastAPI(title="PrepSpace API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Password helpers
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected = stored.split("$", 1)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
        return hmac.compare_digest(digest.hex(), expected)
    except Exception:
        return False


def public_user(row: dict) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "name": row["name"],
        "email": row["email"],
        "mobile": row["mobile"] or "",
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class SubmitPayload(BaseModel):
    answers: dict[str, int] = {}
    reviewed: dict[str, bool] = {}
    time_spent: dict[str, int] = {}


class SignupPayload(BaseModel):
    username: str
    name: str
    email: str
    mobile: str | None = None
    password: str


class LoginPayload(BaseModel):
    identifier: str
    password: str


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@app.get("/api/auth/check-username")
def check_username(username: str):
    uname = username.strip().lower()
    if not USERNAME_RE.match(uname):
        return {"available": False, "reason": "invalid"}
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM users WHERE username = %s", (uname,))
    taken = cur.fetchone() is not None
    cur.close()
    conn.close()
    return {"available": not taken}


@app.post("/api/auth/signup")
def signup(payload: SignupPayload):
    username = payload.username.strip().lower()
    name = payload.name.strip()
    email = payload.email.strip().lower()
    mobile = (payload.mobile or "").strip() or None

    if not USERNAME_RE.match(username):
        raise HTTPException(status_code=400, detail="Username must be 3-20 letters, numbers or underscores.")
    if not name:
        raise HTTPException(status_code=400, detail="Full name is required.")
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")

    conn = get_conn()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT 1 FROM users WHERE username = %s", (username,))
    if cur.fetchone():
        cur.close()
        conn.close()
        raise HTTPException(status_code=409, detail=f"@{username} is already taken.")
    cur.execute("SELECT 1 FROM users WHERE email = %s", (email,))
    if cur.fetchone():
        cur.close()
        conn.close()
        raise HTTPException(status_code=409, detail="This email is already registered. Please switch to Log In.")

    user_id = f"usr_{uuid.uuid4().hex[:12]}"
    now = utcnow()
    cur.execute(
        """
        INSERT INTO users (id, username, name, email, mobile, password_hash, created_at, last_login_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (user_id, username, name, email, mobile, hash_password(payload.password), now, now),
    )
    conn.commit()
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return public_user(row)


@app.post("/api/auth/login")
def login(payload: LoginPayload):
    ident = payload.identifier.strip().lower().lstrip("@")
    conn = get_conn()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT * FROM users WHERE username = %s OR email = %s", (ident, ident))
    row = cur.fetchone()
    if not row:
        # Full name is accepted too (as the old local login did), but only if it is unambiguous.
        cur.execute("SELECT * FROM users WHERE LOWER(name) = %s", (ident,))
        matches = cur.fetchall()
        row = matches[0] if len(matches) == 1 else None

    if not row:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Account not found. Please sign up first or check your username/email.")
    if not verify_password(payload.password, row["password_hash"]):
        cur.close()
        conn.close()
        raise HTTPException(status_code=401, detail="Incorrect password. Please try again.")

    now = utcnow()
    cur.execute("UPDATE users SET last_login_at = %s WHERE id = %s", (now, row["id"]))
    conn.commit()
    row["last_login_at"] = now
    cur.close()
    conn.close()
    return public_user(row)


# ---------------------------------------------------------------------------
# Tests / attempts
# ---------------------------------------------------------------------------
@app.get("/api/tests")
def list_tests():
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT t.*, (SELECT COUNT(*) FROM questions q WHERE q.test_id = t.id) AS question_count "
        "FROM tests t"
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


@app.post("/api/attempts/start/{test_id}")
def start_attempt(test_id: str, user: str | None = None):
    conn = get_conn()
    cur = conn.cursor(dictionary=True)

    user_id = None
    if user:
        cur.execute("SELECT id FROM users WHERE username = %s", (user.strip().lower(),))
        u = cur.fetchone()
        if not u:
            cur.close()
            conn.close()
            raise HTTPException(status_code=404, detail="Unknown user")
        user_id = u["id"]

    cur.execute("SELECT * FROM tests WHERE id = %s", (test_id,))
    test = cur.fetchone()
    if not test:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Test not found")

    if test["randomize_questions"]:
        limit = test["question_limit"] or 20
        cur.execute(
            """
            SELECT id, section, topic, question_order, passage_html, prompt,
                   option_a, option_b, option_c, option_d, option_e
            FROM questions
            ORDER BY RAND()
            LIMIT %s
            """,
            (limit,),
        )
    else:
        cur.execute(
            """
            SELECT id, section, topic, question_order, passage_html, prompt,
                   option_a, option_b, option_c, option_d, option_e
            FROM questions
            WHERE test_id = %s
            ORDER BY question_order ASC
            """,
            (test_id,),
        )

    q_rows = cur.fetchall()
    attempt_id = f"att_{uuid.uuid4().hex[:10]}"

    cur.execute(
        "INSERT INTO attempts (id, test_id, user_id, started_at) VALUES (%s, %s, %s, %s)",
        (attempt_id, test_id, user_id, utcnow()),
    )
    conn.commit()
    cur.close()
    conn.close()

    questions = [
        {
            "id": q["id"],
            "section": q["section"],
            "topic": q["topic"],
            "passage_html": q["passage_html"],
            "prompt": q["prompt"],
            "options": [q["option_a"], q["option_b"], q["option_c"], q["option_d"], q["option_e"]],
        }
        for q in q_rows
    ]

    return {
        "attempt_id": attempt_id,
        "test": test,
        "duration_sec": int(test["duration_mins"]) * 60,
        "questions": questions,
    }


@app.post("/api/attempts/{attempt_id}/submit")
def submit_attempt(attempt_id: str, payload: SubmitPayload):
    conn = get_conn()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT * FROM attempts WHERE id = %s", (attempt_id,))
    attempt = cur.fetchone()
    if not attempt:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Attempt not found")
    if attempt["submitted_at"] is not None:
        cur.close()
        conn.close()
        raise HTTPException(status_code=409, detail="This attempt was already submitted.")

    cur.execute("SELECT * FROM tests WHERE id = %s", (attempt["test_id"],))
    test = cur.fetchone()

    cur.execute("SELECT * FROM questions WHERE test_id = %s ORDER BY question_order ASC", (attempt["test_id"],))
    q_rows = cur.fetchall()

    correct = 0
    wrong = 0
    unattempted = 0
    question_results = []

    for q in q_rows:
        qid = q["id"]
        sel = payload.answers.get(qid)
        is_rev = bool(payload.reviewed.get(qid, False))
        spent = int(payload.time_spent.get(qid, 0))

        if sel is None:
            unattempted += 1
            is_corr = None
        elif int(sel) == int(q["correct_index"]):
            correct += 1
            is_corr = True
        else:
            wrong += 1
            is_corr = False

        question_results.append({"question_id": qid, "is_correct": is_corr, "correct_index": int(q["correct_index"])})

        cur.execute(
            """
            INSERT INTO attempt_answers
                (attempt_id, question_id, selected_index, marked_for_review, time_spent_sec, is_correct)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                selected_index = VALUES(selected_index),
                marked_for_review = VALUES(marked_for_review),
                time_spent_sec = VALUES(time_spent_sec),
                is_correct = VALUES(is_correct)
            """,
            (attempt_id, qid, sel, is_rev, spent, is_corr),
        )

    attempted = correct + wrong
    net_score = round(
        (correct * float(test["positive_mark"])) - (wrong * float(test["negative_mark"])),
        2,
    )
    accuracy_pct = round((correct / attempted) * 100, 2) if attempted > 0 else 0.0

    cur.execute(
        """
        UPDATE attempts
        SET score = %s, accuracy_pct = %s, correct_count = %s,
            wrong_count = %s, unattempted_count = %s, submitted_at = %s
        WHERE id = %s
        """,
        (net_score, accuracy_pct, correct, wrong, unattempted, utcnow(), attempt_id),
    )

    conn.commit()
    cur.close()
    conn.close()

    return {
        "attempt_id": attempt_id,
        "score": net_score,
        "accuracy_pct": accuracy_pct,
        "correct": correct,
        "wrong": wrong,
        "unattempted": unattempted,
        "question_results": question_results,
    }


# ---------------------------------------------------------------------------
# Analytics (always scoped to ONE user)
# ---------------------------------------------------------------------------
def empty_analytics() -> dict:
    return {
        "user_found": False,
        "total_mocks": 0,
        "best_score": None,
        "avg_score": None,
        "avg_accuracy": None,
        "total_time_sec": 0,
        "last_attempt_at": None,
        "recent_attempts": [],
        "topic_stats": [],
        "section_stats": [],
        "attempted_test_ids": [],
        "activity": [],
    }


def build_user_analytics(cur, user_id: str) -> dict:
    """All analytics for a single user. `cur` must be a dictionary cursor."""
    result = empty_analytics()

    cur.execute(
        """
        SELECT COUNT(*) AS n, MAX(score) AS best, AVG(score) AS avg_score,
               AVG(accuracy_pct) AS avg_acc, MAX(submitted_at) AS last_at
        FROM attempts
        WHERE user_id = %s AND submitted_at IS NOT NULL
        """,
        (user_id,),
    )
    agg = cur.fetchone()
    result["total_mocks"] = int(agg["n"] or 0)
    if result["total_mocks"] == 0:
        return result

    result["best_score"] = round(float(agg["best"]), 2)
    result["avg_score"] = round(float(agg["avg_score"]), 2)
    result["avg_accuracy"] = round(float(agg["avg_acc"]), 1)
    result["last_attempt_at"] = agg["last_at"]

    cur.execute(
        """
        SELECT a.id, a.test_id, t.title, a.score, a.accuracy_pct,
               a.correct_count, a.wrong_count, a.unattempted_count, a.submitted_at
        FROM attempts a
        JOIN tests t ON t.id = a.test_id
        WHERE a.user_id = %s AND a.submitted_at IS NOT NULL
        ORDER BY a.submitted_at DESC
        LIMIT 10
        """,
        (user_id,),
    )
    result["recent_attempts"] = [
        {
            **r,
            "score": float(r["score"]),
            "accuracy_pct": float(r["accuracy_pct"]),
        }
        for r in cur.fetchall()
    ]

    cur.execute(
        """
        SELECT q.section, q.topic,
               COUNT(aa.question_id) AS attempted,
               SUM(CASE WHEN aa.is_correct = 1 THEN 1 ELSE 0 END) AS correct,
               ROUND(AVG(aa.time_spent_sec), 1) AS avg_sec
        FROM attempt_answers aa
        JOIN attempts a ON a.id = aa.attempt_id
        JOIN questions q ON q.id = aa.question_id
        WHERE a.user_id = %s AND a.submitted_at IS NOT NULL AND aa.selected_index IS NOT NULL
        GROUP BY q.section, q.topic
        """,
        (user_id,),
    )
    sections: dict[str, dict] = {}
    for r in cur.fetchall():
        att = int(r["attempted"] or 0)
        corr = int(r["correct"] or 0)
        result["topic_stats"].append(
            {
                "section": r["section"],
                "topic": r["topic"],
                "attempted": att,
                "correct": corr,
                "accuracy": round((corr / att) * 100, 1) if att else 0.0,
                "avg_sec": float(r["avg_sec"] or 0.0),
            }
        )
        s = sections.setdefault(r["section"], {"section": r["section"], "attempted": 0, "correct": 0})
        s["attempted"] += att
        s["correct"] += corr

    for s in sections.values():
        s["accuracy"] = round((s["correct"] / s["attempted"]) * 100, 1) if s["attempted"] else 0.0
    result["section_stats"] = list(sections.values())

    cur.execute(
        """
        SELECT COALESCE(SUM(aa.time_spent_sec), 0) AS total_sec
        FROM attempt_answers aa
        JOIN attempts a ON a.id = aa.attempt_id
        WHERE a.user_id = %s AND a.submitted_at IS NOT NULL
        """,
        (user_id,),
    )
    result["total_time_sec"] = int(cur.fetchone()["total_sec"] or 0)

    # Tests this user has already submitted (used to suggest tests they have not tried yet)
    cur.execute(
        "SELECT DISTINCT test_id FROM attempts WHERE user_id = %s AND submitted_at IS NOT NULL",
        (user_id,),
    )
    result["attempted_test_ids"] = [r["test_id"] for r in cur.fetchall()]

    # One row per submitted attempt in the last 60 days (the dashboard groups these by the user's local day)
    cur.execute(
        """
        SELECT a.id, a.submitted_at,
               COALESCE(SUM(aa.time_spent_sec), 0) AS time_sec,
               COALESCE(SUM(CASE WHEN aa.selected_index IS NOT NULL THEN 1 ELSE 0 END), 0) AS attempted,
               COALESCE(SUM(CASE WHEN aa.is_correct = 1 THEN 1 ELSE 0 END), 0) AS correct
        FROM attempts a
        LEFT JOIN attempt_answers aa ON aa.attempt_id = a.id
        WHERE a.user_id = %s AND a.submitted_at IS NOT NULL AND a.submitted_at >= %s
        GROUP BY a.id, a.submitted_at
        ORDER BY a.submitted_at
        """,
        (user_id, utcnow() - timedelta(days=60)),
    )
    result["activity"] = [
        {
            "submitted_at": r["submitted_at"],
            "time_sec": int(r["time_sec"] or 0),
            "attempted": int(r["attempted"] or 0),
            "correct": int(r["correct"] or 0),
        }
        for r in cur.fetchall()
    ]
    return result


@app.get("/api/analytics/summary")
def analytics_summary(user: str | None = None):
    """Analytics for the given username only. No user / unknown user -> all zeros."""
    if not user:
        return empty_analytics()

    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id FROM users WHERE username = %s", (user.strip().lower(),))
    row = cur.fetchone()
    data = build_user_analytics(cur, row["id"]) if row else empty_analytics()
    data["user_found"] = bool(row)
    cur.close()
    conn.close()
    return data


# ---------------------------------------------------------------------------
# Admin: every user with all of their analytics (feeds User-Data.html)
# ---------------------------------------------------------------------------
def require_admin(request: Request, x_admin_key: str | None = Header(default=None)):
    if ADMIN_KEY:
        if not x_admin_key or not hmac.compare_digest(x_admin_key, ADMIN_KEY):
            raise HTTPException(status_code=401, detail="Invalid or missing admin key.")
        return
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Admin data is only available from this machine.")


@app.get("/api/admin/user-data")
def admin_user_data(_: None = Depends(require_admin)):
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM users ORDER BY created_at ASC")
    users = cur.fetchall()

    out = []
    for u in users:
        out.append({"user": public_user(u), "analytics": build_user_analytics(cur, u["id"])})

    cur.close()
    conn.close()
    return {
        "generated_at": utcnow(),
        "total_users": len(out),
        "total_mocks_given": sum(item["analytics"]["total_mocks"] for item in out),
        "users": out,
    }
