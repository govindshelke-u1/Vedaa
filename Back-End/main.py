import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import mysql.connector
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, Response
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
# ---------------------------------------------------------------------------
# Practice sets: rows in `tests` with test_type = 'Practice Set'.
# Unlike mock tests, these return the answer key so the page can give instant
# feedback. Both queries filter on the type, so mock answers are never exposed.
# ---------------------------------------------------------------------------
PRACTICE_TYPE = "Practice Set"


@app.get("/api/practice-sets")
def list_practice_sets():
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """
        SELECT t.id, t.title, t.exam_category, t.sub_category,
               MIN(q.section) AS section, MIN(q.topic) AS topic,
               COUNT(q.id) AS question_count
        FROM tests t
        JOIN questions q ON q.test_id = t.id
        WHERE t.test_type = %s
        GROUP BY t.id, t.title, t.exam_category, t.sub_category
        ORDER BY section, topic, t.title
        """,
        (PRACTICE_TYPE,),
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


@app.get("/api/practice-sets/{set_id}")
def get_practice_set(set_id: str):
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """
        SELECT q.id, q.section, q.topic, q.passage_html, q.prompt,
               q.option_a, q.option_b, q.option_c, q.option_d, q.option_e,
               q.correct_index, q.explanation
        FROM questions q
        JOIN tests t ON t.id = q.test_id
        WHERE t.id = %s AND t.test_type = %s
        ORDER BY q.question_order ASC
        """,
        (set_id, PRACTICE_TYPE),
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    if not rows:
        raise HTTPException(status_code=404, detail="Practice set not found")
    return {
        "id": set_id,
        "questions": [
            {
                "id": q["id"],
                "section": q["section"],
                "topic": q["topic"],
                "passage_html": q["passage_html"],
                "prompt": q["prompt"],
                "options": [q["option_a"], q["option_b"], q["option_c"], q["option_d"], q["option_e"]],
                "correct_index": int(q["correct_index"]),
                "explanation": q["explanation"],
            }
            for q in rows
        ],
    }


@app.get("/api/tests")
def list_tests():
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT t.*, (SELECT COUNT(*) FROM questions q WHERE q.test_id = t.id) AS question_count "
        "FROM tests t WHERE t.test_type <> %s",
        (PRACTICE_TYPE,),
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
            WHERE test_id IS NULL OR test_id NOT IN (SELECT id FROM tests WHERE test_type = %s)
            ORDER BY RAND()
            LIMIT %s
            """,
            (PRACTICE_TYPE, limit),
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


# ---------------------------------------------------------------------------
# Explore Exams: exam cards + syllabus managed from Update-Explore-Exam.html
# ---------------------------------------------------------------------------
EXPLORE_STATUSES = ("Open", "Closing Soon", "Upcoming")
EXPLORE_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_explore_ready = False


def ensure_explore_table():
    """Creates the table the first time it is needed (safe to call many times)."""
    global _explore_ready
    if _explore_ready:
        return
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS explore_exams (
            id VARCHAR(64) PRIMARY KEY,
            sort_order INT NOT NULL DEFAULT 0,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            data LONGTEXT NOT NULL,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    cur.close()
    conn.close()
    _explore_ready = True


def _txt(value, limit: int) -> str:
    return str(value if value is not None else "").strip()[:limit]


def _items(value) -> list:
    return value if isinstance(value, list) else []


def _link(value) -> str:
    url = _txt(value, 500)
    if url and not re.match(r"^https?://", url, re.I):
        raise HTTPException(status_code=422, detail="Links must start with http:// or https://")
    return url


def clean_explore_exam(payload: dict, exam_id: str) -> dict:
    """Validates and trims everything the admin page sends before it is stored."""
    status = _txt(payload.get("status"), 20)
    if status not in EXPLORE_STATUSES:
        raise HTTPException(status_code=422, detail="Status must be Open, Closing Soon or Upcoming.")
    title = _txt(payload.get("title"), 160)
    body = _txt(payload.get("body"), 80)
    if not title or not body:
        raise HTTPException(status_code=422, detail="Exam title and conducting body are required.")

    steps = [s for s in (_txt(x, 80) for x in _items(payload.get("selectionSteps"))) if s][:12]

    stages = []
    for st in _items(payload.get("syllabus"))[:20]:
        if not isinstance(st, dict):
            continue
        stage_name = _txt(st.get("stage"), 120)
        if not stage_name:
            continue
        subjects = []
        for sub in _items(st.get("subjects"))[:30]:
            if not isinstance(sub, dict):
                continue
            sub_name = _txt(sub.get("name"), 160)
            if not sub_name:
                continue
            topics = [t for t in (_txt(x, 200) for x in _items(sub.get("topics"))) if t][:150]
            subjects.append({"name": sub_name, "topics": topics})
        stages.append({"stage": stage_name, "subjects": subjects})

    return {
        "id": exam_id,
        "status": status,
        "body": body,
        "title": title,
        "brief": _txt(payload.get("brief"), 600),
        "appWindowLabel": _txt(payload.get("appWindowLabel"), 120),
        "examDateLabel": _txt(payload.get("examDateLabel"), 120),
        "importantDates": _txt(payload.get("importantDates"), 1000),
        "appStartAndLast": _txt(payload.get("appStartAndLast"), 600),
        "eligibility": _txt(payload.get("eligibility"), 1500),
        "ageLimit": _txt(payload.get("ageLimit"), 300),
        "applicationFee": _txt(payload.get("applicationFee"), 400),
        "examPattern": _txt(payload.get("examPattern"), 2000),
        "selectionSteps": steps,
        "officialWebsiteUrl": _link(payload.get("officialWebsiteUrl")),
        "applyUrl": _link(payload.get("applyUrl")),
        "syllabus": stages,
    }


def _sort_value(payload: dict) -> int:
    try:
        return max(-100000, min(100000, int(payload.get("sortOrder") or 0)))
    except (TypeError, ValueError):
        return 0


def _explore_fetch(active_only: bool) -> list[dict]:
    ensure_explore_table()
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT id, sort_order, is_active, data FROM explore_exams"
        + (" WHERE is_active = 1" if active_only else "")
        + " ORDER BY sort_order, id"
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    out = []
    for r in rows:
        try:
            exam = json.loads(r["data"])
        except ValueError:
            continue
        exam["id"] = r["id"]
        exam["sortOrder"] = int(r["sort_order"])
        exam["isActive"] = bool(r["is_active"])
        out.append(exam)
    return out


def _explore_upsert(exam_id: str, sort_order: int, is_active: bool, exam: dict) -> None:
    ensure_explore_table()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO explore_exams (id, sort_order, is_active, data)
        VALUES (%s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE sort_order = VALUES(sort_order), is_active = VALUES(is_active), data = VALUES(data)
        """,
        (exam_id, sort_order, 1 if is_active else 0, json.dumps(exam, ensure_ascii=False)),
    )
    conn.commit()
    cur.close()
    conn.close()


def _explore_delete(exam_id: str) -> int:
    ensure_explore_table()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM explore_exams WHERE id = %s", (exam_id,))
    deleted = cur.rowcount
    conn.commit()
    cur.close()
    conn.close()
    return deleted


def _check_slug(exam_id: str) -> str:
    exam_id = (exam_id or "").strip().lower()
    if not EXPLORE_SLUG.match(exam_id):
        raise HTTPException(
            status_code=422,
            detail="Exam id may only use lowercase letters, numbers and dashes (2 to 63 characters).",
        )
    return exam_id


@app.get("/api/explore-exams")
def public_explore_exams():
    """What the Explore Exams page shows (only exams switched on)."""
    return _explore_fetch(active_only=True)


@app.get("/api/admin/explore-exams")
def admin_list_explore_exams(_: None = Depends(require_admin)):
    return _explore_fetch(active_only=False)


@app.put("/api/admin/explore-exams/{exam_id}")
def admin_save_explore_exam(exam_id: str, payload: dict = Body(...), _: None = Depends(require_admin)):
    exam_id = _check_slug(exam_id)
    exam = clean_explore_exam(payload, exam_id)
    is_active = bool(payload.get("isActive", True))
    sort_order = _sort_value(payload)
    _explore_upsert(exam_id, sort_order, is_active, exam)
    return {"ok": True, "exam": {**exam, "sortOrder": sort_order, "isActive": is_active}}


@app.delete("/api/admin/explore-exams/{exam_id}")
def admin_delete_explore_exam(exam_id: str, _: None = Depends(require_admin)):
    exam_id = _check_slug(exam_id)
    return {"ok": True, "deleted": _explore_delete(exam_id)}


@app.post("/api/admin/explore-exams/import")
def admin_import_explore_exams(payload: dict = Body(...), _: None = Depends(require_admin)):
    """One-time import of the built-in exam list. Existing exams are kept unless overwrite is true."""
    overwrite = bool(payload.get("overwrite", False))
    existing = {e["id"] for e in _explore_fetch(active_only=False)}
    imported, skipped = 0, 0
    for index, raw in enumerate(_items(payload.get("exams"))[:100]):
        if not isinstance(raw, dict):
            continue
        exam_id = _check_slug(str(raw.get("id") or ""))
        if exam_id in existing and not overwrite:
            skipped += 1
            continue
        exam = clean_explore_exam(raw, exam_id)
        _explore_upsert(exam_id, (index + 1) * 10, True, exam)
        imported += 1
    return {"ok": True, "imported": imported, "skipped": skipped}


# ---------------------------------------------------------------------------
# Forgot password: one-time, short-lived reset links
#
#  1. POST /api/auth/forgot-password   -> always answers the same message (never reveals if an account exists)
#  2. an e-mail with a link  <FRONTEND_URL>/reset-password.html#token=...  is sent to the account's address
#  3. POST /api/auth/reset-password/verify -> is the link still usable? (does NOT use it up)
#  4. POST /api/auth/reset-password    -> sets the new password and uses the link up
#
# Only a SHA-256 hash of each token is stored, so a leaked database cannot be used to reset anyone's password.
# ---------------------------------------------------------------------------
logger = logging.getLogger("prepspace")

RESET_TOKEN_MINUTES = max(5, min(60, int(os.environ.get("RESET_TOKEN_MINUTES", "15"))))
RESET_USER_COOLDOWN_SEC = 60        # at most one e-mail per account per minute
RESET_USER_MAX_PER_HOUR = 3         # and three per hour, so nobody can flood a learner's inbox
RESET_IP_MAX_PER_HOUR = 10          # requests per network address per hour
RESET_MIN_RESPONSE_SEC = 1.2        # every answer takes about this long, so timing does not reveal accounts
PASSWORD_MIN_LEN = 6
PASSWORD_MAX_LEN = 128
FRONTEND_URL = os.environ.get("FRONTEND_URL", "").strip().rstrip("/")   # e.g. https://your-site.vercel.app
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
MAIL_FROM = os.environ.get("MAIL_FROM", SMTP_USER).strip()
RESET_LOG_LINK = os.environ.get("RESET_LOG_LINK") == "1"        # development only: print the link instead of e-mailing it
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
INVALID_LINK_MSG = "This reset link is invalid or has expired. Please request a new one."

_reset_tables_ready = False


def ensure_reset_tables():
    """Creates the two small tables the first time they are needed (safe to call many times)."""
    global _reset_tables_ready
    if _reset_tables_ready:
        return
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS password_resets (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            user_id VARCHAR(64) NOT NULL,
            token_hash CHAR(64) NOT NULL,
            expires_at DATETIME NOT NULL,
            used_at DATETIME NULL,
            created_at DATETIME NOT NULL,
            UNIQUE KEY uq_reset_token (token_hash),
            KEY idx_reset_user (user_id, created_at)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS reset_requests (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            ip VARCHAR(64) NOT NULL,
            created_at DATETIME NOT NULL,
            KEY idx_reset_ip (ip, created_at)
        )
        """
    )
    conn.commit()
    cur.close()
    conn.close()
    _reset_tables_ready = True


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "")
    return (ip or "unknown")[:64]


def _send_reset_email(to_addr: str, name: str, link: str) -> bool:
    """Sends the reset e-mail. Returns False if it could not be sent."""
    if RESET_LOG_LINK:
        logger.warning("DEV MODE reset link for %s: %s", to_addr, link)
        return True
    if not (SMTP_HOST and MAIL_FROM):
        logger.error("Password reset e-mail not sent: SMTP_HOST / MAIL_FROM are not configured.")
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your Vedaa password"
    msg["From"] = MAIL_FROM
    msg["To"] = to_addr
    first = (name or "there").strip().split(" ")[0]
    msg.set_content(
        f"Hi {first},\n\n"
        f"We received a request to reset your Vedaa password. Use the link below to choose a new one:\n\n"
        f"{link}\n\n"
        f"The link can be used once and expires in {RESET_TOKEN_MINUTES} minutes.\n"
        f"If you did not ask for this, you can ignore this e-mail. Your password will not change.\n"
    )
    msg.add_alternative(
        f"""<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;color:#252438">
        <h2 style="margin:0 0 12px">Reset your password</h2>
        <p>Hi {first},</p>
        <p>We received a request to reset your Vedaa password.</p>
        <p style="margin:22px 0"><a href="{link}" style="background:#7567A8;color:#fff;padding:12px 22px;border-radius:10px;text-decoration:none;font-weight:bold">Choose a new password</a></p>
        <p style="font-size:13px;color:#68677B">The link can be used once and expires in {RESET_TOKEN_MINUTES} minutes.<br>
        If you did not ask for this, ignore this e-mail. Your password will not change.</p>
        <p style="font-size:12px;color:#68677B;word-break:break-all">Button not working? Copy this address into your browser:<br>{link}</p>
        </div>""",
        subtype="html",
    )
    try:
        if SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
            server.starttls(context=ssl.create_default_context())
        with server:
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception:
        logger.exception("Password reset e-mail could not be sent")
        return False


def _issue_reset(ident: str, ip: str) -> None:
    """Does the real work for forgot-password. Never raises to the caller; never reveals anything."""
    if not ident or len(ident) > 160:
        return
    if not FRONTEND_URL and not RESET_LOG_LINK:
        logger.error("Password reset skipped: FRONTEND_URL is not set.")
        return
    ensure_reset_tables()
    now = utcnow()
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    try:
        # Housekeeping: forget old rows.
        cur.execute("DELETE FROM password_resets WHERE expires_at < %s", (now - timedelta(days=1),))
        cur.execute("DELETE FROM reset_requests WHERE created_at < %s", (now - timedelta(hours=2),))

        # Per-network-address limit (counts every request, found account or not).
        cur.execute("SELECT COUNT(*) AS n FROM reset_requests WHERE ip = %s AND created_at > %s", (ip, now - timedelta(hours=1)))
        if cur.fetchone()["n"] >= RESET_IP_MAX_PER_HOUR:
            return                                   # over the limit: do nothing, and store nothing more
        cur.execute("INSERT INTO reset_requests (ip, created_at) VALUES (%s, %s)", (ip, now))
        conn.commit()

        cur.execute("SELECT id, name, email FROM users WHERE username = %s OR email = %s", (ident.lstrip("@"), ident))
        user = cur.fetchone()
        if not user:
            return

        # Per-account limits.
        cur.execute(
            "SELECT COUNT(*) AS n, MAX(created_at) AS last FROM password_resets WHERE user_id = %s AND created_at > %s",
            (user["id"], now - timedelta(hours=1)),
        )
        stats = cur.fetchone()
        if stats["n"] >= RESET_USER_MAX_PER_HOUR:
            return
        if stats["last"] and (now - stats["last"]).total_seconds() < RESET_USER_COOLDOWN_SEC:
            return

        token = secrets.token_urlsafe(32)            # 256 random bits: impossible to guess
        token_hash = _hash_token(token)
        # Only the newest link may work: retire any earlier ones.
        cur.execute("UPDATE password_resets SET used_at = %s WHERE user_id = %s AND used_at IS NULL", (now, user["id"]))
        cur.execute(
            "INSERT INTO password_resets (user_id, token_hash, expires_at, created_at) VALUES (%s, %s, %s, %s)",
            (user["id"], token_hash, now + timedelta(minutes=RESET_TOKEN_MINUTES), now),
        )
        conn.commit()

        base = FRONTEND_URL or "http://localhost:5500"
        link = f"{base}/reset-password.html#token={token}"      # '#' part is never sent to any server or log
        if not _send_reset_email(user["email"], user["name"], link):
            cur.execute("UPDATE password_resets SET used_at = %s WHERE token_hash = %s", (now, token_hash))
            conn.commit()
    finally:
        cur.close()
        conn.close()


class ForgotPayload(BaseModel):
    identifier: str


class ResetVerifyPayload(BaseModel):
    token: str


class ResetPayload(BaseModel):
    token: str
    password: str


@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPayload, request: Request, response: Response):
    started = time.monotonic()
    response.headers["Cache-Control"] = "no-store"
    try:
        _issue_reset(payload.identifier.strip().lower(), _client_ip(request))
    except Exception:
        logger.exception("forgot-password failed")           # the visitor still gets the same answer
    wait = RESET_MIN_RESPONSE_SEC - (time.monotonic() - started)
    if wait > 0:
        time.sleep(wait)
    return {
        "ok": True,
        "message": (
            "If an account matches, we have sent a password reset link to its e-mail address. "
            f"The link works once and expires in {RESET_TOKEN_MINUTES} minutes."
        ),
    }


@app.post("/api/auth/reset-password/verify")
def verify_reset_token(payload: ResetVerifyPayload, response: Response):
    """Lets the reset page check a link before showing the form. Does not use the link up."""
    response.headers["Cache-Control"] = "no-store"
    token = payload.token.strip()
    if not TOKEN_RE.match(token):
        return {"valid": False}
    ensure_reset_tables()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT 1 FROM password_resets WHERE token_hash = %s AND used_at IS NULL AND expires_at > %s",
        (_hash_token(token), utcnow()),
    )
    valid = cur.fetchone() is not None
    cur.close()
    conn.close()
    return {"valid": valid}


@app.post("/api/auth/reset-password")
def reset_password(payload: ResetPayload, response: Response):
    response.headers["Cache-Control"] = "no-store"
    token = payload.token.strip()
    if not TOKEN_RE.match(token):
        raise HTTPException(status_code=400, detail=INVALID_LINK_MSG)
    if len(payload.password) < PASSWORD_MIN_LEN:
        raise HTTPException(status_code=400, detail=f"Password must be at least {PASSWORD_MIN_LEN} characters.")
    if len(payload.password) > PASSWORD_MAX_LEN:
        raise HTTPException(status_code=400, detail=f"Password must be at most {PASSWORD_MAX_LEN} characters.")

    ensure_reset_tables()
    token_hash = _hash_token(token)
    now = utcnow()
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    try:
        # Step 1: use the link up. This single UPDATE succeeds for exactly one caller, even if two arrive at once.
        cur.execute(
            "UPDATE password_resets SET used_at = %s WHERE token_hash = %s AND used_at IS NULL AND expires_at > %s",
            (now, token_hash, now),
        )
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=400, detail=INVALID_LINK_MSG)

        cur.execute("SELECT user_id FROM password_resets WHERE token_hash = %s", (token_hash,))
        row = cur.fetchone()

        # Step 2: save the new password (stored with the same salted PBKDF2 hash as sign-up).
        cur.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(payload.password), row["user_id"]))
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=400, detail=INVALID_LINK_MSG)

        # Step 3: any other link for this account stops working too.
        cur.execute("UPDATE password_resets SET used_at = %s WHERE user_id = %s AND used_at IS NULL", (now, row["user_id"]))
        conn.commit()
    except HTTPException:
        raise
    except mysql.connector.Error:
        conn.rollback()
        logger.exception("reset-password database error")
        raise HTTPException(status_code=400, detail=INVALID_LINK_MSG)
    finally:
        cur.close()
        conn.close()
    return {"ok": True}
