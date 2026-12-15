CREATE DATABASE IF NOT EXISTS prepspace_rrb
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE prepspace_rrb;

CREATE TABLE IF NOT EXISTS tests (
    id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(160) NOT NULL,
    test_type VARCHAR(40) NOT NULL,
    duration_mins INT NOT NULL DEFAULT 45,
    positive_mark DECIMAL(4,2) NOT NULL DEFAULT 1.00,
    negative_mark DECIMAL(4,2) NOT NULL DEFAULT 0.25,
    randomize_questions BOOLEAN NOT NULL DEFAULT FALSE,
    question_limit INT NULL
);

CREATE TABLE IF NOT EXISTS questions (
    id VARCHAR(64) PRIMARY KEY,
    test_id VARCHAR(64) NULL,
    section VARCHAR(50) NOT NULL,
    topic VARCHAR(80) NOT NULL,
    question_order INT NOT NULL DEFAULT 1,
    passage_html TEXT NULL,
    prompt TEXT NOT NULL,
    option_a VARCHAR(255) NOT NULL,
    option_b VARCHAR(255) NOT NULL,
    option_c VARCHAR(255) NOT NULL,
    option_d VARCHAR(255) NOT NULL,
    option_e VARCHAR(255) NOT NULL,
    correct_index TINYINT NOT NULL,
    explanation TEXT NOT NULL,
    CONSTRAINT fk_q_test FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE SET NULL
);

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
);

CREATE TABLE IF NOT EXISTS attempts (
    id VARCHAR(64) PRIMARY KEY,
    test_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NULL,
    score DECIMAL(6,2) NOT NULL DEFAULT 0.00,
    accuracy_pct DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    correct_count INT NOT NULL DEFAULT 0,
    wrong_count INT NOT NULL DEFAULT 0,
    unattempted_count INT NOT NULL DEFAULT 0,
    started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    submitted_at DATETIME NULL,
    CONSTRAINT fk_att_test FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE CASCADE,
    INDEX idx_att_user (user_id),
    CONSTRAINT fk_att_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS attempt_answers (
    attempt_id VARCHAR(64) NOT NULL,
    question_id VARCHAR(64) NOT NULL,
    selected_index TINYINT NULL,
    marked_for_review BOOLEAN NOT NULL DEFAULT FALSE,
    time_spent_sec INT NOT NULL DEFAULT 0,
    is_correct BOOLEAN NULL,
    PRIMARY KEY (attempt_id, question_id),
    CONSTRAINT fk_aa_attempt FOREIGN KEY (attempt_id) REFERENCES attempts(id) ON DELETE CASCADE,
    CONSTRAINT fk_aa_question FOREIGN KEY (question_id) REFERENCES questions(id) ON DELETE CASCADE
);