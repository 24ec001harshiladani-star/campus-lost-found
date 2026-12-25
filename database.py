import sqlite3
import os
import secrets
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), 'lost_found.db')


def get_db():
    """Get a database connection with row factory, foreign keys, and timeout enabled."""
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create all tables if they don't already exist."""
    conn = get_db()
    c = conn.cursor()

    c.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            roll_number     TEXT    UNIQUE NOT NULL,
            name            TEXT    NOT NULL,
            first_name      TEXT,
            last_name       TEXT,
            email           TEXT    UNIQUE NOT NULL,
            department      TEXT,
            year            TEXT,
            current_sem     TEXT,
            gender          TEXT,
            dob             TEXT,
            mobile_no       TEXT,
            enrollment_no   TEXT,
            password        TEXT    NOT NULL,
            role            TEXT    DEFAULT 'student',
            address         TEXT,
            phone_no        TEXT,
            category        TEXT,
            profile_pic     TEXT,
            course_type     TEXT,
            academic_year_start INTEGER,
            academic_year_end   INTEGER,
            created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS lost_items (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id             INTEGER NOT NULL REFERENCES users(id),
            title               TEXT    NOT NULL,
            description         TEXT,
            category            TEXT,
            location            TEXT,
            date_lost           TEXT,
            contact             TEXT,
            item_photo          TEXT,
            location_photo      TEXT,
            status              TEXT    DEFAULT 'active',
            is_valuable         INTEGER DEFAULT 0,
            admin_alert_source  TEXT,
            ai_risk_reason      TEXT,
            ai_risk_score       REAL    DEFAULT 0,
            handover_roll       TEXT,
            handover_note       TEXT,
            resolved_at         DATETIME,
            resolved_by         TEXT,
            created_at          DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS found_items (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id             INTEGER NOT NULL REFERENCES users(id),
            title               TEXT    NOT NULL,
            description         TEXT,
            category            TEXT,
            location            TEXT,
            date_found          TEXT,
            contact             TEXT,
            item_photo          TEXT,
            location_photo      TEXT,
            status              TEXT    DEFAULT 'active',
            is_valuable         INTEGER DEFAULT 0,
            admin_alert_source  TEXT,
            ai_risk_reason      TEXT,
            ai_risk_score       REAL    DEFAULT 0,
            handover_roll       TEXT,
            handover_note       TEXT,
            resolved_at         DATETIME,
            resolved_by         TEXT,
            created_at          DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL REFERENCES users(id),
            message     TEXT    NOT NULL,
            type        TEXT    DEFAULT 'info',
            target_url  TEXT,
            is_read     INTEGER DEFAULT 0,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS login_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL REFERENCES users(id),
            ip_address  TEXT,
            login_time  DATETIME DEFAULT CURRENT_TIMESTAMP,
            logout_time DATETIME
        );

        CREATE TABLE IF NOT EXISTS messages (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id   INTEGER NOT NULL REFERENCES users(id),
            receiver_id INTEGER NOT NULL REFERENCES users(id),
            item_type   TEXT,
            item_id     INTEGER,
            content     TEXT    NOT NULL,
            timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL REFERENCES users(id),
            token_hash  TEXT    UNIQUE NOT NULL,
            expires_at  DATETIME NOT NULL,
            used        INTEGER DEFAULT 0,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    ''')

    ensure_schema_migrations(conn)
    conn.commit()
    conn.close()


def ensure_schema_migrations(conn):
    """Safely add any newer columns to existing tables without losing data."""
    new_columns = [
        ("lost_items",  "is_valuable",        "ALTER TABLE lost_items ADD COLUMN is_valuable INTEGER DEFAULT 0"),
        ("lost_items",  "admin_alert_source", "ALTER TABLE lost_items ADD COLUMN admin_alert_source TEXT"),
        ("lost_items",  "ai_risk_reason",     "ALTER TABLE lost_items ADD COLUMN ai_risk_reason TEXT"),
        ("lost_items",  "ai_risk_score",      "ALTER TABLE lost_items ADD COLUMN ai_risk_score REAL DEFAULT 0"),
        ("found_items", "is_valuable",        "ALTER TABLE found_items ADD COLUMN is_valuable INTEGER DEFAULT 0"),
        ("found_items", "admin_alert_source", "ALTER TABLE found_items ADD COLUMN admin_alert_source TEXT"),
        ("found_items", "ai_risk_reason",     "ALTER TABLE found_items ADD COLUMN ai_risk_reason TEXT"),
        ("found_items", "ai_risk_score",      "ALTER TABLE found_items ADD COLUMN ai_risk_score REAL DEFAULT 0"),
        ("lost_items",  "handover_roll",      "ALTER TABLE lost_items ADD COLUMN handover_roll TEXT"),
        ("lost_items",  "handover_note",      "ALTER TABLE lost_items ADD COLUMN handover_note TEXT"),
        ("lost_items",  "resolved_at",        "ALTER TABLE lost_items ADD COLUMN resolved_at DATETIME"),
        ("lost_items",  "resolved_by",        "ALTER TABLE lost_items ADD COLUMN resolved_by TEXT"),
        ("found_items", "handover_roll",      "ALTER TABLE found_items ADD COLUMN handover_roll TEXT"),
        ("found_items", "handover_note",      "ALTER TABLE found_items ADD COLUMN handover_note TEXT"),
        ("found_items", "resolved_at",        "ALTER TABLE found_items ADD COLUMN resolved_at DATETIME"),
        ("found_items", "resolved_by",        "ALTER TABLE found_items ADD COLUMN resolved_by TEXT"),
        ("notifications", "target_url",       "ALTER TABLE notifications ADD COLUMN target_url TEXT"),
    ]
    for table, col, sql in new_columns:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
        if col not in cols:
            conn.execute(sql)


def seed_demo_data():
    """Insert demo admin + student accounts if the DB is empty."""
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        conn.close()
        return

    admin_pw = os.environ.get('SEED_ADMIN_PASSWORD') or secrets.token_urlsafe(12)
    student_pw = os.environ.get('SEED_STUDENT_PASSWORD') or secrets.token_urlsafe(12)
    if not os.environ.get('SEED_ADMIN_PASSWORD'):
        print(f"[SEED] Created demo ADMIN001 with password: {admin_pw}")
    if not os.environ.get('SEED_STUDENT_PASSWORD'):
        print(f"[SEED] Created demo student accounts with password: {student_pw}")

    demo_users = [
        # (roll, name, first, last, email, dept, year, sem, gender, dob, mobile, enroll, password, role, course_type, year_start, year_end)
        ('ADMIN001', 'Admin User', 'Admin', 'User',
         'admin@vvpedulink.ac.in', 'Administration', '4', '8',
         'Male', '2000-01-01', '9000000000', 'EN000001', generate_password_hash(admin_pw), 'admin', 'BE', 2021, 2025),

        ('21EC001', 'Arjun Sharma', 'Arjun', 'Sharma',
         'arjun@vvpedulink.ac.in', 'Electronics', '3', '6',
         'Male', '2002-05-15', '9876543210', 'EN210001', generate_password_hash(student_pw), 'student', 'BE', 2021, 2025),

        ('21CS002', 'Priya Patel', 'Priya', 'Patel',
         'priya@vvpedulink.ac.in', 'Computer Science', '3', '6',
         'Female', '2002-08-22', '9876543211', 'EN210002', generate_password_hash(student_pw), 'student', 'BE', 2021, 2025),

        ('21ME003', 'Rahul Mehta', 'Rahul', 'Mehta',
         'rahul@vvpedulink.ac.in', 'Mechanical', '3', '6',
         'Male', '2002-03-10', '9876543212', 'EN210003', generate_password_hash(student_pw), 'student', 'BE', 2021, 2025),

        ('21CE004', 'Sneha Joshi', 'Sneha', 'Joshi',
         'sneha@vvpedulink.ac.in', 'Civil', '3', '6',
         'Female', '2002-11-30', '9876543213', 'EN210004', generate_password_hash(student_pw), 'student', 'BE', 2021, 2025),

        ('21IT005', 'Kiran Desai', 'Kiran', 'Desai',
         'kiran@vvpedulink.ac.in', 'IT', '3', '6',
         'Male', '2002-07-18', '9876543214', 'EN210005', generate_password_hash(student_pw), 'student', 'BE', 2021, 2025),
    ]

    conn.executemany(
        """INSERT OR IGNORE INTO users
           (roll_number, name, first_name, last_name, email, department, year,
            current_sem, gender, dob, mobile_no, enrollment_no, password, role,
            course_type, academic_year_start, academic_year_end)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        demo_users
    )

    conn.commit()
    conn.close()
