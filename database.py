import sqlite3

DB_NAME = "attendance.db"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # 1. Master Student Roster (Roll No + Name + IITM Smail)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            roll_number TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            smail_id TEXT UNIQUE NOT NULL
        )
    """)

    # 2. Class Sessions (Stores secret_seed for 20-sec rotating codes)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS class_sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            class_number TEXT NOT NULL,
            session_date TEXT NOT NULL,
            secret_seed TEXT NOT NULL,
            status TEXT DEFAULT 'OPEN'
        )
    """)

    # 3. Attendance Logs (Prevents duplicate submission per student per class)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS attendance_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            roll_number TEXT NOT NULL,
            status TEXT DEFAULT 'PRESENT',
            marked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(session_id, roll_number),
            FOREIGN KEY(session_id) REFERENCES class_sessions(session_id),
            FOREIGN KEY(roll_number) REFERENCES students(roll_number)
        )
    """)

    conn.commit()
    conn.close()
    print("Database initialized successfully!")

if __name__ == "__main__":
    init_db()