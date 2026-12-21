import sqlite3
from app.config import DATABASE_PATH


def get_connection():
    conn = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_db():

    conn = get_connection()

    try:
        cursor = conn.cursor()

        # =====================================
        # 1. 車輛身分資料
        # =====================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vehicles (
                vehicle_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                encrypted_private_key TEXT,
                status TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)

        # 確認舊資料庫是否缺少加密私鑰欄位
        cursor.execute("PRAGMA table_info(vehicles)")
        columns = [
            column["name"]
            for column in cursor.fetchall()
        ]

        if "encrypted_private_key" not in columns:
            cursor.execute("""
                ALTER TABLE vehicles
                ADD COLUMN encrypted_private_key TEXT
            """)

        # =====================================
        # 2. V2X 訊息紀錄
        # =====================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vehicle_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                timestamp REAL NOT NULL,
                verified INTEGER NOT NULL
            )
        """)

        # =====================================
        # 3. 安全事件紀錄
        # =====================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vehicle_id TEXT,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)

        # =====================================
        # 4. 已使用過的 Nonce
        # =====================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS replay_nonces (
                vehicle_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                created_at REAL NOT NULL,

                PRIMARY KEY (vehicle_id, nonce)
            )
        """)

        # =====================================
        # 5. 每台車最後使用的 Sequence
        # =====================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vehicle_sequences (
                vehicle_id TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL
            )
        """)

        conn.commit()

    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")

