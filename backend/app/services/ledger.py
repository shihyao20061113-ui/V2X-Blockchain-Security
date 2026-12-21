import time
from app.database import get_connection
from app.services.key_store import (
    encrypt_private_key,
    decrypt_private_key
)


class LocalLedger:

    # =====================================
    # 1. 註冊車輛及保存加密私鑰
    # =====================================

    def register_vehicle(
        self,
        vehicle_id,
        public_key,
        private_key=None
    ):

        conn = get_connection()

        try:
            encrypted_key = None

            if private_key is not None:
                encrypted_key = encrypt_private_key(private_key)

            conn.execute("""
                INSERT INTO vehicles
                (
                    vehicle_id,
                    public_key,
                    encrypted_private_key,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                vehicle_id,
                public_key,
                encrypted_key,
                "ACTIVE",
                time.time()
            ))

            conn.commit()

            return True

        finally:
            conn.close()

    # =====================================
    # 2. 查詢車輛資料
    # =====================================

    def get_vehicle(self, vehicle_id):

        conn = get_connection()

        try:
            result = conn.execute("""
                SELECT *
                FROM vehicles
                WHERE vehicle_id = ?
            """, (vehicle_id,)).fetchone()

            if result:
                return dict(result)

            return None

        finally:
            conn.close()

    # =====================================
    # 3. 取得並解密車輛私鑰
    # =====================================

    def get_vehicle_private_key(self, vehicle_id):

        vehicle = self.get_vehicle(vehicle_id)

        if vehicle is None:
            return None

        encrypted_key = vehicle["encrypted_private_key"]

        print("Private key exists:", bool(encrypted_key))

        if not encrypted_key:
            return None

        try:
            private_key = decrypt_private_key(encrypted_key)
            print("Private key decrypted:", private_key is not None)
            return private_key

        except Exception as error:
            print("Private key decryption failed:", type(error).__name__)
            raise

        # =====================================
        # 4. 查詢車輛最後成功使用的序號
        # =====================================

    def get_last_sequence(self, vehicle_id):

        conn = get_connection()

        try:
            result = conn.execute("""
                   SELECT last_sequence
                   FROM vehicle_sequences
                   WHERE vehicle_id = ?
               """, (vehicle_id,)).fetchone()

            if result is None:
                return -1

            return result["last_sequence"]

        finally:
            conn.close()

        # =====================================
        # 5. 原子性檢查並更新防重播紀錄
        # =====================================

    def check_and_update_replay(self, vehicle_id, nonce, sequence):

        conn = get_connection()

        try:
            # 取得寫入鎖，避免多個請求同時通過檢查
            conn.execute("BEGIN IMMEDIATE")

            # 檢查 nonce 是否已經使用過
            nonce_result = conn.execute("""
                   SELECT 1
                   FROM replay_nonces
                   WHERE vehicle_id = ?
                   AND nonce = ?
               """, (vehicle_id, nonce)).fetchone()

            if nonce_result is not None:
                conn.rollback()
                return False, "Replay attack detected: duplicate nonce"

            # 查詢最後成功使用的 sequence
            sequence_result = conn.execute("""
                   SELECT last_sequence
                   FROM vehicle_sequences
                   WHERE vehicle_id = ?
               """, (vehicle_id,)).fetchone()

            last_sequence = (
                sequence_result["last_sequence"]
                if sequence_result is not None
                else -1
            )

            # 檢查 sequence 是否倒退或重複
            if sequence <= last_sequence:
                conn.rollback()
                return False, "Replay attack detected: invalid sequence"

            # 保存新的 nonce
            conn.execute("""
                   INSERT INTO replay_nonces
                   (vehicle_id, nonce, created_at)
                   VALUES (?, ?, ?)
               """, (vehicle_id, nonce, time.time()))

            # 更新最後成功使用的 sequence
            conn.execute("""
                   INSERT INTO vehicle_sequences
                   (vehicle_id, last_sequence)
                   VALUES (?, ?)
                   ON CONFLICT(vehicle_id)
                   DO UPDATE SET last_sequence = excluded.last_sequence
               """, (vehicle_id, sequence))

            conn.commit()

            return True, "Message accepted"

        except Exception:
            conn.rollback()
            raise

        finally:
            conn.close()

    # =====================================
    # 5. 更新車輛狀態
    # =====================================

    def update_status(self, vehicle_id, status):

        allowed_status = [
            "ACTIVE",
            "SUSPENDED",
            "REVOKED"
        ]

        if status not in allowed_status:
            raise ValueError("Invalid vehicle status")

        conn = get_connection()

        try:
            cursor = conn.execute("""
                UPDATE vehicles
                SET status = ?
                WHERE vehicle_id = ?
            """, (status, vehicle_id))

            conn.commit()

            return cursor.rowcount > 0

        finally:
            conn.close()

    # =====================================
    # 5. 儲存 V2X 訊息
    # =====================================

    def record_message(
        self,
        vehicle_id,
        message_id,
        payload,
        timestamp,
        verified
    ):

        conn = get_connection()

        try:
            conn.execute("""
                INSERT INTO messages
                (vehicle_id, message_id, payload, timestamp, verified)
                VALUES (?, ?, ?, ?, ?)
            """, (
                vehicle_id,
                message_id,
                payload,
                timestamp,
                int(verified)
            ))

            conn.commit()

        finally:
            conn.close()

    # =====================================
    # 6. 記錄安全事件
    # =====================================

    def record_event(
        self,
        vehicle_id,
        event_type,
        description
    ):

        conn = get_connection()

        try:
            conn.execute("""
                INSERT INTO security_events
                (vehicle_id, event_type, description, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                vehicle_id,
                event_type,
                description,
                time.time()
            ))

            conn.commit()

        finally:
            conn.close()

    # =====================================
    # 7. 查詢所有車輛
    # =====================================

    def list_vehicles(self):

        conn = get_connection()

        try:
            rows = conn.execute("""
                SELECT *
                FROM vehicles
                ORDER BY created_at DESC
            """).fetchall()

            return [dict(row) for row in rows]

        finally:
            conn.close()

    # =====================================
    # 8. 查詢所有訊息
    # =====================================

    def list_messages(self):

        conn = get_connection()

        try:
            rows = conn.execute("""
                SELECT *
                FROM messages
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]

        finally:
            conn.close()

    # =====================================
    # 9. 查詢所有安全事件
    # =====================================

    def list_events(self):

        conn = get_connection()

        try:
            rows = conn.execute("""
                SELECT *
                FROM security_events
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]

        finally:
            conn.close()

