import time

from app.config import (
    MESSAGE_MAX_AGE,
    FUTURE_TIME_TOLERANCE
)

from app.services.ledger import LocalLedger


class ReplayGuard:

    def __init__(self):
        self.ledger = LocalLedger()

    # =====================================
    # 檢查 V2X 訊息是否為重放攻擊
    # =====================================

    def check(self, message):

        vehicle_id = message["vehicle_id"]
        nonce = message["nonce"]
        sequence = message["sequence"]
        timestamp = message["timestamp"]

        current_time = time.time()

        # 1. 檢查訊息是否過期
        if current_time - timestamp > MESSAGE_MAX_AGE:
            return False, "Message expired"

        # 2. 檢查訊息是否來自未來
        if timestamp - current_time > FUTURE_TIME_TOLERANCE:
            return False, "Message timestamp is in the future"

        # 3. 檢查訊息欄位是否合法
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            return False, "Invalid sequence"

        if not isinstance(nonce, str) or not nonce:
            return False, "Invalid nonce"

        # 4. 使用 SQLite 檢查並更新防重播紀錄
        return self.ledger.check_and_update_replay(
            vehicle_id,
            nonce,
            sequence
        )


# =====================================
# 測試重放攻擊防禦
# =====================================

if __name__ == "__main__":

    guard = ReplayGuard()

    message = {
        "vehicle_id": "CAR_REPLAY_TEST",
        "nonce": "NONCE_001",
        "sequence": 1,
        "timestamp": time.time()
    }

    # 第一次傳送
    result, reason = guard.check(message)

    print("[First Transmission]")
    print(result, reason)

    # 第二次傳送完全相同的訊息
    result, reason = guard.check(message)

    print("\n[Replay Attack]")
    print(result, reason)

    # 傳送新的訊息
    new_message = {
        "vehicle_id": "CAR_REPLAY_TEST",
        "nonce": "NONCE_002",
        "sequence": 2,
        "timestamp": time.time()
    }

    result, reason = guard.check(new_message)

    print("\n[New Message]")
    print(result, reason)
