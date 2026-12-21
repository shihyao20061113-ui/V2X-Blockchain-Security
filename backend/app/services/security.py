import json

from app.services.crypto import verify_signature
from app.services.replay import ReplayGuard
from app.services.ledger import LocalLedger


class SecurityService:

    def __init__(self):

        self.ledger = LocalLedger()

        self.replay_guard = ReplayGuard()

    # =====================================
    # V2X 訊息完整安全驗證
    # =====================================

    def verify_message(self, message):

        vehicle_id = message["vehicle_id"]

        # 1. 確認車輛是否已註冊
        vehicle = self.ledger.get_vehicle(vehicle_id)

        if not vehicle:

            self.ledger.record_event(
                vehicle_id,
                "UNKNOWN_VEHICLE",
                "Unregistered vehicle attempted communication"
            )

            return False, "Unknown vehicle"

        # 2. 確認車輛是否具有有效身分
        if vehicle["status"] != "ACTIVE":

            self.ledger.record_event(
                vehicle_id,
                "INVALID_STATUS",
                f"Vehicle status is {vehicle['status']}"
            )

            return False, "Vehicle is not active"

        # 3. 驗證數位簽章
        signature_valid = verify_signature(
            vehicle["public_key"],
            message,
            message["signature"]
        )

        if not signature_valid:

            self.ledger.record_event(
                vehicle_id,
                "INVALID_SIGNATURE",
                "Digital signature verification failed"
            )

            return False, "Invalid digital signature"

        # 4. 檢查重放攻擊
        replay_valid, replay_reason = self.replay_guard.check(
            message
        )

        if not replay_valid:

            self.ledger.record_event(
                vehicle_id,
                "REPLAY_ATTACK",
                replay_reason
            )

            return False, replay_reason

        # 5. 所有檢查通過，儲存合法訊息
        self.ledger.record_message(
            vehicle_id,
            message["message_id"],
            json.dumps(message, ensure_ascii=False),
            message["timestamp"],
            True
        )

        return True, "Message verified successfully"
