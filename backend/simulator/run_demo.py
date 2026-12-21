import uuid

from app.database import init_db
from app.services.ledger import LocalLedger
from app.services.security import SecurityService
from simulator.vehicle import SimulatedVehicle


def main():

    print("================================")
    print("       V2X SECURITY SYSTEM")
    print("================================")

    # 1. 初始化資料庫
    init_db()
    ledger = LocalLedger()

    # 使用隨機車輛 ID，避免重複註冊
    vehicle_id = f"CAR_{uuid.uuid4().hex[:6].upper()}"

    # 2. 建立虛擬車輛
    car = SimulatedVehicle(vehicle_id)

    print("\n[1] Vehicle Registration")

    result = ledger.register_vehicle(
        car.vehicle_id,
        car.public_key
    )

    print("Vehicle ID:", car.vehicle_id)
    print("Registration:", result)

    # 3. 建立安全驗證服務
    security = SecurityService()

    # 4. 正常訊息測試
    print("\n[2] Normal Message")

    message = car.create_message()
    result, reason = security.verify_message(message)

    print("Verification:", result)
    print("Reason:", reason)

    # 5. 重放攻擊測試
    print("\n[3] Replay Attack")

    result, reason = security.verify_message(message)

    print("Verification:", result)
    print("Reason:", reason)

    # 6. 訊息竄改測試
    print("\n[4] Message Tampering")

    tampered_message = car.create_message()
    tampered_message["speed"] = 200.0

    result, reason = security.verify_message(tampered_message)

    print("Verification:", result)
    print("Reason:", reason)

    # 7. 車輛撤銷測試
    print("\n[5] Vehicle Revocation")

    ledger.update_status(car.vehicle_id, "REVOKED")

    revoked_message = car.create_message()
    result, reason = security.verify_message(revoked_message)

    print("Verification:", result)
    print("Reason:", reason)

    print("\n================================")
    print("       TEST COMPLETED")
    print("================================")


if __name__ == "__main__":
    main()

