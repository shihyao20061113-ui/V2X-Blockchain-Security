from fastapi import FastAPI, HTTPException
from sqlite3 import IntegrityError
from app.services.fabric_gateway import FabricGateway
from app.database import init_db
from app.schemas import VehicleRegistration, V2XMessage
from app.services.ledger import LocalLedger
from app.services.security import SecurityService

import sqlite3

from simulator.registry import (
    create_vehicle,
    simulated_vehicles,
    get_vehicle,
    restore_vehicle
)

# 建立 FastAPI 應用程式
app = FastAPI(
    title="V2X Security System",
    description="Autonomous Vehicle Identity and Message Security",
    version="1.0.0"
)

# 初始化資料庫
init_db()

# 建立資料庫服務與安全驗證服務
ledger = LocalLedger()
security = SecurityService()
fabric = FabricGateway()

# 1. 測試伺服器是否正常運作
@app.get("/")
def home():
    return {
        "system": "V2X Security System",
        "status": "Running"
    }


# 2. 註冊車輛
@app.post("/vehicles/register")
def register_vehicle(vehicle: VehicleRegistration):

    try:
        result = ledger.register_vehicle(
            vehicle.vehicle_id,
            vehicle.public_key
        )

        return {
            "success": result,
            "vehicle_id": vehicle.vehicle_id,
            "message": "Vehicle registered successfully"
        }

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Vehicle ID already exists"
        )


# 3. 接收並驗證 V2X 訊息
@app.post("/messages/verify")
def verify_message(message: V2XMessage):

    result, reason = security.verify_message(
        message.model_dump()
    )

    # 驗證失敗時，自動記錄安全事件至 Fabric
    if not result:

        import hashlib
        import uuid
        import json

        message_hash = hashlib.sha256(
            json.dumps(
                message.model_dump(),
                sort_keys=True,
                separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()

        event_id = "EVENT_" + uuid.uuid4().hex[:12].upper()

        try:
            fabric.record_security_event(
                event_id=event_id,
                vehicle_id=message.vehicle_id,
                event_type=reason,
                message_hash=message_hash
            )

            fabric_recorded = True

        except Exception as e:
            fabric_recorded = False
            print("Fabric recording failed:", e)

    else:
        fabric_recorded = False

    return {
        "vehicle_id": message.vehicle_id,
        "verified": result,
        "reason": reason,
        "fabric_recorded": fabric_recorded
    }

@app.patch("/vehicles/{vehicle_id}/status")
def update_vehicle_status(vehicle_id: str, data: dict):
    status = data.get("status")

    if status not in ["ACTIVE", "SUSPENDED", "REVOKED"]:
        raise HTTPException(
            status_code=400,
            detail="Invalid vehicle status"
        )

    # 1. 先確認車輛存在於 SQLite
    vehicle_exists = any(
        v["vehicle_id"] == vehicle_id
        for v in ledger.list_vehicles()
    )

    if not vehicle_exists:
        raise HTTPException(
            status_code=404,
            detail="Vehicle not found"
        )

    # 2. 先更新 Hyperledger Fabric
    try:
        fabric.update_vehicle_status(vehicle_id, status)

    except Exception as e:
        raise HTTPException(
            status_code=502,
            detail=f"Fabric status update failed; SQLite was not changed: {e}"
        )

    # 3. Fabric 成功後，再更新 SQLite
    result = ledger.update_status(vehicle_id, status)

    if not result:
        raise HTTPException(
            status_code=500,
            detail="Fabric updated, but SQLite update failed; reconciliation required"
        )

    return {
        "success": True,
        "vehicle_id": vehicle_id,
        "status": status,
        "fabric_updated": True,
        "sqlite_updated": True,
        "message": "Vehicle status synchronized successfully"
    }
@app.post("/simulator/vehicles")
def register_simulated_vehicle(data: dict):
    vehicle_id = data.get("vehicle_id", "").strip()

    if not vehicle_id:
        raise HTTPException(
            status_code=400,
            detail="Vehicle ID cannot be empty"
        )

    # 檢查車輛是否已經存在
    if ledger.get_vehicle(vehicle_id) is not None:
        raise HTTPException(
            status_code=409,
            detail="Vehicle ID already exists"
        )

    # 建立虛擬車輛與金鑰
    car = create_vehicle(vehicle_id)

    if car is None:
        raise HTTPException(
            status_code=409,
            detail="Simulated vehicle already exists"
        )

    try:
        # 只將公鑰存入資料庫
        ledger.register_vehicle(
            car.vehicle_id,
            car.public_key,
            car.private_key
        )

    except sqlite3.IntegrityError:
        simulated_vehicles.pop(vehicle_id, None)

        raise HTTPException(
            status_code=409,
            detail="Vehicle ID already exists"
        )

    return {
        "success": True,
        "vehicle_id": vehicle_id,
        "message": "Simulated vehicle registered successfully"
    }

# 4. 查詢所有車輛
@app.get("/vehicles")
def get_vehicles():
    try:
        return fabric.list_vehicles()

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.get("/fabric/vehicles/{vehicle_id}")
def get_fabric_vehicle(vehicle_id: str):

    try:
        vehicle = fabric.get_vehicle(vehicle_id)

        if vehicle is None:
            raise HTTPException(
                status_code=404,
                detail="Vehicle not found on Fabric"
            )

        return {
            "success": True,
            "data": vehicle
        }

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.post("/fabric/vehicles/register")
def register_fabric_vehicle(data: dict):

    vehicle_id = data.get("vehicle_id")
    public_key = data.get("public_key")
    metadata_hash = data.get("metadata_hash")

    if not vehicle_id or not public_key or not metadata_hash:
        raise HTTPException(
            status_code=400,
            detail="Missing required fields"
        )

    try:
        result = fabric.register_vehicle(
            vehicle_id,
            public_key,
            metadata_hash
        )

        return result

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.patch("/fabric/vehicles/{vehicle_id}/status")
def update_fabric_vehicle_status(vehicle_id: str, data: dict):

    status = data.get("status")

    if status not in ["ACTIVE", "SUSPENDED", "REVOKED"]:
        raise HTTPException(
            status_code=400,
            detail="Invalid vehicle status"
        )

    try:
        result = fabric.update_vehicle_status(
            vehicle_id,
            status
        )

        return result

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

# =====================================
# 記錄安全事件到 Fabric
# =====================================

@app.post("/fabric/security-events")
def record_fabric_security_event(data: dict):

    event_id = data.get("event_id")
    vehicle_id = data.get("vehicle_id")
    event_type = data.get("event_type")
    message_hash = data.get("message_hash")

    if not all([event_id, vehicle_id, event_type, message_hash]):
        raise HTTPException(
            status_code=400,
            detail="Missing required fields"
        )

    try:
        result = fabric.record_security_event(
            event_id,
            vehicle_id,
            event_type,
            message_hash
        )

        return result

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )


# =====================================
# 查詢 Fabric 安全事件
# =====================================

@app.get("/fabric/vehicles/{vehicle_id}/security-events")
def get_fabric_security_events(vehicle_id: str):

    try:
        events = fabric.get_security_events(vehicle_id)

        return {
            "success": True,
            "vehicle_id": vehicle_id,
            "events": events
        }

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )


# 5. 查詢所有訊息
@app.get("/messages")
def get_messages():
    return ledger.list_messages()


# 6. 查詢安全事件
@app.get("/security-events")
def get_security_events():
    return ledger.list_events()

@app.post("/simulator/vehicles/{vehicle_id}/test-message")
def test_simulated_vehicle_message(vehicle_id: str):

    # 先從記憶體取得車輛
    car = get_vehicle(vehicle_id)

    # 如果記憶體沒有，就嘗試從資料庫恢復
    if car is None:
        try:
            car = restore_vehicle(vehicle_id)
        except ValueError as error:
            raise HTTPException(
                status_code=500,
                detail=str(error)
            )

    # 無法恢復代表車輛不存在、沒有保存私鑰或狀態不允許
    if car is None:
        raise HTTPException(
            status_code=404,
            detail="Vehicle cannot be restored. Check vehicle status and saved private key."
        )

    # 建立並驗證 V2X 訊息
    message = car.create_message()

    verified, reason = security.verify_message(message)

    return {
        "vehicle_id": vehicle_id,
        "verification_result": {
            "verified": verified,
            "reason": reason
        }
    }


# =====================================
# V2X Attack Simulation APIs
# =====================================

def create_attack_test_vehicle(attack_type):
    import hashlib
    import uuid

    vehicle_id = (
        "CAR_ATTACK_" + attack_type.upper() + "_"
        + uuid.uuid4().hex[:10].upper()
    )

    car = create_vehicle(vehicle_id)

    if car is None:
        raise HTTPException(
            status_code=409,
            detail="Could not create test vehicle"
        )

    try:
        if ledger.get_vehicle(vehicle_id) is not None:
            raise RuntimeError("Vehicle already exists in SQLite")

        metadata_hash = hashlib.sha256(
            (vehicle_id + car.public_key).encode("utf-8")
        ).hexdigest()

        # Register on Fabric first
        fabric.register_vehicle(
            vehicle_id,
            car.public_key,
            metadata_hash
        )

        # Then save the vehicle and private key in local SQLite
        ledger.register_vehicle(
            vehicle_id,
            car.public_key,
            car.private_key
        )

        return car

    except Exception as error:
        simulated_vehicles.pop(vehicle_id, None)
        raise HTTPException(
            status_code=502,
            detail=f"Test vehicle registration failed: {error}"
        )


def run_attack_verification(message):
    return verify_message(V2XMessage(**message))


@app.post("/attacks/replay")
def attack_replay():

    car = create_attack_test_vehicle("replay")
    message = car.create_message()

    # First transmission must be accepted
    first_result = run_attack_verification(message)

    if not first_result["verified"]:
        raise HTTPException(
            status_code=500,
            detail={
                "message": "Initial transmission unexpectedly failed",
                "result": first_result
            }
        )

    # Send the exact same signed message again
    replay_result = run_attack_verification(message)

    return {
        "success": True,
        "attack_type": "Replay Attack",
        "vehicle_id": car.vehicle_id,
        "initial_transmission": first_result,
        "attack_detected": not replay_result["verified"],
        "verification": replay_result,
        "fabric_recorded": replay_result["fabric_recorded"]
    }


@app.post("/attacks/tampering")
def attack_tampering():

    car = create_attack_test_vehicle("tampering")
    message = car.create_message()

    # Modify the message after it has been signed
    message["speed"] = 200.0

    result = run_attack_verification(message)

    return {
        "success": True,
        "attack_type": "Message Tampering",
        "vehicle_id": car.vehicle_id,
        "attack_detected": not result["verified"],
        "verification": result,
        "fabric_recorded": result["fabric_recorded"]
    }


@app.post("/attacks/revoked")
def attack_revoked_vehicle():

    car = create_attack_test_vehicle("revoked")

    # Revoke the test vehicle on Fabric and SQLite
    status_result = update_vehicle_status(
        car.vehicle_id,
        {"status": "REVOKED"}
    )

    # Try to communicate using a newly signed message
    message = car.create_message()
    result = run_attack_verification(message)

    return {
        "success": True,
        "attack_type": "Revoked Vehicle Attack",
        "vehicle_id": car.vehicle_id,
        "vehicle_status": status_result["status"],
        "attack_detected": not result["verified"],
        "verification": result,
        "fabric_recorded": result["fabric_recorded"]
    }

