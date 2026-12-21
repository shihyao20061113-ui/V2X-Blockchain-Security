import json
import uuid
from urllib.request import Request, urlopen

from simulator.vehicle import SimulatedVehicle

BASE_URL = "http://127.0.0.1:8000"


def post_json(path, data):
    url = BASE_URL + path

    request = Request(
        url,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urlopen(request) as response:
        return json.loads(response.read().decode("utf-8"))


def main():
    # 建立一台新的虛擬車輛
    vehicle_id = f"CAR_TEST_{uuid.uuid4().hex[:6].upper()}"
    car = SimulatedVehicle(vehicle_id)

    print("=" * 45)
    print("       V2X SECURITY ATTACK TEST")
    print("=" * 45)

    # 1. 車輛註冊
    print("\n[1] VEHICLE REGISTRATION")

    registration = post_json(
        "/vehicles/register",
        {
            "vehicle_id": car.vehicle_id,
            "public_key": car.public_key
        }
    )

    print("Vehicle ID:", car.vehicle_id)
    print("Registration:", registration["success"])

    # 2. 正常訊息
    print("\n[2] NORMAL MESSAGE")

    normal_message = car.create_message()

    result = post_json(
        "/messages/verify",
        normal_message
    )

    print("Verification:", result["verified"])
    print("Reason:", result["reason"])

    # 3. 重送攻擊
    print("\n[3] REPLAY ATTACK")

    replay_result = post_json(
        "/messages/verify",
        normal_message
    )

    print("Verification:", replay_result["verified"])
    print("Reason:", replay_result["reason"])

    # 4. 訊息竄改
    print("\n[4] MESSAGE TAMPERING")

    tampered_message = car.create_message()

    # 修改速度，但不重新產生數位簽章
    tampered_message["speed"] = 200.0

    tampered_result = post_json(
        "/messages/verify",
        tampered_message
    )

    print("Verification:", tampered_result["verified"])
    print("Reason:", tampered_result["reason"])

    # 5. 車輛撤銷
    print("\n[5] VEHICLE REVOCATION")

    # 先透過 API 更新車輛狀態
    revoke_request = Request(
        BASE_URL + "/vehicles/" + car.vehicle_id + "/status",
        data=json.dumps({"status": "REVOKED"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="PATCH"
    )

    try:
        with urlopen(revoke_request) as response:
            print("Revocation:", response.status)
    except Exception as error:
        print("Revocation failed:", error)
        return

    revoked_message = car.create_message()

    revoked_result = post_json(
        "/messages/verify",
        revoked_message
    )

    print("Verification:", revoked_result["verified"])
    print("Reason:", revoked_result["reason"])

    print("\n" + "=" * 45)
    print("          ALL TESTS COMPLETED")
    print("=" * 45)


if __name__ == "__main__":
    main()


