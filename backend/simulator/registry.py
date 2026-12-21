from simulator.vehicle import SimulatedVehicle
from app.services.ledger import LocalLedger


# 保存目前執行中的虛擬車輛
simulated_vehicles = {}

# 資料庫
ledger = LocalLedger()


def create_vehicle(vehicle_id):

    if vehicle_id in simulated_vehicles:
        return None

    car = SimulatedVehicle(vehicle_id)

    simulated_vehicles[vehicle_id] = car

    return car


def get_vehicle(vehicle_id):

    return simulated_vehicles.get(vehicle_id)


def restore_vehicle(vehicle_id):

    # 如果記憶體中已經有這台車，就直接回傳
    if vehicle_id in simulated_vehicles:
        return simulated_vehicles[vehicle_id]

    # 從資料庫查詢車輛
    vehicle_data = ledger.get_vehicle(vehicle_id)

    if vehicle_data is None:
        return None

    # 只允許恢復 ACTIVE 車輛
    if vehicle_data["status"] != "ACTIVE":
        return None

    # 從資料庫取回並解密私鑰
    private_key = ledger.get_vehicle_private_key(vehicle_id)

    if private_key is None:
        return None

    # 使用原有私鑰重新建立車輛
    last_sequence = ledger.get_last_sequence(vehicle_id)

    car = SimulatedVehicle(
        vehicle_id,
        private_key=private_key,
        sequence=max(0, last_sequence)
    )

    # 確認重新推導的公鑰與資料庫一致
    if car.public_key != vehicle_data["public_key"]:
        raise ValueError("Restored public key does not match database.")

    # 放回記憶體
    simulated_vehicles[vehicle_id] = car

    return car
