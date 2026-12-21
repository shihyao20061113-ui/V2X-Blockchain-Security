from pydantic import BaseModel


class VehicleRegistration(BaseModel):
    vehicle_id: str
    public_key: str


class V2XMessage(BaseModel):
    vehicle_id: str
    message_id: str
    message_type: str

    latitude: float
    longitude: float
    speed: float

    timestamp: float
    sequence: int
    nonce: str

    signature: str

