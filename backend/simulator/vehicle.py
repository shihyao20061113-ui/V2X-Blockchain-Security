import time
import uuid
import base64

from app.services.crypto import generate_key_pair, sign_message

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from cryptography.hazmat.primitives import serialization


class SimulatedVehicle:

    def __init__(self, vehicle_id, private_key=None, sequence=0):

        # 車輛基本身分
        self.vehicle_id = vehicle_id

        if private_key is None:

            # 新車：產生全新的公私鑰
            self.private_key, self.public_key = generate_key_pair()

        else:

            # 舊車：使用資料庫還原的私鑰
            self.private_key = private_key

            private_bytes = base64.b64decode(
                private_key,
                validate=True
            )

            ed_private_key = Ed25519PrivateKey.from_private_bytes(
                private_bytes
            )

            # 從原有私鑰重新推導公開金鑰
            public_key = ed_private_key.public_key()

            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )

            self.public_key = base64.b64encode(
                public_bytes
            ).decode("utf-8")

        # 車輛行駛資訊
        self.sequence = sequence
        self.latitude = 25.0330
        self.longitude = 121.5654
        self.speed = 40.0

    def create_message(self):

        self.sequence += 1

        message = {
            "vehicle_id": self.vehicle_id,
            "message_id": str(uuid.uuid4()),
            "message_type": "BSM",
            "latitude": self.latitude,
            "longitude": self.longitude,
            "speed": self.speed,
            "timestamp": time.time(),
            "sequence": self.sequence,
            "nonce": str(uuid.uuid4())
        }

        # 使用車輛私鑰進行數位簽章
        message["signature"] = sign_message(
            self.private_key,
            message
        )

        return message

    def move(self, latitude_change, longitude_change, speed):

        self.latitude += latitude_change
        self.longitude += longitude_change
        self.speed = speed
