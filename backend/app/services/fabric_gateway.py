import json
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError


class FabricGateway:

    BASE_URL = "http://127.0.0.1:3001"

    def list_vehicles(self):
        url = f"{self.BASE_URL}/vehicles"

        try:
            with urlopen(url, timeout=10) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                raise RuntimeError(
                    result.get("message", "Fabric vehicle query failed")
                )

            return result.get("data", [])

        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Fabric vehicle list HTTP error: {detail}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )

    def get_vehicle(self, vehicle_id):

        url = f"{self.BASE_URL}/vehicles/{vehicle_id}"

        try:
            with urlopen(url, timeout=5) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                return None

            return result.get("data")

        except HTTPError as error:
            if error.code == 404:
                return None

            raise RuntimeError(
                f"Fabric HTTP error: {error.code}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )

    def register_vehicle(self, vehicle_id, public_key, metadata_hash):

        url = f"{self.BASE_URL}/vehicles/register"

        data = {
            "vehicle_id": vehicle_id,
            "public_key": public_key,
            "metadata_hash": metadata_hash
        }

        request = Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:
            with urlopen(request, timeout=10) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                raise RuntimeError(
                    result.get("message", "Vehicle registration failed")
                )

            return result

        except HTTPError as error:
            detail = error.read().decode("utf-8")

            raise RuntimeError(
                f"Fabric registration HTTP error: {detail}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )
    def update_vehicle_status(self, vehicle_id, status):

        url = f"{self.BASE_URL}/vehicles/{vehicle_id}/status"

        data = {
            "status": status
        }

        request = Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers={
                "Content-Type": "application/json"
            },
            method="PATCH"
        )

        try:
            with urlopen(request, timeout=10) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                raise RuntimeError(
                    result.get("message", "Vehicle status update failed")
                )

            return result

        except HTTPError as error:
            detail = error.read().decode("utf-8")

            raise RuntimeError(
                f"Fabric status update HTTP error: {detail}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )
    # =====================================
    # 記錄安全事件到 Fabric
    # =====================================

    def record_security_event(
        self,
        event_id,
        vehicle_id,
        event_type,
        message_hash
    ):

        url = f"{self.BASE_URL}/security-events"

        data = {
            "event_id": event_id,
            "vehicle_id": vehicle_id,
            "event_type": event_type,
            "message_hash": message_hash
        }

        request = Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:
            with urlopen(request, timeout=10) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                raise RuntimeError(
                    result.get("message", "Security event recording failed")
                )

            return result

        except HTTPError as error:
            detail = error.read().decode("utf-8")

            raise RuntimeError(
                f"Fabric security event HTTP error: {detail}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )

    # =====================================
    # 查詢 Fabric 安全事件
    # =====================================

    def get_security_events(self, vehicle_id):

        url = (
            f"{self.BASE_URL}/vehicles/"
            f"{vehicle_id}/security-events"
        )

        try:
            with urlopen(url, timeout=10) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("success"):
                raise RuntimeError(
                    result.get("message", "Security event query failed")
                )

            return result.get("events", [])

        except HTTPError as error:
            detail = error.read().decode("utf-8")

            raise RuntimeError(
                f"Fabric security event query HTTP error: {detail}"
            )

        except URLError as error:
            raise RuntimeError(
                f"Cannot connect to Fabric Gateway: {error}"
            )