import json
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)

from cryptography.hazmat.primitives import serialization


# =====================================
# 1. 產生車輛公鑰與私鑰
# =====================================

def generate_key_pair():

    # 隨機產生私鑰
    private_key = Ed25519PrivateKey.generate()

    # 從私鑰取得對應公鑰
    public_key = private_key.public_key()

    # 將私鑰轉換成 bytes
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )

    # 將公鑰轉換成 bytes
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # 轉換成 Base64，方便儲存及傳輸
    private_b64 = base64.b64encode(
        private_bytes
    ).decode("utf-8")

    public_b64 = base64.b64encode(
        public_bytes
    ).decode("utf-8")

    return private_b64, public_b64


# =====================================
# 2. 將訊息轉換成固定格式
# =====================================

def canonical_message(message):

    # 不將 signature 本身納入簽章內容
    payload = {
        key: value
        for key, value in message.items()
        if key != "signature"
    }

    # 固定 JSON 排列方式，避免格式不同造成驗證失敗
    message_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    return message_bytes


# =====================================
# 3. 使用私鑰簽署 V2X 訊息
# =====================================

def sign_message(private_key_b64, message):

    private_bytes = base64.b64decode(
        private_key_b64,
        validate=True
    )

    private_key = Ed25519PrivateKey.from_private_bytes(
        private_bytes
    )

    # 將訊息轉換成 bytes
    message_bytes = canonical_message(message)

    # 使用私鑰進行數位簽章
    signature = private_key.sign(message_bytes)

    # 將簽章轉換成 Base64
    return base64.b64encode(signature).decode("utf-8")


# =====================================
# 4. 使用公鑰驗證訊息簽章
# =====================================

def verify_signature(public_key_b64, message, signature_b64):

    try:

        public_bytes = base64.b64decode(
            public_key_b64,
            validate=True
        )

        signature = base64.b64decode(
            signature_b64,
            validate=True
        )

        public_key = Ed25519PublicKey.from_public_bytes(
            public_bytes
        )

        message_bytes = canonical_message(message)

        # 如果訊息遭到竄改，這裡就會驗證失敗
        public_key.verify(
            signature,
            message_bytes
        )

        return True

    except Exception:
        return False


# =====================================
# 5. 測試數位簽章功能
# =====================================

if __name__ == "__main__":

    print("===== V2X Digital Signature Test =====")

    # 產生車輛金鑰
    private_key, public_key = generate_key_pair()

    print("[1] Key pair generated successfully")

    # 模擬車輛傳送的 V2X 訊息
    message = {
        "vehicle_id": "CAR_001",
        "message_type": "BSM",
        "latitude": 25.0330,
        "longitude": 121.5654,
        "speed": 40.0,
        "sequence": 1
    }

    # 使用私鑰簽署訊息
    signature = sign_message(
        private_key,
        message
    )

    print("[2] Message signed successfully")

    # 使用公鑰驗證
    result = verify_signature(
        public_key,
        message,
        signature
    )

    print("[3] Original message verification:", result)

    # 模擬攻擊者竄改車速
    tampered_message = message.copy()
    tampered_message["speed"] = 200.0

    tampered_result = verify_signature(
        public_key,
        tampered_message,
        signature
    )

    print("[4] Tampered message verification:", tampered_result)

    print("======================================")
