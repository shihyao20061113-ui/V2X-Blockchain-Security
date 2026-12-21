import os
from cryptography.fernet import Fernet, InvalidToken


def get_cipher():
    """取得主加密金鑰，建立 Fernet 加密工具。"""
    master_key = os.getenv("V2X_MASTER_KEY")

    if not master_key:
        raise RuntimeError(
            "V2X_MASTER_KEY environment variable is not set."
        )

    return Fernet(master_key.encode("utf-8"))


def encrypt_private_key(private_key):
    """加密私鑰，回傳可保存的文字。"""
    cipher = get_cipher()

    encrypted = cipher.encrypt(
        private_key.encode("utf-8")
    )

    return encrypted.decode("utf-8")


def decrypt_private_key(encrypted_private_key):
    """解密私鑰，還原原始內容。"""
    cipher = get_cipher()

    try:
        decrypted = cipher.decrypt(
            encrypted_private_key.encode("utf-8")
        )
        return decrypted.decode("utf-8")

    except InvalidToken:
        raise ValueError(
            "Cannot decrypt private key. Check the master key."
        )
