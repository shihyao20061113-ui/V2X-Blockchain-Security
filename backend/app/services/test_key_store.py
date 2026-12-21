from app.services.key_store import (
    encrypt_private_key,
    decrypt_private_key
)


def test_encrypt_and_decrypt():
    # 模擬一組測試私鑰
    original_key = "THIS_IS_A_TEST_PRIVATE_KEY_123456"

    # 加密
    encrypted_key = encrypt_private_key(original_key)

    # 解密
    decrypted_key = decrypt_private_key(encrypted_key)

    # 確認加密後的內容與原文不同
    assert encrypted_key != original_key

    # 確認解密後與原文相同
    assert decrypted_key == original_key

    print("SUCCESS: Encryption and decryption passed!")

