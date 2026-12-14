
import os

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


SOURCE_FILE = "secrets_prod.txt"
VAULT_FILE = "vault.secrets_prod"
RESTORED_FILE = "secrets_restored.txt"


def encrypt_file():

    if os.path.exists(VAULT_FILE):
        print("Vault already exists!")
        return

    if not os.path.exists(SOURCE_FILE):
        print("Source file not found!")
        return

    password = input("Enter password: ").encode("utf-8")

    if not password:
        print("Password cannot be empty!")
        return

    salt = os.urandom(16)

    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=64 * 1024
    )

    key = kdf.derive(password)

    aes = AESGCM(key)
    nonce = os.urandom(12)

    with open(SOURCE_FILE, "rb") as file:
        data = file.read()

    ciphertext = aes.encrypt(nonce, data, None)

    try:
        with open(VAULT_FILE, "xb") as file:
            file.write(salt + nonce + ciphertext)

        print("Encryption successful!")

    except OSError as error:
        print("Could not create vault:", error)
        return

    # מחיקת המקור רק לאחר יצירת הכספת
    try:
        os.remove(SOURCE_FILE)
        print("Original file deleted!")

    except OSError as error:
        print("Could not delete original file:", error)


def decrypt_file():

    if not os.path.exists(VAULT_FILE):
        print("Vault file not found!")
        return

    if os.path.exists(RESTORED_FILE):
        print("Restored file already exists!")
        return

    with open(VAULT_FILE, "rb") as file:
        encrypted_data = file.read()

    if len(encrypted_data) < 44:
        print("Invalid vault file!")
        return

    salt = encrypted_data[:16]
    nonce = encrypted_data[16:28]
    ciphertext = encrypted_data[28:]

    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=64 * 1024
    )

    password = input("Enter password: ").encode("utf-8")

    key = kdf.derive(password)
    aes = AESGCM(key)

    try:
        plaintext = aes.decrypt(nonce, ciphertext, None)

        with open(RESTORED_FILE, "xb") as file:
            file.write(plaintext)

        print("Decryption successful!")

    except InvalidTag:
        print("Wrong password or file was modified!")

    except OSError as error:
        print("Could not save restored file:", error)


print("1. Encrypt file")
print("2. Decrypt file")

choice = input("Choose an option: ")

if choice == "1":
    encrypt_file()

elif choice == "2":
    decrypt_file()

else:
    print("Invalid choice")
