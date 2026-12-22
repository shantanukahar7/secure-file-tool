# secure_file.py
# SecureFile - simple file encryption tool
# Encrypts and decrypts files with a password so they can be stored or
# shared safely (e.g. member statements at Northgate Credit Union).
#
# How it works:
#   password + random salt --PBKDF2 (SHA-256)--> 32-byte key
#   key --Fernet (AES-128 + HMAC-SHA256)--> encrypted file
# The salt is saved at the start of the .enc file so we can make the
# same key again when decrypting.

import base64
import os
from getpass import getpass

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000      # OWASP recommendation for PBKDF2-SHA256
MIN_PASSWORD_LENGTH = 10
ENC_EXTENSION = ".enc"


def make_key(password, salt):
    """Turn a password and salt into a key that Fernet can use."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def ask_for_file(must_be_encrypted):
    """Ask for a file name and check it is suitable. Returns None if not."""
    file_name = input("File name: ").strip().strip('"')
    if file_name == "":
        print("Please enter a file name.")
        return None
    if not os.path.isfile(file_name):
        print(f"Can't find '{file_name}'. Check the name and folder.")
        return None
    is_enc = file_name.endswith(ENC_EXTENSION)
    if must_be_encrypted and not is_enc:
        print(f"That file doesn't end in {ENC_EXTENSION}, so it isn't one of ours.")
        return None
    if not must_be_encrypted and is_enc:
        print("That file is already encrypted.")
        return None
    return file_name


def ask_for_new_password():
    """Ask for a password twice and check it is long enough."""
    password = getpass("Choose a password: ")
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
        return None
    if getpass("Type it again: ") != password:
        print("The passwords don't match.")
        return None
    return password


def encrypt_file():
    file_name = ask_for_file(must_be_encrypted=False)
    if file_name is None:
        return
    password = ask_for_new_password()
    if password is None:
        return

    salt = os.urandom(SALT_SIZE)
    key = make_key(password, salt)
    try:
        with open(file_name, "rb") as f:
            data = f.read()
        encrypted = Fernet(key).encrypt(data)
        with open(file_name + ENC_EXTENSION, "wb") as f:
            f.write(salt + encrypted)
    except PermissionError:
        print("Permission denied - is the file open in another program?")
        return
    print(f"Done! Saved as {file_name + ENC_EXTENSION}")
    print("Remember: you can't get the file back without the password.")


def decrypt_file():
    file_name = ask_for_file(must_be_encrypted=True)
    if file_name is None:
        return
    password = getpass("Password: ")

    with open(file_name, "rb") as f:
        contents = f.read()
    salt, encrypted = contents[:SALT_SIZE], contents[SALT_SIZE:]

    try:
        data = Fernet(make_key(password, salt)).decrypt(encrypted)
    except InvalidToken:
        # Fernet checks an HMAC, so this catches a wrong password AND a changed file
        print("Can't decrypt: wrong password, or the file has been changed/damaged.")
        return

    out_name = "decrypted_" + os.path.basename(file_name)[:-len(ENC_EXTENSION)]
    with open(out_name, "wb") as f:
        f.write(data)
    print(f"Done! Saved as {out_name}")


def main():
    print("==== SecureFile - Encrypt / Decrypt ====")
    while True:
        print("\n[1] Encrypt a file   [2] Decrypt a file   [3] Exit")
        choice = input("Option: ").strip()
        if choice == "1":
            encrypt_file()
        elif choice == "2":
            decrypt_file()
        elif choice == "3":
            print("Closing SecureFile.")
            break
        else:
            print("Please choose 1, 2 or 3.")


if __name__ == "__main__":
    main()
