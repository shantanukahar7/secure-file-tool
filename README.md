# SecureFile - simple file encryption tool

Encrypts and decrypts files with a password so member data can be stored or shared safely.

## How it works
- Password + random 16-byte salt -> PBKDF2-HMAC-SHA256 (600,000 iterations) -> key
- File encrypted with Fernet (AES + HMAC) from the `cryptography` library
- Wrong passwords and tampered files are detected and refused

## Setup
```
pip install -r requirements.txt
python secure_file.py
```

## Usage
1. Choose [1] to encrypt or [2] to decrypt, then type the file name.
2. Enter the password (hidden). When encrypting you type it twice (minimum 10 characters).
3. Encrypted files are saved as `<name>.enc`; decrypted files as `decrypted_<name>`.

**Warning:** there is no password recovery. If you lose the password, the file cannot be decrypted.

`member_statement.csv` contains fictional sample data for testing.
