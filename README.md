
main.py




"""Command-line menu for the File Encryption and Decryption Tool."""

from getpass import getpass

from encryption import encrypt_file, decrypt_file


def run():
    print("=" * 44)
    print("       FILE ENCRYPTION AND DECRYPTION TOOL")
    print("=" * 44)

    while True:
        print("\n1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")

        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            file_path = input(
                "Enter the file path: "
            ).strip().strip('"')

            password = getpass(
                "Create password (input hidden): "
            )
            confirmation = getpass(
                "Confirm password: "
            )

            if not password:
                print("Error: Password cannot be empty.")
                continue

            if password != confirmation:
                print("Error: Passwords do not match.")
                continue

            try:
                result = encrypt_file(file_path, password)
                print(
                    f"Success: Encrypted file saved as: {result}"
                )

            except (OSError, ValueError) as error:
                print(f"Error: {error}")

        elif choice == "2":
            file_path = input(
                "Enter the encrypted file path: "
            ).strip().strip('"')

            password = getpass(
                "Enter password (input hidden): "
            )

            try:
                result = decrypt_file(file_path, password)
                print(
                    f"Success: Decrypted file saved as: {result}"
                )

            except (OSError, ValueError) as error:
                print(f"Error: {error}")

        elif choice == "3":
            print("Exiting. Thank you for using the tool.")
            break

        else:
            print("Please enter 1, 2, or 3.")


if __name__ == "__main__":
    run()




encryption.py





"""Password-based file encryption using AES-256-GCM."""

import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b"FET1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
PBKDF2_ITERATIONS = 600_000


def _derive_key(password: str, salt: bytes) -> bytes:
    """Generate a 256-bit key from the password and salt."""

    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )

    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path, password: str, output_path=None) -> Path:
    """Encrypt a file and return the encrypted output path."""

    source = Path(input_path)

    if not source.is_file():
        raise FileNotFoundError(
            f"Input file not found: {source}"
        )

    if not password:
        raise ValueError("Password cannot be empty.")

    destination = (
        Path(output_path)
        if output_path
        else Path(str(source) + ".encrypted")
    )

    if source.resolve() == destination.resolve():
        raise ValueError(
            "Input and output paths must be different."
        )

    if destination.exists():
        raise FileExistsError(
            f"Output already exists: {destination}"
        )

    # Generate a fresh random salt and nonce.
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # Generate the AES-256 encryption key.
    key = _derive_key(password, salt)

    # Encrypt the original file.
    plaintext = source.read_bytes()

    ciphertext = AESGCM(key).encrypt(
        nonce,
        plaintext,
        MAGIC
    )

    # Store the header, salt, nonce and ciphertext.
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with destination.open("xb") as output:
        output.write(
            MAGIC + salt + nonce + ciphertext
        )

    return destination


def decrypt_file(input_path, password: str, output_path=None) -> Path:
    """Decrypt an encrypted file and return the restored file path."""

    source = Path(input_path)

    if not source.is_file():
        raise FileNotFoundError(
            f"Encrypted file not found: {source}"
        )

    if not password:
        raise ValueError("Password cannot be empty.")

    data = source.read_bytes()

    header_size = (
        len(MAGIC) + SALT_SIZE + NONCE_SIZE
    )

    if (
        len(data) < header_size + 16
        or data[:len(MAGIC)] != MAGIC
    ):
        raise ValueError(
            "Invalid or unsupported encrypted file format."
        )

    offset = len(MAGIC)

    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = data[offset:offset + NONCE_SIZE]

    ciphertext = data[header_size:]

    # Recreate the same encryption key.
    key = _derive_key(password, salt)

    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            MAGIC
        )

    except InvalidTag as error:
        raise ValueError(
            "Incorrect password or encrypted file "
            "has been modified."
        ) from error

    # Determine the output filename.
    if output_path is not None:
        destination = Path(output_path)

    elif source.name.endswith(".encrypted"):
        destination = source.with_name(
            source.name[:-len(".encrypted")]
        )

    else:
        destination = source.with_name(
            source.name + ".decrypted"
        )

    if source.resolve() == destination.resolve():
        raise ValueError(
            "Input and output paths must be different."
        )

    if destination.exists():
        raise FileExistsError(
            f"Output already exists: {destination}"
        )

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with destination.open("xb") as output:
        output.write(plaintext)

    return destination





requirements.txt


cryptography>=42.0.0




README.md





# File Encryption and Decryption Tool

## 1. Project Overview

This Python command-line application encrypts files with
AES-256-GCM and decrypts files when the correct password
is supplied.

It is an educational project demonstrating
password-based file protection.

The original input file is not changed.

Encryption creates a new file with `.encrypted`
appended to its name.

Decryption creates a restored file using the
original name when the encrypted file ends
in `.encrypted`.

## 2. Features

- Three-option menu: encrypt, decrypt, or exit.
- Password entry is hidden while typing.
- Password is confirmed before encryption.
- Empty passwords and mismatched confirmation are rejected.
- Wrong passwords and modified encrypted files are rejected.
- Existing output files are not overwritten.
- The original file is preserved.
- Automated tests verify successful recovery and failure cases.

## 3. Algorithm and Key Generation

The tool uses AES-256-GCM (Galois/Counter Mode).

AES is a symmetric encryption algorithm:
the same secret key is used to encrypt and decrypt.

GCM also provides authentication, so a wrong password
or a modified encrypted file fails verification
instead of silently producing corrupted plaintext.

A new random 16-byte salt and 12-byte nonce are
generated for every encryption.

PBKDF2-HMAC-SHA256 derives a 32-byte (256-bit)
AES key from the user's password and salt,
using 600,000 iterations.

The salt and nonce are stored in the encrypted file;
they are not secret.

The password-derived key is not stored.

Encrypted file layout:

FET1 | 16-byte salt | 12-byte nonce |
AES-GCM ciphertext and authentication tag

## 4. Project Files

- main.py - interactive menu and user input.
- encryption.py - key derivation, encryption,
  and decryption functions.
- test_encryption.py - automated tests.
- requirements.txt - Python dependency list.
- sample_session.txt - example terminal session.

## 5. Installation

Use Python 3.9 or later.

Open a terminal in this project folder and run:

python -m pip install -r requirements.txt

## 6. Run the Application

python main.py

Choose option 1 to encrypt a file,
option 2 to decrypt a `.encrypted` file,
or option 3 to exit.

Enter the file path when prompted.

## 7. Run the Tests

python -m unittest -v

The tests create temporary files, encrypt and decrypt
a sample, and compare the restored bytes with
the original.

They also check wrong passwords, tampering,
empty passwords, and output collision handling.

## 8. Example

If notes.txt is encrypted, the output is
notes.txt.encrypted.

Decrypting that output with the same password
creates notes.txt again, provided that notes.txt
does not already exist.

## 9. Limitations and Safe Use

- This implementation reads the complete file
  into memory, so very large files may require
  substantial RAM.
- If the password is lost, the encrypted file
  cannot be recovered by this tool.
- Use a long, unique password and keep a separate
  secure backup.
- Test on copies of important files.
- Do not delete originals until you have verified
  the decrypted output.
- This is a learning project, not a substitute
  for a professionally audited enterprise
  file-encryption product.






test_encryption.py






"""Automated tests for encryption.py.

Run using: python -m unittest -v
"""

import tempfile
import unittest
from pathlib import Path

from encryption import encrypt_file, decrypt_file


class FileEncryptionTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.folder = Path(self.temp_dir.name)

        self.original = self.folder / "sample.txt"

        self.original_bytes = (
            b"Confidential test file.\n"
            b"Second line.\n"
        )

        self.original.write_bytes(self.original_bytes)

        self.password = "Test-Password-2026!"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_encrypt_decrypt_round_trip(self):

        encrypted = encrypt_file(
            self.original,
            self.password
        )

        self.assertTrue(encrypted.exists())

        # Original file must remain unchanged.
        self.assertEqual(
            self.original.read_bytes(),
            self.original_bytes
        )

        restored = decrypt_file(
            encrypted,
            self.password,
            self.folder / "restored.txt"
        )

        self.assertEqual(
            restored.read_bytes(),
            self.original_bytes
        )

    def test_wrong_password_is_rejected(self):

        encrypted = encrypt_file(
            self.original,
            self.password
        )

        with self.assertRaises(ValueError):
            decrypt_file(
                encrypted,
                "Wrong-Password"
            )

    def test_tampered_file_is_rejected(self):

        encrypted = encrypt_file(
            self.original,
            self.password
        )

        damaged = self.folder / "damaged.encrypted"

        data = bytearray(encrypted.read_bytes())

        data[-1] ^= 1

        damaged.write_bytes(data)

        with self.assertRaises(ValueError):
            decrypt_file(
                damaged,
                self.password
            )

    def test_empty_password_is_rejected(self):

        with self.assertRaises(ValueError):
            encrypt_file(
                self.original,
                ""
            )

    def test_existing_output_is_not_overwritten(self):

        encrypt_file(
            self.original,
            self.password
        )

        with self.assertRaises(FileExistsError):
            encrypt_file(
                self.original,
                self.password
            )


if __name__ == "__main__":
    unittest.main()





sample_session.txt



$ python main.py

============================================
       FILE ENCRYPTION AND DECRYPTION TOOL
============================================

1. Encrypt a file
2. Decrypt a file
3. Exit

Choose an option (1-3): 1

Enter the file path: sample.txt

Create password (input hidden): ********
Confirm password: ********

Success: Encrypted file saved as:
sample.txt.encrypted


1. Encrypt a file
2. Decrypt a file
3. Exit

Choose an option (1-3): 2

Enter the encrypted file path:
sample.txt.encrypted

Enter password (input hidden): ********

Success: Decrypted file saved as:
sample.txt


1. Encrypt a file
2. Decrypt a file
3. Exit

Choose an option (1-3): 3

Exiting. Thank you for using the tool.


Note:
The stars represent hidden password input.
This is an illustrative sample session.
Actual file paths and terminal prompts
depend on the computer.





