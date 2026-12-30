
from encryption import encrypt_file, decrypt_file
from getpass import getpass


def main():

    print("\n================================")
    print("     FILE ENCRYPTION TOOL")
    print("================================")

    while True:

        print("\n1. Encrypt File")
        print("2. Decrypt File")
        print("3. Exit")

        choice = input("\nEnter your choice: ")

        if choice == "1":

            file_path = input("Enter file path: ")

            password = getpass("Create password: ")
            confirm = getpass("Confirm password: ")

            if password != confirm:
                print("Passwords do not match!")
                continue

            if not password:
                print("Password cannot be empty!")
                continue

            try:
                result = encrypt_file(file_path, password)
                print("\nFile encrypted successfully!")
                print("Encrypted file:", result)

            except Exception as error:
                print("Error:", error)

        elif choice == "2":

            file_path = input("Enter encrypted file path: ")
            password = getpass("Enter password: ")

            try:
                result = decrypt_file(file_path, password)
                print("\nFile decrypted successfully!")
                print("Decrypted file:", result)

            except Exception as error:
                print("Error:", error)

        elif choice == "3":

            print("Thank you for using File Encryption Tool!")
            break

        else:
            print("Invalid choice! Please try again.")


if __name__ == "__main__":
    main()

