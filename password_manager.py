#!/usr/bin/env python3
"""
Secure Password Manager
"""

import os
import sys
import json
import hashlib
import secrets
import string
import base64
from getpass import getpass
from datetime import datetime
from pathlib import Path


class Crypto:
    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, dklen=32)

    @staticmethod
    def encrypt(data: str, password: str) -> dict:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.backends import default_backend
            data_with_marker = "__VALID__" + data
            salt = os.urandom(16)
            key = Crypto.derive_key(password, salt)
            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
            encryptor = cipher.encryptor()
            data_bytes = data_with_marker.encode('utf-8')
            padding_length = 16 - (len(data_bytes) % 16)
            padded_data = data_bytes + bytes([padding_length] * padding_length)

            encrypted = encryptor.update(padded_data) + encryptor.finalize()

            return {
                'salt': base64.b64encode(salt).decode('utf-8'),
                'iv': base64.b64encode(iv).decode('utf-8'),
                'data': base64.b64encode(encrypted).decode('utf-8')
            }
        except ImportError:
            print("⚠️  Missing package 'cryptography'")
            sys.exit(1)

    @staticmethod
    def decrypt(encrypted_dict: dict, password: str) -> str:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend

        try:
            salt = base64.b64decode(encrypted_dict['salt'])
            iv = base64.b64decode(encrypted_dict['iv'])
            encrypted_data = base64.b64decode(encrypted_dict['data'])
            key = Crypto.derive_key(password, salt)

            cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()

            decrypted_padded = decryptor.update(encrypted_data) + decryptor.finalize()
            padding_length = decrypted_padded[-1]
            decrypted = decrypted_padded[:-padding_length]

            result = decrypted.decode('utf-8')

            if not result.startswith("__VALID__"):
                raise ValueError("Wrong password")
            return result[9:]

        except (KeyError, ValueError, UnicodeDecodeError, Exception) as e:
            raise ValueError("Incorrect password or corrupted data")


class PasswordGenerator:

    @staticmethod
    def generate(length: int = 16, use_symbols: bool = True, use_numbers: bool = True) -> str:
        chars = string.ascii_letters

        if use_numbers:
            chars += string.digits
        if use_symbols:
            chars += string.punctuation
        password = ''.join(secrets.choice(chars) for _ in range(length))

        return password

    @staticmethod
    def check_strength(password: str) -> dict:
        score = 0
        feedback = []

        if len(password) >= 8:
            score += 1
        else:
            feedback.append("The password is too short (minimum 8 characters)")

        if len(password) >= 12:
            score += 1

        if any(c.isupper() for c in password):
            score += 1
        else:
            feedback.append("Add capitalized letters")

        if any(c.islower() for c in password):
            score += 1
        else:
            feedback.append("Add lowercase letters")

        if any(c.isdigit() for c in password):
            score += 1
        else:
            feedback.append("Add the digits")

        if any(c in string.punctuation for c in password):
            score += 1
        else:
            feedback.append("Add special characters")

        strength_map = {
            0: "Very weak",
            1: "Weak",
            2: "Weak",
            3: "Middle",
            4: "Good",
            5: "Strong",
            6: "Very strong"
        }

        return {
            'score': score,
            'strength': strength_map[score],
            'feedback': feedback
        }


class PasswordEntry:

    def __init__(self, title: str, username: str, password: str,
                 url: str = "", notes: str = "", category: str = "general"):
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes
        self.category = category
        self.created_at = datetime.now().isoformat()
        self.modified_at = self.created_at

    def to_dict(self) -> dict:
        return {
            'title': self.title,
            'username': self.username,
            'password': self.password,
            'url': self.url,
            'notes': self.notes,
            'category': self.category,
            'created_at': self.created_at,
            'modified_at': self.modified_at
        }

    @classmethod
    def from_dict(cls, data: dict):
        entry = cls(
            data['title'],
            data['username'],
            data['password'],
            data.get('url', ''),
            data.get('notes', ''),
            data.get('category', 'general')
        )
        entry.created_at = data.get('created_at', entry.created_at)
        entry.modified_at = data.get('modified_at', entry.modified_at)
        return entry


class PasswordManager:
    def __init__(self, vault_path: str = None):
        if vault_path is None:
            vault_path = os.path.join(Path.home(), '.password_vault.enc')

        self.vault_path = vault_path
        self.entries = []
        self.master_password = None

    def initialize_vault(self, master_password: str):
        self.master_password = master_password
        self.entries = []
        self.save()
        print(f"✅ The repository has been created: {self.vault_path}")

    def unlock(self, master_password: str) -> bool:
        if not os.path.exists(self.vault_path):
            return False

        try:
            with open(self.vault_path, 'r') as f:
                encrypted_data = json.load(f)

            decrypted_json = Crypto.decrypt(encrypted_data, master_password)
            data = json.loads(decrypted_json)

            self.entries = [PasswordEntry.from_dict(e) for e in data.get('entries', [])]
            self.master_password = master_password
            return True
        except Exception as e:
            return False

    def save(self):
        data = {
            'version': '1.0',
            'entries': [e.to_dict() for e in self.entries]
        }

        json_data = json.dumps(data, ensure_ascii=False, indent=2)
        encrypted_data = Crypto.encrypt(json_data, self.master_password)

        with open(self.vault_path, 'w') as f:
            json.dump(encrypted_data, f)

    def add_entry(self, entry: PasswordEntry):
        self.entries.append(entry)
        self.save()

    def search(self, query: str) -> list:
        query = query.lower()
        results = []

        for entry in self.entries:
            if (query in entry.title.lower() or
                    query in entry.username.lower() or
                    query in entry.category.lower() or
                    query in entry.url.lower()):
                results.append(entry)

        return results

    def delete_entry(self, title: str) -> bool:
        for i, entry in enumerate(self.entries):
            if entry.title.lower() == title.lower():
                del self.entries[i]
                self.save()
                return True
        return False

    def get_categories(self) -> list:
        categories = set(e.category for e in self.entries)
        return sorted(list(categories))


def clear_screen():
    os.system('clear' if os.name != 'nt' else 'cls')


def print_header():
    print("\n" + "=" * 60)
    print("🔐  PASSWORD MANAGER")
    print("=" * 60 + "\n")


def show_menu():
    print("\n" + "-" * 60)
    print("1. Add a password")
    print("2. View all passwords")
    print("3. Find your password")
    print("4. Remove password")
    print("5. Generate a password")
    print("6. Categories")
    print("7. Check password strength")
    print("0. Exit")
    print("-" * 60)


class CLI:
    def __init__(self):
        self.manager = PasswordManager()
        self.running = True

    def authenticate(self):
        clear_screen()
        print_header()

        if os.path.exists(self.manager.vault_path):
            print("An existing repository has been found.")
            master_password = getpass("Enter your master password: ")

            if self.manager.unlock(master_password):
                print(f"✅ Unlocked! Entries: {len(self.manager.entries)}")
                return True
            else:
                print("❌ Incorrect password!")
                return False
        else:
            print("No repository found. Creating a new one...")
            master_password = getpass("Create a master password: ")
            confirm = getpass("Confirm your master password: ")

            if master_password != confirm:
                print("❌ The passwords don't match!")
                return False

            if len(master_password) < 8:
                print("❌ The master password must be at least 8 characters long!")
                return False

            self.manager.initialize_vault(master_password)
            return True

    def add_password(self):
        print("\n--- Add a password ---")
        title = input("Title (example, Gmail): ").strip()
        if not title:
            print("❌ A title is required!")
            return

        username = input("Login/Email: ").strip()

        choice = input("Generate a password automatically? (y/n): ").lower()
        if choice == 'y':
            length = input("Password length (default: 16): ").strip()
            length = int(length) if length.isdigit() else 16
            password = PasswordGenerator.generate(length)
            print(f"Generated password: {password}")
        else:
            password = getpass("Password: ")

        url = input("URL (optionally): ").strip()
        notes = input("Notes (optionally): ").strip()
        category = input("Category (by default 'general'): ").strip() or "general"

        entry = PasswordEntry(title, username, password, url, notes, category)
        self.manager.add_entry(entry)

        print("✅ Password added!")

    def view_all(self):
        if not self.manager.entries:
            print("\n📭 The cache is empty!")
            return

        print(f"\n--- All passwords ({len(self.manager.entries)}) ---\n")

        for i, entry in enumerate(self.manager.entries, 1):
            print(f"{i}. {entry.title}")
            print(f"   Login: {entry.username}")
            print(f"   Password: {'*' * len(entry.password)}")
            if entry.url:
                print(f"   URL: {entry.url}")
            print(f"   Category: {entry.category}")
            print(f"   Created: {entry.created_at[:10]}")

            show = input("   Show password? (y/n): ").lower()
            if show == 'y':
                print(f"   Password: {entry.password}")
            print()

    def search_password(self):
        query = input("\nSearch (title/username/category): ").strip()
        results = self.manager.search(query)

        if not results:
            print("❌ Nothing found!")
            return

        print(f"\n--- Found {len(results)} results ---\n")
        for entry in results:
            print(f"📌 {entry.title}")
            print(f"   Login: {entry.username}")
            print(f"   Category: {entry.category}")
            show = input("   Show password? (y/n): ").lower()
            if show == 'y':
                print(f"   Password: {entry.password}")
            print()

    def delete_password(self):
        title = input("\nTitle of the record to be deleted: ").strip()

        if self.manager.delete_entry(title):
            print("✅ Password deleted!")
        else:
            print("❌ No record found!")

    def generate_password_menu(self):
        print("\n--- Password Generator ---")

        length = input("Length (default 16): ").strip()
        length = int(length) if length.isdigit() else 16

        symbols = input("Use symbols? (y/n): ").lower() == 'y'

        password = PasswordGenerator.generate(length, symbols)
        print(f"\n🔑 Generated password: {password}")

        strength = PasswordGenerator.check_strength(password)
        print(f"💪 Strength: {strength['strength']}")

    def show_categories(self):
        categories = self.manager.get_categories()
        if not categories:
            print("\n📭 No categories!")
            return

        print(f"\n--- Categories ({len(categories)}) ---")
        for cat in categories:
            count = sum(1 for e in self.manager.entries if e.category == cat)
            print(f"  • {cat}: {count} records")

    def check_strength_menu(self):
        password = getpass("\nEnter your password to verify: ")

        strength = PasswordGenerator.check_strength(password)
        print(f"\n💪 Password strength: {strength['strength']} ({strength['score']}/6)")

        if strength['feedback']:
            print("\n📋 Recommendations:")
            for tip in strength['feedback']:
                print(f"  • {tip}")

    def run(self):
        if not self.authenticate():
            input("\nPress Enter to exit...")
            return

        while self.running:
            show_menu()
            choice = input("\nSelect an option: ").strip()

            if choice == '1':
                self.add_password()
            elif choice == '2':
                self.view_all()
            elif choice == '3':
                self.search_password()
            elif choice == '4':
                self.delete_password()
            elif choice == '5':
                self.generate_password_menu()
            elif choice == '6':
                self.show_categories()
            elif choice == '7':
                self.check_strength_menu()
            elif choice == '0':
                print("\n👋 See you later!")
                self.running = False
            else:
                print("❌ Incorrect option!")

            if self.running and choice != '0':
                input("\nPress Enter to continue...")


if __name__ == "__main__":
    try:
        cli = CLI()
        cli.run()
    except KeyboardInterrupt:
        print("\n\n👋 The program stopped!")
        sys.exit(0)
