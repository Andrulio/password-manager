#!/usr/bin/env python3

from password_manager import (
    Crypto, PasswordGenerator, PasswordEntry, PasswordManager
)
import os


def example_1_basic_encryption():
    print("\n=== Example 1: Basic encryption ===")
    secret_message = "This is a secret message!"
    password = "my_secure_password_123"

    encrypted = Crypto.encrypt(secret_message, password)
    print(f"Encrypted: {encrypted['data'][:50]}...")
    
    # Дешифруємо
    decrypted = Crypto.decrypt(encrypted, password)
    print(f"Decrypted: {decrypted}")
    
    assert secret_message == decrypted
    print("✅ The test was successful!")


def example_2_password_generation():
    print("\n=== Example 2: Password Generation ===")

    passwords = {
        "Short (8)": PasswordGenerator.generate(8),
        "Middle (16)": PasswordGenerator.generate(16),
        "Long (32)": PasswordGenerator.generate(32),
        "No characters": PasswordGenerator.generate(16, use_symbols=False),
        "Letters only": PasswordGenerator.generate(16, use_symbols=False, use_numbers=False)
    }
    
    for name, pwd in passwords.items():
        strength = PasswordGenerator.check_strength(pwd)
        print(f"{name:20s}: {pwd:35s} [{strength['strength']}]")


def example_3_password_strength():
    print("\n=== Example 3: Checking password strength ===")
    
    test_passwords = [
        "123",           # Very weak
        "password",      # Weak
        "Password1",     # Middle
        "P@ssw0rd",      # Good
        "MyS3cur3P@ss!", # Strong
    ]
    
    for pwd in test_passwords:
        result = PasswordGenerator.check_strength(pwd)
        print(f"\n Password: {pwd}")
        print(f"  Rating: {result['score']}/6 - {result['strength']}")
        if result['feedback']:
            print(f"  Recommendations:")
            for tip in result['feedback']:
                print(f"    • {tip}")


def example_4_password_entry():
    print("\n=== Example 4: Working with Records ===")

    entry = PasswordEntry(
        title="GitHub",
        username="developer@example.com",
        password=PasswordGenerator.generate(20),
        url="https://github.com",
        notes="Work account - 2FA enabled",
        category="development"
    )
    
    print(f"Record created:")
    print(f"  Title: {entry.title}")
    print(f"  Username: {entry.username}")
    print(f"  Password: {entry.password}")
    print(f"  URL: {entry.url}")
    print(f"  Category: {entry.category}")

    data = entry.to_dict()
    print(f"\nAdded to the dictionary: {list(data.keys())}")

    restored = PasswordEntry.from_dict(data)
    print(f"Retrieved from the dictionary: {restored.title}")


def example_5_full_manager_workflow():
    print("\n=== Example 5: Complete Workflow ===")
    vault_path = "/tmp/example_vault.enc"

    if os.path.exists(vault_path):
        os.remove(vault_path)

    print("\n1. Initializing the repository...")
    manager = PasswordManager(vault_path)
    manager.initialize_vault("master_password_123")

    print("2. Adding records...")
    services = [
        ("Gmail", "user@gmail.com", "email"),
        ("GitHub", "developer", "development"),
        ("Twitter", "@username", "social"),
        ("Netflix", "user@example.com", "entertainment"),
        ("Bank", "12345678", "finance"),
    ]
    
    for title, username, category in services:
        entry = PasswordEntry(
            title=title,
            username=username,
            password=PasswordGenerator.generate(16),
            category=category
        )
        manager.add_entry(entry)
    
    print(f"   Added {len(manager.entries)} records")

    print("\n3. Searching for entries...")
    results = manager.search("git")
    print(f" Found based on your search query 'git': {[r.title for r in results]}")
    
    results = manager.search("email")
    print(f" Found based on your search query 'email': {[r.title for r in results]}")

    print("\n4. Categories...")
    categories = manager.get_categories()
    print(f"   Total categories: {len(categories)}")
    for cat in categories:
        count = sum(1 for e in manager.entries if e.category == cat)
        print(f"   • {cat}: {count} records")

    print("\n5. Deleting a record...")
    deleted = manager.delete_entry("Twitter")
    print(f"   Twitter deleted: {deleted}")
    print(f"   Entries remaining: {len(manager.entries)}")

    print("\n6. Checking integrity...")
    manager2 = PasswordManager(vault_path)
    unlocked = manager2.unlock("master_password_123")
    print(f"   Unlocked: {unlocked}")
    print(f"   Records loaded: {len(manager2.entries)}")

    print("\n7. Incorrect password...")
    manager3 = PasswordManager(vault_path)
    unlocked = manager3.unlock("wrong_password")
    print(f"   Unlocked: {unlocked}")

    os.remove(vault_path)
    print("\n✅ The example was completed successfully!")


def example_6_password_by_strength():
    print("\n=== Example 6: Passwords by complexity level ===")
    
    configs = [
        ("Minimal (8, letters only)", 8, False, False),
        ("Basic (12, letters + digits)", 12, False, True),
        ("Recommended (16, everything)", 16, True, True),
        ("Maximum (32, everything)", 32, True, True),
    ]
    
    for name, length, symbols, numbers in configs:
        pwd = PasswordGenerator.generate(length, symbols, numbers)
        strength = PasswordGenerator.check_strength(pwd)
        print(f"\n{name}")
        print(f"  Password: {pwd}")
        print(f"  Strength: {strength['strength']} ({strength['score']}/6)")


def example_7_batch_operations():
    print("\n=== Example 7: Bulk Operations ===")
    
    vault_path = "/tmp/batch_vault.enc"
    if os.path.exists(vault_path):
        os.remove(vault_path)
    
    manager = PasswordManager(vault_path)
    manager.initialize_vault("test123")

    print("\nData Import...")
    csv_data = [
        "Service,Username,Category",
        "Gmail,user1@gmail.com,email",
        "Yahoo,user2@yahoo.com,email",
        "Outlook,user3@outlook.com,email",
        "Facebook,user4,social",
        "Instagram,user5,social",
    ]
    
    for line in csv_data[1:]:
        parts = line.split(',')
        entry = PasswordEntry(
            title=parts[0],
            username=parts[1],
            password=PasswordGenerator.generate(16),
            category=parts[2]
        )
        manager.add_entry(entry)
    
    print(f"Imported {len(manager.entries)} records")
    
    # Статистика по категоріях
    print("\nStatistics:")
    for category in manager.get_categories():
        entries = [e for e in manager.entries if e.category == category]
        print(f"  {category}: {len(entries)} records")
        for e in entries:
            print(f"    - {e.title} ({e.username})")
    
    os.remove(vault_path)


if __name__ == "__main__":
    print("=" * 70)
    print("EXAMPLES OF HOW TO USE A PASSWORD MANAGER")
    print("=" * 70)
    
    try:
        example_1_basic_encryption()
        example_2_password_generation()
        example_3_password_strength()
        example_4_password_entry()
        example_5_full_manager_workflow()
        example_6_password_by_strength()
        example_7_batch_operations()
        
        print("\n" + "=" * 70)
        print("✅ ALL EXAMPLES HAVE BEEN SUCCESSFULLY COMPLETED!")
        print("=" * 70)
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
