#!/usr/bin/env python3
"""
Tests for Password Manager

"""

import unittest
import os
import tempfile
from password_manager import (
    Crypto, PasswordGenerator, PasswordEntry, PasswordManager
)


class TestCrypto(unittest.TestCase):
    def test_encrypt_decrypt(self):
        original = "Top secret documents"
        password = "test_password_123"
        encrypted = Crypto.encrypt(original, password)

        self.assertIn('salt', encrypted)
        self.assertIn('iv', encrypted)
        self.assertIn('data', encrypted)

        decrypted = Crypto.decrypt(encrypted, password)

        self.assertEqual(original, decrypted)
    
    def test_wrong_password(self):
        original = "Top secret documents"
        password = "correct_password"
        wrong_password = "wrong_password"
        
        encrypted = Crypto.encrypt(original, password)

        with self.assertRaises(ValueError):
            Crypto.decrypt(encrypted, wrong_password)
    
    def test_derive_key_consistency(self):
        password = "test123"
        salt = b'same_salt_16byte'
        
        key1 = Crypto.derive_key(password, salt)
        key2 = Crypto.derive_key(password, salt)

        self.assertEqual(key1, key2)

        key3 = Crypto.derive_key(password, b'diff_salt_16byte')
        self.assertNotEqual(key1, key3)


class TestPasswordGenerator(unittest.TestCase):
    def test_generate_length(self):
        for length in [8, 12, 16, 24, 32]:
            password = PasswordGenerator.generate(length=length)
            self.assertEqual(len(password), length)
    
    def test_generate_contains_required_chars(self):
        password = PasswordGenerator.generate(
            length=100, 
            use_symbols=True, 
            use_numbers=True
        )
        
        has_letter = any(c.isalpha() for c in password)
        has_digit = any(c.isdigit() for c in password)
        
        self.assertTrue(has_letter)
        self.assertTrue(has_digit)
    
    def test_password_strength_weak(self):
        weak = "123"
        result = PasswordGenerator.check_strength(weak)
        
        self.assertLess(result['score'], 3)
        self.assertGreater(len(result['feedback']), 0)
    
    def test_password_strength_strong(self):
        strong = "Xk9#mP2$L@4n"
        result = PasswordGenerator.check_strength(strong)
        
        self.assertGreater(result['score'], 4)
        self.assertIn('strong', result['strength'].lower())
    
    def test_randomness(self):
        passwords = [PasswordGenerator.generate(16) for _ in range(10)]

        unique_passwords = set(passwords)
        self.assertEqual(len(unique_passwords), 10)


class TestPasswordEntry(unittest.TestCase):
    def test_create_entry(self):
        entry = PasswordEntry(
            title="Test",
            username="user@test.com",
            password="pass123"
        )
        
        self.assertEqual(entry.title, "Test")
        self.assertEqual(entry.username, "user@test.com")
        self.assertEqual(entry.password, "pass123")
        self.assertEqual(entry.category, "general")
    
    def test_to_dict_from_dict(self):
        original = PasswordEntry(
            title="GitHub",
            username="developer",
            password="secret",
            url="https://github.com",
            notes="Work account",
            category="dev"
        )
        data = original.to_dict()
        restored = PasswordEntry.from_dict(data)
        self.assertEqual(restored.title, original.title)
        self.assertEqual(restored.username, original.username)
        self.assertEqual(restored.password, original.password)
        self.assertEqual(restored.url, original.url)
        self.assertEqual(restored.notes, original.notes)
        self.assertEqual(restored.category, original.category)


class TestPasswordManager(unittest.TestCase):
    def setUp(self):
        self.temp_file = tempfile.NamedTemporaryFile(delete=False)
        self.temp_path = self.temp_file.name
        self.temp_file.close()
        
        self.manager = PasswordManager(self.temp_path)
        self.master_password = "test_master_password_123"
    
    def tearDown(self):
        if os.path.exists(self.temp_path):
            os.remove(self.temp_path)
    
    def test_initialize_vault(self):
        self.manager.initialize_vault(self.master_password)
        self.assertTrue(os.path.exists(self.temp_path))
        self.assertEqual(len(self.manager.entries), 0)
    
    def test_add_and_save(self):
        self.manager.initialize_vault(self.master_password)
        entry = PasswordEntry("Test", "user", "pass")
        self.manager.add_entry(entry)
        self.assertEqual(len(self.manager.entries), 1)
        new_manager = PasswordManager(self.temp_path)
        unlocked = new_manager.unlock(self.master_password)

        self.assertTrue(unlocked)
        self.assertEqual(len(new_manager.entries), 1)
        self.assertEqual(new_manager.entries[0].title, "Test")
    
    def test_unlock_wrong_password(self):
        self.manager.initialize_vault(self.master_password)
        
        new_manager = PasswordManager(self.temp_path)
        unlocked = new_manager.unlock("wrong_password")
        self.assertFalse(unlocked)
    
    def test_search(self):
        self.manager.initialize_vault(self.master_password)

        entries = [
            PasswordEntry("Gmail", "user@gmail.com", "pass1", category="email"),
            PasswordEntry("GitHub", "user", "pass2", category="dev"),
            PasswordEntry("GitLab", "user", "pass3", category="dev"),
        ]
        
        for entry in entries:
            self.manager.add_entry(entry)
        results = self.manager.search("dev")
        self.assertEqual(len(results), 2)

        results = self.manager.search("git")
        self.assertEqual(len(results), 2)

        results = self.manager.search("gmail")
        self.assertEqual(len(results), 1)
    
    def test_delete_entry(self):
        self.manager.initialize_vault(self.master_password)
        
        entry = PasswordEntry("ToDelete", "user", "pass")
        self.manager.add_entry(entry)

        deleted = self.manager.delete_entry("ToDelete")
        self.assertTrue(deleted)
        self.assertEqual(len(self.manager.entries), 0)

        deleted = self.manager.delete_entry("NotExists")
        self.assertFalse(deleted)
    
    def test_get_categories(self):
        self.manager.initialize_vault(self.master_password)
        
        entries = [
            PasswordEntry("E1", "u", "p", category="email"),
            PasswordEntry("E2", "u", "p", category="dev"),
            PasswordEntry("E3", "u", "p", category="email"),
            PasswordEntry("E4", "u", "p", category="social"),
        ]
        
        for entry in entries:
            self.manager.add_entry(entry)
        
        categories = self.manager.get_categories()
        
        self.assertEqual(len(categories), 3)
        self.assertIn("email", categories)
        self.assertIn("dev", categories)
        self.assertIn("social", categories)


class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.temp_file = tempfile.NamedTemporaryFile(delete=False)
        self.temp_path = self.temp_file.name
        self.temp_file.close()
    
    def tearDown(self):
        if os.path.exists(self.temp_path):
            os.remove(self.temp_path)
    
    def test_full_workflow(self):
        master_password = "super_secret_123"
        manager1 = PasswordManager(self.temp_path)
        manager1.initialize_vault(master_password)

        for i in range(5):
            entry = PasswordEntry(
                title=f"Service{i}",
                username=f"user{i}",
                password=PasswordGenerator.generate(16)
            )
            manager1.add_entry(entry)

        manager2 = PasswordManager(self.temp_path)
        unlocked = manager2.unlock(master_password)
        
        self.assertTrue(unlocked)
        self.assertEqual(len(manager2.entries), 5)

        results = manager2.search("Service3")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].username, "user3")

        manager2.delete_entry("Service3")
        self.assertEqual(len(manager2.entries), 4)

        manager3 = PasswordManager(self.temp_path)
        manager3.unlock(master_password)
        self.assertEqual(len(manager3.entries), 4)


def run_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(TestCrypto))
    suite.addTests(loader.loadTestsFromTestCase(TestPasswordGenerator))
    suite.addTests(loader.loadTestsFromTestCase(TestPasswordEntry))
    suite.addTests(loader.loadTestsFromTestCase(TestPasswordManager))
    suite.addTests(loader.loadTestsFromTestCase(TestIntegration))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "="*70)
    print(f"Tests completed: {result.testsRun}")
    print(f"Successfully: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Errors: {len(result.failures)}")
    print(f"Critical errors: {len(result.errors)}")
    print("="*70)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    exit(0 if success else 1)
