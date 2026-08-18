"""
Automated test suite for PassFort CLI Password Manager.
Tests encryption, vault CRUD, password generation, strength evaluation, and auditing.
"""

import os
import sys
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_engine import encrypt_data, decrypt_data, derive_key, AuthenticationError, generate_recovery_key
from password_utils import generate_password, calculate_entropy, evaluate_strength, audit_vault_passwords
from vault_manager import VaultManager, VaultEntry


class TestCryptoEngine(unittest.TestCase):
    """Tests for AES-256-GCM encryption engine."""

    def test_key_derivation_deterministic(self):
        """Same password + salt → same key."""
        salt = os.urandom(16)
        key1 = derive_key("mysecret", salt)
        key2 = derive_key("mysecret", salt)
        self.assertEqual(key1, key2)
        self.assertEqual(len(key1), 32)  # 256 bits

    def test_key_derivation_different_salts(self):
        """Same password + different salts → different keys."""
        key1 = derive_key("mysecret", os.urandom(16))
        key2 = derive_key("mysecret", os.urandom(16))
        self.assertNotEqual(key1, key2)

    def test_encrypt_decrypt_roundtrip(self):
        """Data survives encrypt → decrypt cycle."""
        data = {"entries": [{"title": "test", "password": "s3cret!"}]}
        encrypted = encrypt_data(data, "MasterPass123!")
        decrypted = decrypt_data(encrypted, "MasterPass123!")
        self.assertEqual(decrypted, data)

    def test_wrong_password_fails(self):
        """Decryption with wrong password raises AuthenticationError."""
        data = {"entries": []}
        encrypted = encrypt_data(data, "CorrectPassword")
        with self.assertRaises(AuthenticationError):
            decrypt_data(encrypted, "WrongPassword")

    def test_tampered_ciphertext_fails(self):
        """Modified ciphertext raises AuthenticationError (integrity check)."""
        data = {"msg": "hello"}
        encrypted = encrypt_data(data, "pass")
        # Tamper with ciphertext
        import base64
        ct = base64.b64decode(encrypted["ciphertext"])
        tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
        encrypted["ciphertext"] = base64.b64encode(tampered).decode()
        with self.assertRaises(AuthenticationError):
            decrypt_data(encrypted, "pass")

    def test_recovery_key_format(self):
        """Recovery key should be a non-empty alphanumeric string."""
        key = generate_recovery_key()
        self.assertTrue(len(key) >= 16)
        self.assertTrue(key.isalnum())

    def test_empty_password_raises(self):
        """Empty master password should raise ValueError."""
        with self.assertRaises(ValueError):
            derive_key("", os.urandom(16))


class TestPasswordUtils(unittest.TestCase):
    """Tests for password generation and analysis."""

    def test_generate_default_length(self):
        pw = generate_password()
        self.assertEqual(len(pw), 16)

    def test_generate_custom_length(self):
        pw = generate_password(length=24)
        self.assertEqual(len(pw), 24)

    def test_generate_has_all_classes(self):
        """Default generation includes all character classes."""
        pw = generate_password(length=20)
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))

    def test_generate_no_symbols(self):
        pw = generate_password(length=20, symbols=False)
        symbols = set("!@#$%^&*()_+-=[]{}|;:,.<>?")
        self.assertFalse(any(c in symbols for c in pw))

    def test_generate_passphrase(self):
        pp = generate_password(passphrase_mode=True, word_count=4)
        parts = pp.split("-")
        self.assertGreaterEqual(len(parts), 4)  # 4 words + number

    def test_exclude_ambiguous(self):
        for _ in range(10):
            pw = generate_password(length=50, exclude_ambiguous=True)
            for c in "O0lI1|":
                self.assertNotIn(c, pw)

    def test_entropy_empty(self):
        self.assertEqual(calculate_entropy(""), 0.0)

    def test_entropy_increases_with_length(self):
        e1 = calculate_entropy("abcdef")
        e2 = calculate_entropy("abcdefghijklmnop")
        self.assertGreater(e2, e1)

    def test_entropy_mixed_is_higher(self):
        """Mixed character classes should yield higher entropy."""
        e_lower = calculate_entropy("abcdefgh")
        e_mixed = calculate_entropy("aBcD1!gh")
        self.assertGreater(e_mixed, e_lower)

    def test_evaluate_very_weak(self):
        result = evaluate_strength("abc")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["label"], "Very Weak")

    def test_evaluate_fortress(self):
        pw = generate_password(length=24, uppercase=True, lowercase=True, digits=True, symbols=True)
        result = evaluate_strength(pw)
        self.assertGreaterEqual(result["score"], 3)

    def test_evaluate_common_pattern_feedback(self):
        result = evaluate_strength("password123")
        feedback_text = " ".join(result["feedback"]).lower()
        self.assertIn("common pattern", feedback_text)

    def test_audit_empty(self):
        report = audit_vault_passwords([])
        self.assertEqual(report["total"], 0)
        self.assertEqual(report["overall_health"], "No Entries")

    def test_audit_detects_weak(self):
        entries = [
            {"title": "Bank", "password": "123", "updated_at": datetime.now().isoformat()},
        ]
        report = audit_vault_passwords(entries)
        self.assertGreater(len(report["weak"]), 0)

    def test_audit_detects_reuse(self):
        entries = [
            {"title": "Site A", "password": "SameP@ss1", "updated_at": datetime.now().isoformat()},
            {"title": "Site B", "password": "SameP@ss1", "updated_at": datetime.now().isoformat()},
        ]
        report = audit_vault_passwords(entries)
        self.assertGreater(len(report["reused"]), 0)

    def test_audit_detects_old(self):
        old_date = (datetime.now() - timedelta(days=120)).isoformat()
        entries = [
            {"title": "Old", "password": "Str0ng!P@ss", "updated_at": old_date},
        ]
        report = audit_vault_passwords(entries)
        self.assertGreater(len(report["old"]), 0)


class TestVaultManager(unittest.TestCase):
    """Tests for vault CRUD operations."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="passfort_test_")
        self.vault_path = os.path.join(self.test_dir, "test_vault.enc")
        self.vm = VaultManager(vault_path=self.vault_path)
        self.master_pw = "TestMaster#2024!"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _create_and_unlock(self):
        self.vm.create_vault(self.master_pw)

    def test_create_vault(self):
        key = self.vm.create_vault(self.master_pw)
        self.assertTrue(self.vm.vault_exists())
        self.assertTrue(len(key) >= 16)
        self.assertTrue(self.vm.is_unlocked)

    def test_duplicate_create_raises(self):
        self.vm.create_vault(self.master_pw)
        vm2 = VaultManager(vault_path=self.vault_path)
        with self.assertRaises(FileExistsError):
            vm2.create_vault(self.master_pw)

    def test_unlock_success(self):
        self._create_and_unlock()
        self.vm.lock()
        self.assertFalse(self.vm.is_unlocked)
        self.vm.unlock(self.master_pw)
        self.assertTrue(self.vm.is_unlocked)

    def test_unlock_wrong_password(self):
        self._create_and_unlock()
        self.vm.lock()
        with self.assertRaises(AuthenticationError):
            self.vm.unlock("WrongPassword")

    def test_add_and_get(self):
        self._create_and_unlock()
        entry = self.vm.add_entry("GitHub", "user@mail.com", "gh_s3cret!")
        self.assertEqual(entry.title, "GitHub")

        retrieved = self.vm.get_entry("GitHub")
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.username, "user@mail.com")
        self.assertEqual(retrieved.password, "gh_s3cret!")

    def test_get_by_id(self):
        self._create_and_unlock()
        entry = self.vm.add_entry("Netlify", "admin", "n3tl!fy")
        retrieved = self.vm.get_entry(entry.id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.title, "Netlify")

    def test_get_case_insensitive(self):
        self._create_and_unlock()
        self.vm.add_entry("Slack", "me", "pw")
        self.assertIsNotNone(self.vm.get_entry("slack"))
        self.assertIsNotNone(self.vm.get_entry("SLACK"))

    def test_get_nonexistent(self):
        self._create_and_unlock()
        self.assertIsNone(self.vm.get_entry("nonexistent"))

    def test_list_all(self):
        self._create_and_unlock()
        self.vm.add_entry("A", "u1", "p1")
        self.vm.add_entry("B", "u2", "p2")
        self.vm.add_entry("C", "u3", "p3")
        entries = self.vm.get_all_entries()
        self.assertEqual(len(entries), 3)

    def test_search(self):
        self._create_and_unlock()
        self.vm.add_entry("Gmail", "john@gmail.com", "pw", category="Email")
        self.vm.add_entry("Outlook", "john@outlook.com", "pw", category="Email")
        self.vm.add_entry("GitHub", "john", "pw", category="Dev")

        results = self.vm.search_entries("Email")
        self.assertEqual(len(results), 2)

        results = self.vm.search_entries("gmail")
        self.assertEqual(len(results), 1)

    def test_update(self):
        self._create_and_unlock()
        entry = self.vm.add_entry("OldTitle", "user", "pw")
        updated = self.vm.update_entry(entry.id, title="NewTitle", password="newpw!")
        self.assertIsNotNone(updated)
        self.assertEqual(updated.title, "NewTitle")
        self.assertEqual(updated.password, "newpw!")

    def test_delete(self):
        self._create_and_unlock()
        self.vm.add_entry("ToDelete", "u", "p")
        self.assertTrue(self.vm.delete_entry("ToDelete"))
        self.assertIsNone(self.vm.get_entry("ToDelete"))
        self.assertEqual(len(self.vm.get_all_entries()), 0)

    def test_delete_nonexistent(self):
        self._create_and_unlock()
        self.assertFalse(self.vm.delete_entry("nope"))

    def test_categories(self):
        self._create_and_unlock()
        self.vm.add_entry("A", "u", "p", category="Work")
        self.vm.add_entry("B", "u", "p", category="Personal")
        self.vm.add_entry("C", "u", "p", category="Work")
        cats = self.vm.get_categories()
        self.assertEqual(cats, ["Personal", "Work"])

    def test_persistence_across_lock_unlock(self):
        """Entries survive lock → unlock cycle."""
        self._create_and_unlock()
        self.vm.add_entry("Persist", "user", "pw")
        self.vm.lock()

        self.vm.unlock(self.master_pw)
        entry = self.vm.get_entry("Persist")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.password, "pw")

    def test_export_import(self):
        self._create_and_unlock()
        self.vm.add_entry("ExportTest", "user", "pw")

        export_path = os.path.join(self.test_dir, "exported.enc")
        self.vm.export_vault(export_path)
        self.assertTrue(os.path.isfile(export_path))

        # Create a second vault and import
        vm2_path = os.path.join(self.test_dir, "vault2.enc")
        vm2 = VaultManager(vault_path=vm2_path)
        vm2.create_vault("OtherPass!")
        count = vm2.import_vault(export_path, self.master_pw)
        self.assertEqual(count, 1)

        imported = vm2.get_entry("ExportTest")
        self.assertIsNotNone(imported)

    def test_locked_operations_raise(self):
        self._create_and_unlock()
        self.vm.lock()
        with self.assertRaises(RuntimeError):
            self.vm.add_entry("fail", "u", "p")

    def test_auto_backup_created(self):
        self._create_and_unlock()
        self.vm.add_entry("First", "u", "p")
        # Adding a second entry triggers backup of previous state
        self.vm.add_entry("Second", "u", "p")
        backup_path = self.vault_path + ".bak"
        self.assertTrue(os.path.isfile(backup_path))


class TestVaultEntry(unittest.TestCase):
    """Tests for VaultEntry model."""

    def test_to_dict_roundtrip(self):
        entry = VaultEntry("Test", "user", "pass", url="https://x.com", category="Dev")
        d = entry.to_dict()
        restored = VaultEntry.from_dict(d)
        self.assertEqual(restored.title, "Test")
        self.assertEqual(restored.username, "user")
        self.assertEqual(restored.password, "pass")
        self.assertEqual(restored.url, "https://x.com")
        self.assertEqual(restored.category, "Dev")

    def test_auto_id_generation(self):
        e1 = VaultEntry("A", "u", "p")
        e2 = VaultEntry("B", "u", "p")
        self.assertNotEqual(e1.id, e2.id)
        self.assertEqual(len(e1.id), 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
