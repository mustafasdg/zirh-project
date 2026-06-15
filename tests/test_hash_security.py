import unittest

from fastapi.testclient import TestClient

from app.hash_security import (
	compute_file_hash,
	compute_text_hash,
	hash_password,
	verify_hash,
	verify_password,
)
from app.main import app


class HashSecurityTests(unittest.TestCase):
	def setUp(self) -> None:
		self.password = "TrustMail-Guvenli-Parola"
		self.message = "TrustMail hafta 4 hash testi"
		self.file_content = b"TrustMail file integrity payload"

	def test_hash_password_uses_random_salt(self) -> None:
		first = hash_password(self.password)
		second = hash_password(self.password)

		self.assertEqual(first["algorithm"], "pbkdf2_sha256")
		self.assertNotEqual(first["salt_b64"], second["salt_b64"])
		self.assertNotEqual(first["password_hash_b64"], second["password_hash_b64"])

	def test_verify_password_with_correct_salt_succeeds(self) -> None:
		result = hash_password(self.password)

		self.assertTrue(
			verify_password(
				self.password,
				result["salt_b64"],
				result["password_hash_b64"],
				algorithm=result["algorithm"],
			)
		)

	def test_verify_password_with_wrong_password_fails(self) -> None:
		result = hash_password(self.password)

		self.assertFalse(
			verify_password(
				"yanlis-parola",
				result["salt_b64"],
				result["password_hash_b64"],
				algorithm=result["algorithm"],
			)
		)

	def test_text_hash_is_deterministic(self) -> None:
		first = compute_text_hash(self.message)
		second = compute_text_hash(self.message)

		self.assertEqual(first, second)

	def test_file_hash_is_deterministic(self) -> None:
		first = compute_file_hash(self.file_content)
		second = compute_file_hash(self.file_content)

		self.assertEqual(first, second)

	def test_verify_hash_returns_false_when_hash_changes(self) -> None:
		actual_hash = compute_text_hash(self.message)
		mutated_hash = actual_hash[:-1] + ("0" if actual_hash[-1] != "0" else "1")

		self.assertFalse(verify_hash(actual_hash, mutated_hash))

	def test_integrated_flow_endpoint(self) -> None:
		client = TestClient(app)
		expected_hash = compute_text_hash("TrustMail file integrity payload")

		response = client.post(
			"/integrate/all",
			json={
				"email": "demo@trustmail.com",
				"phone": "+90 532 123 45 67",
				"iban": "TR330006100519786457841326",
				"tckn": "10000000146",
				"credit_card": "4111 1111 1111 1111",
				"password": self.password,
				"text": "TrustMail file integrity payload",
				"file_content_text": "TrustMail file integrity payload",
				"expected_hash": expected_hash,
				"aes_plaintext": "Entegre AES denemesi",
				"message": "Entegre imza denemesi",
			},
		)

		self.assertEqual(response.status_code, 200)
		payload = response.json()
		self.assertTrue(payload["ok"])
		data = payload["data"]
		self.assertTrue(data["validation"]["all_valid"])
		self.assertIsNotNone(data["password_security"])
		self.assertEqual(data["integrity"]["hash_match"], True)
		self.assertIsNotNone(data["crypto"])
		self.assertTrue(data["signing"]["signature_valid"])
		self.assertIn("private_key_pem", data["rsa_keys"])
		self.assertIn("public_key_pem", data["rsa_keys"])


if __name__ == "__main__":
	unittest.main()