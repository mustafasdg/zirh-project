import unittest

from fastapi.testclient import TestClient

from app.main import app


class Week3ApiTests(unittest.TestCase):
	def setUp(self) -> None:
		self.client = TestClient(app)
		self.message = "TrustMail API hafta 3 testi"
		self.aes_key_b64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

	def test_keys_generate_endpoint(self) -> None:
		response = self.client.post("/keys/generate")
		self.assertEqual(response.status_code, 200)

		payload = response.json()
		self.assertTrue(payload["ok"])
		self.assertIn("BEGIN PRIVATE KEY", payload["data"]["private_key_pem"])
		self.assertIn("BEGIN PUBLIC KEY", payload["data"]["public_key_pem"])

	def test_encrypt_then_decrypt_aes_key_flow(self) -> None:
		keys = self.client.post("/keys/generate").json()["data"]

		encrypt_response = self.client.post(
			"/keys/encrypt-aes",
			json={
				"aes_key": self.aes_key_b64,
				"public_key_pem": keys["public_key_pem"],
				"encoding": "base64",
			},
		)
		self.assertEqual(encrypt_response.status_code, 200)
		encrypted_key_b64 = encrypt_response.json()["data"]["encrypted_key_b64"]

		decrypt_response = self.client.post(
			"/keys/decrypt-aes",
			json={
				"encrypted_key_b64": encrypted_key_b64,
				"private_key_pem": keys["private_key_pem"],
			},
		)
		self.assertEqual(decrypt_response.status_code, 200)
		self.assertEqual(decrypt_response.json()["data"]["aes_key_base64"], self.aes_key_b64)

	def test_sign_and_verify_endpoints(self) -> None:
		keys = self.client.post("/keys/generate").json()["data"]

		sign_response = self.client.post(
			"/sign",
			json={
				"message": self.message,
				"private_key_pem": keys["private_key_pem"],
			},
		)
		self.assertEqual(sign_response.status_code, 200)
		signature_b64 = sign_response.json()["data"]["signature_b64"]

		verify_response = self.client.post(
			"/verify",
			json={
				"message": self.message,
				"signature_b64": signature_b64,
				"public_key_pem": keys["public_key_pem"],
			},
		)
		self.assertEqual(verify_response.status_code, 200)
		self.assertTrue(verify_response.json()["data"]["valid"])

	def test_verify_fails_for_wrong_message(self) -> None:
		keys = self.client.post("/keys/generate").json()["data"]

		signature_b64 = self.client.post(
			"/sign",
			json={
				"message": self.message,
				"private_key_pem": keys["private_key_pem"],
			},
		).json()["data"]["signature_b64"]

		verify_response = self.client.post(
			"/verify",
			json={
				"message": "Bu mesaj farklı",
				"signature_b64": signature_b64,
				"public_key_pem": keys["public_key_pem"],
			},
		)
		self.assertEqual(verify_response.status_code, 200)
		self.assertFalse(verify_response.json()["data"]["valid"])

	def test_encrypt_aes_returns_clear_json_error_for_invalid_base64(self) -> None:
		keys = self.client.post("/keys/generate").json()["data"]
		response = self.client.post(
			"/keys/encrypt-aes",
			json={
				"aes_key": "not_base64!",
				"public_key_pem": keys["public_key_pem"],
				"encoding": "base64",
			},
		)
		self.assertEqual(response.status_code, 400)
		payload = response.json()
		self.assertFalse(payload["ok"])
		self.assertIn("Base64 formatı geçersiz", payload["error"])


if __name__ == "__main__":
	unittest.main()
