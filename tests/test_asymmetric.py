import unittest

from app.asymmetric import (
	decrypt_aes_key,
	encrypt_aes_key,
	generate_rsa_keys,
	sign_message,
	verify_signature,
)


class AsymmetricCryptoTests(unittest.TestCase):
	def setUp(self) -> None:
		self.private_key_pem, self.public_key_pem = generate_rsa_keys()
		self.aes_key = b"0123456789abcdef0123456789abcdef"
		self.message = "TrustMail hafta 3 dijital imza testi"

	def test_generate_rsa_keys(self) -> None:
		self.assertIn("BEGIN PRIVATE KEY", self.private_key_pem)
		self.assertIn("BEGIN PUBLIC KEY", self.public_key_pem)

	def test_encrypt_decrypt_aes_key(self) -> None:
		encrypted = encrypt_aes_key(self.aes_key, self.public_key_pem)
		decrypted = decrypt_aes_key(encrypted, self.private_key_pem)

		self.assertEqual(decrypted, self.aes_key)

	def test_sign_verify_success(self) -> None:
		signature_b64 = sign_message(self.message, self.private_key_pem)
		is_valid = verify_signature(self.message, signature_b64, self.public_key_pem)

		self.assertTrue(is_valid)

	def test_verify_fails_with_wrong_message(self) -> None:
		signature_b64 = sign_message(self.message, self.private_key_pem)
		is_valid = verify_signature("farkli mesaj", signature_b64, self.public_key_pem)

		self.assertFalse(is_valid)


if __name__ == "__main__":
	unittest.main()
