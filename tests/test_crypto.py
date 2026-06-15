import unittest

from app.crypto import decrypt_message, encrypt_message


class CryptoTests(unittest.TestCase):
	def setUp(self) -> None:
		self.key = b"0123456789abcdef0123456789abcdef"
		self.wrong_key = b"fedcba9876543210fedcba9876543210"
		self.plaintext = "TrustMail hafta 2 sifreleme testi"

	def test_encrypt_decrypt_success(self) -> None:
		encrypted = encrypt_message(self.plaintext, self.key)
		decrypted = decrypt_message(
			encrypted["ciphertext"],
			encrypted["nonce"],
			encrypted["tag"],
			self.key,
		)

		self.assertEqual(decrypted, self.plaintext)

	def test_decrypt_fails_with_wrong_key(self) -> None:
		encrypted = encrypt_message(self.plaintext, self.key)

		with self.assertRaises(ValueError):
			decrypt_message(
				encrypted["ciphertext"],
				encrypted["nonce"],
				encrypted["tag"],
				self.wrong_key,
			)

	def test_same_plaintext_produces_different_ciphertext(self) -> None:
		first = encrypt_message(self.plaintext, self.key)
		second = encrypt_message(self.plaintext, self.key)

		self.assertNotEqual(first["nonce"], second["nonce"])
		self.assertNotEqual(first["ciphertext"], second["ciphertext"])


if __name__ == "__main__":
	unittest.main()
