import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_256_KEY_SIZE = 32
AES_GCM_NONCE_SIZE = 12
AES_GCM_TAG_SIZE = 16


def _validate_key(key: bytes) -> None:
	if len(key) != AES_256_KEY_SIZE:
		raise ValueError("AES-256 için anahtar uzunluğu 32 byte olmalıdır.")


def _b64_encode(value: bytes) -> str:
	return base64.b64encode(value).decode("ascii")


def _b64_decode(value: str, field_name: str) -> bytes:
	try:
		return base64.b64decode(value, validate=True)
	except (ValueError, binascii.Error) as exc:
		raise ValueError(f"{field_name} Base64 formatı geçersiz.") from exc


def encrypt_message(plaintext: str, key: bytes) -> dict[str, str]:
	if not plaintext:
		raise ValueError("Şifrelenecek mesaj boş olamaz.")

	_validate_key(key)
	nonce = os.urandom(AES_GCM_NONCE_SIZE)
	aesgcm = AESGCM(key)

	encrypted = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
	ciphertext = encrypted[:-AES_GCM_TAG_SIZE]
	tag = encrypted[-AES_GCM_TAG_SIZE:]

	return {
		"ciphertext": _b64_encode(ciphertext),
		"nonce": _b64_encode(nonce),
		"tag": _b64_encode(tag),
	}


def decrypt_message(ciphertext: str, nonce: str, tag: str, key: bytes) -> str:
	if not ciphertext or not nonce or not tag:
		raise ValueError("Ciphertext, nonce ve tag alanları zorunludur.")

	_validate_key(key)
	decoded_ciphertext = _b64_decode(ciphertext, "ciphertext")
	decoded_nonce = _b64_decode(nonce, "nonce")
	decoded_tag = _b64_decode(tag, "tag")

	if len(decoded_nonce) != AES_GCM_NONCE_SIZE:
		raise ValueError("Nonce uzunluğu 12 byte olmalıdır.")

	if len(decoded_tag) != AES_GCM_TAG_SIZE:
		raise ValueError("Tag uzunluğu 16 byte olmalıdır.")

	aesgcm = AESGCM(key)
	try:
		decrypted = aesgcm.decrypt(decoded_nonce, decoded_ciphertext + decoded_tag, None)
	except InvalidTag as exc:
		raise ValueError("Mesaj doğrulanamadı. Anahtar veya şifreli veri hatalı.") from exc

	return decrypted.decode("utf-8")