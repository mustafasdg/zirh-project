from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


DEFAULT_SALT_SIZE = 16
PASSWORD_HASH_SIZE = 32
PBKDF2_ITERATIONS = 310_000
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def _normalize_password_algorithm(algorithm: str) -> str:
	value = algorithm.strip().lower()
	if value in {"pbkdf2", "pbkdf2_sha256", "pbkdf2-sha256"}:
		return "pbkdf2_sha256"
	if value == "scrypt":
		return "scrypt"
	raise ValueError("Desteklenmeyen parola algoritması. pbkdf2_sha256 veya scrypt kullanın.")


def _b64_encode(value: bytes) -> str:
	return base64.b64encode(value).decode("ascii")


def _b64_decode(value: str, field_name: str) -> bytes:
	try:
		return base64.b64decode(value, validate=True)
	except (ValueError, binascii.Error) as exc:
		raise ValueError(f"{field_name} Base64 formatı geçersiz.") from exc


def generate_salt() -> bytes:
	return os.urandom(DEFAULT_SALT_SIZE)


def _derive_password_hash(password: str, salt: bytes, algorithm: str, length: int = PASSWORD_HASH_SIZE) -> bytes:
	if not password:
		raise ValueError("Parola boş olamaz.")
	if not salt:
		raise ValueError("Salt boş olamaz.")

	normalized_algorithm = _normalize_password_algorithm(algorithm)
	password_bytes = password.encode("utf-8")

	if normalized_algorithm == "pbkdf2_sha256":
		kdf = PBKDF2HMAC(
			algorithm=hashes.SHA256(),
			length=length,
			salt=salt,
			iterations=PBKDF2_ITERATIONS,
		)
		return kdf.derive(password_bytes)

	kdf = Scrypt(
		salt=salt,
		length=length,
		n=SCRYPT_N,
		r=SCRYPT_R,
		p=SCRYPT_P,
	)
	return kdf.derive(password_bytes)


def hash_password(password: str, salt: bytes | None = None, algorithm: str = "pbkdf2_sha256") -> dict:
	if not password:
		raise ValueError("Parola boş olamaz.")

	normalized_algorithm = _normalize_password_algorithm(algorithm)
	salt_value = bytes(salt) if salt is not None else generate_salt()
	password_hash = _derive_password_hash(password, salt_value, normalized_algorithm)

	result: dict[str, str | int] = {
		"algorithm": normalized_algorithm,
		"salt_b64": _b64_encode(salt_value),
		"password_hash_b64": _b64_encode(password_hash),
	}

	if normalized_algorithm == "pbkdf2_sha256":
		result["iterations"] = PBKDF2_ITERATIONS
	else:
		result["n"] = SCRYPT_N
		result["r"] = SCRYPT_R
		result["p"] = SCRYPT_P

	return result


def verify_password(
	password: str,
	salt_b64: str,
	password_hash_b64: str,
	algorithm: str = "pbkdf2_sha256",
) -> bool:
	if not password:
		raise ValueError("Parola boş olamaz.")
	if not salt_b64:
		raise ValueError("Salt boş olamaz.")
	if not password_hash_b64:
		raise ValueError("Parola hash değeri boş olamaz.")

	salt = _b64_decode(salt_b64, "salt")
	expected_hash = _b64_decode(password_hash_b64, "password_hash")
	calculated_hash = _derive_password_hash(password, salt, algorithm, length=len(expected_hash))
	return hmac.compare_digest(calculated_hash, expected_hash)


def _hash_with_hashlib(data: bytes, algorithm: str) -> str:
	try:
		hasher = hashlib.new(algorithm.strip().lower())
	except ValueError as exc:
		raise ValueError("Desteklenmeyen hash algoritması. SHA-256 veya hashlib destekli bir algoritma kullanın.") from exc

	hasher.update(data)
	return hasher.hexdigest()


def compute_text_hash(data: str, algorithm: str = "sha256") -> str:
	if data is None:
		raise ValueError("Hashlenecek metin boş olamaz.")
	return _hash_with_hashlib(data.encode("utf-8"), algorithm)


def compute_file_hash(file_content: bytes, algorithm: str = "sha256") -> str:
	if not file_content:
		raise ValueError("Hashlenecek dosya/veri boş olamaz.")
	return _hash_with_hashlib(file_content, algorithm)


def verify_hash(expected_hash: str, actual_hash: str) -> bool:
	if not expected_hash or not actual_hash:
		raise ValueError("Karşılaştırılacak hash değerleri boş olamaz.")
	return hmac.compare_digest(expected_hash.strip().lower(), actual_hash.strip().lower())