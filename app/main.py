from pathlib import Path
import base64
import os
import logging
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app.asymmetric import (
	decrypt_aes_key,
	encrypt_aes_key,
	generate_rsa_keys,
	sign_message,
	verify_signature,
)
from app.crypto import AES_256_KEY_SIZE, decrypt_message, encrypt_message
from app.hash_security import (
	compute_file_hash,
	compute_text_hash,
	hash_password,
	verify_hash,
	verify_password,
)
from app.validators import validate_all
from app.database import init_db, save_encrypted_message, fetch_messages, clear_messages


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_AES_KEY = b"0123456789abcdef0123456789abcdef"
HASH_LOG_SAMPLE = [
	{
		"timestamp": "2026-05-16 14:22",
		"record": "Metin",
		"algorithm": "SHA-256",
		"hash": "b2d1...f9a1",
		"status": "OK",
	},
	{
		"timestamp": "2026-05-16 13:05",
		"record": "Dosya",
		"algorithm": "SHA-512",
		"hash": "91c0...2b7e",
		"status": "OK",
	},
	{
		"timestamp": "2026-05-15 18:44",
		"record": "Metin",
		"algorithm": "SHA-256",
		"hash": "c4a8...7d10",
		"status": "WARN",
	},
	{
		"timestamp": "2026-05-15 09:12",
		"record": "Dosya",
		"algorithm": "SHA-256",
		"hash": "0f4e...c88b",
		"status": "OK",
	},
]

logger = logging.getLogger(__name__)

app = FastAPI(
	title="Zırh",
	description="Zırh — AES-256-GCM, RSA-2048 (OAEP/PSS), PBKDF2/Scrypt ve SHA-256/512 ile uçtan uca güvenli mesajlaşma ve dosya paylaşım API'si.",
)
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

init_db()


def _load_aes_key() -> bytes:
	encoded_key = os.getenv("TRUSTMAIL_AES_KEY_B64", "").strip()
	if not encoded_key:
		return DEFAULT_AES_KEY

	try:
		key = base64.b64decode(encoded_key, validate=True)
	except Exception as exc:
		raise ValueError("TRUSTMAIL_AES_KEY_B64 Base64 formatı geçersiz.") from exc

	if len(key) != AES_256_KEY_SIZE:
		raise ValueError("TRUSTMAIL_AES_KEY_B64, 32 byte (AES-256) anahtar içermelidir.")

	return key


def _build_base_context() -> dict:
	return {
		"results": None,
		"validation_summary": None,
		"form_data": {
			"email": "",
			"phone": "",
			"iban": "",
			"tckn": "",
			"credit_card": "",
		},
		"encrypt_form": {"plaintext": ""},
		"encrypt_result": None,
		"decrypt_form": {"ciphertext": "", "nonce": "", "tag": ""},
		"decrypt_result": None,
		"hash_password_form": {"password": "", "salt_b64": "", "algorithm": "pbkdf2_sha256"},
		"hash_password_result": None,
		"hash_verify_form": {"password": "", "salt_b64": "", "password_hash_b64": "", "algorithm": "pbkdf2_sha256"},
		"hash_verify_result": None,
		"hash_text_form": {"text": "", "algorithm": "sha256"},
		"hash_text_result": None,
		"hash_file_result": None,
		"hash_check_form": {"expected_hash": "", "actual_hash": ""},
		"hash_check_result": None,
		"integrate_form": {
			"email": "",
			"phone": "",
			"iban": "",
			"tckn": "",
			"credit_card": "",
			"password": "",
			"salt_b64": "",
			"password_algorithm": "pbkdf2_sha256",
			"text": "",
			"text_algorithm": "sha256",
			"expected_hash": "",
			"aes_plaintext": "",
			"message": "",
		},
		"integrate_result": None,
		"selected_feature": "",
	}


def _sample_hash_logs() -> list[dict[str, str]]:
	return [dict(entry) for entry in HASH_LOG_SAMPLE]


class EncryptAESKeyRequest(BaseModel):
	aes_key: str
	public_key_pem: str
	encoding: str = "base64"


class DecryptAESKeyRequest(BaseModel):
	encrypted_key_b64: str
	private_key_pem: str


class SignRequest(BaseModel):
	message: str
	private_key_pem: str


class VerifyRequest(BaseModel):
	message: str
	signature_b64: str
	public_key_pem: str


def _parse_aes_key_from_input(aes_key_value: str, encoding: str) -> bytes:
	if not aes_key_value.strip():
		raise ValueError("aes_key boş olamaz.")

	if encoding == "base64":
		try:
			return base64.b64decode(aes_key_value.strip(), validate=True)
		except Exception as exc:
			raise ValueError("aes_key Base64 formatı geçersiz.") from exc

	if encoding == "plain":
		return aes_key_value.encode("utf-8")

	raise ValueError("encoding yalnızca 'base64' veya 'plain' olabilir.")


async def _extract_payload(request: Request) -> dict[str, Any]:
	content_type = request.headers.get("content-type", "").lower()
	if "application/json" in content_type:
		try:
			payload = await request.json()
		except Exception as exc:
			raise ValueError("JSON gövdesi okunamadı.") from exc

		if not isinstance(payload, dict):
			raise ValueError("JSON gövdesi bir nesne olmalıdır.")
		return payload

	form_data = await request.form()
	return dict(form_data)


def _text_value(payload: dict[str, Any], field_name: str, default: str = "") -> str:
	value = payload.get(field_name, default)
	if value is None:
		value = default
	if not isinstance(value, str):
		value = str(value)
	return value.strip()


async def _file_bytes_from_payload(payload: dict[str, Any]) -> bytes:
	file_value = payload.get("file")
	if file_value is not None and hasattr(file_value, "read") and getattr(file_value, "filename", ""):
		return await file_value.read()

	file_b64 = _text_value(payload, "file_content_b64")
	if file_b64:
		try:
			return base64.b64decode(file_b64, validate=True)
		except Exception as exc:
			raise ValueError("file_content_b64 Base64 formatı geçersiz.") from exc

	file_text = _text_value(payload, "file_content_text")
	if file_text:
		return file_text.encode("utf-8")

	raise ValueError("Dosya veya veri içeriği boş olamaz.")


def _has_uploaded_file(payload: dict[str, Any]) -> bool:
	file_value = payload.get("file")
	return bool(file_value is not None and hasattr(file_value, "read") and getattr(file_value, "filename", ""))


def _parse_optional_algorithm(payload: dict[str, Any], field_name: str, default: str) -> str:
	value = _text_value(payload, field_name, default)
	return value or default


def _decode_optional_b64(value: str, field_name: str) -> bytes | None:
	if not value:
		return None
	try:
		return base64.b64decode(value, validate=True)
	except Exception as exc:
		raise ValueError(f"{field_name} Base64 formatı geçersiz.") from exc


def _step_status(value: bool | None) -> str:
	if value is True:
		return "success"
	if value is False:
		return "failed"
	return "skipped"


def _build_step(name: str, status: str, detail: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
	step = {"step": name, "status": status, "detail": detail}
	if data is not None:
		step["data"] = data
	return step


def _ok_response(data: Any, message: str) -> dict[str, Any]:
	return {"ok": True, "data": data, "message": message}


def _error_response(message: str, status_code: int = 400) -> JSONResponse:
	return JSONResponse(status_code=status_code, content={"ok": False, "error": message})


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
	messages: list[str] = []
	for err in exc.errors():
		loc = " > ".join(str(item) for item in err.get("loc", []) if item != "body")
		msg = err.get("msg", "Geçersiz istek.")
		messages.append(f"{loc}: {msg}" if loc else msg)

	message = "; ".join(messages) if messages else "Geçersiz istek."
	return _error_response(message, status_code=422)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
	message = str(exc.detail) if exc.detail else "İşlem başarısız."
	return _error_response(message, status_code=exc.status_code)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
	try:
		return templates.TemplateResponse(request, "index.html", _build_base_context())
	except Exception:
		logger.exception("index failed")
		return HTMLResponse("Sayfa yüklenemedi.", status_code=500)


@app.post("/validate", response_class=HTMLResponse)
async def validate(
	request: Request,
	email: str = Form(""),
	phone: str = Form(""),
	iban: str = Form(""),
	tckn: str = Form(""),
	credit_card: str = Form(""),
) -> HTMLResponse:
	context = _build_base_context()

	form_data = {
		"email": email,
		"phone": phone,
		"iban": iban,
		"tckn": tckn,
		"credit_card": credit_card,
	}
	context["form_data"] = form_data
	context["selected_feature"] = "crypto"

	try:
		results = validate_all(form_data)
		context["results"] = results
		all_valid = all(result["valid"] for result in results.values())
		context["validation_summary"] = {
			"ok": all_valid,
			"message": "Tüm alanlar format açısından geçerli." if all_valid else "Bazı alanlarda format hatası var.",
		}
	except Exception:
		logger.exception("validate failed")
		context["validation_summary"] = {
			"ok": False,
			"message": "Doğrulama işlemi tamamlanamadı.",
		}

	return templates.TemplateResponse(request, "index.html", context)


@app.post("/encrypt-message", response_class=HTMLResponse)
async def encrypt_endpoint(
	request: Request,
	plaintext: str = Form(""),
) -> HTMLResponse:
	context = _build_base_context()
	context["encrypt_form"] = {"plaintext": plaintext}
	context["selected_feature"] = "crypto"

	try:
		key = _load_aes_key()
		encrypted = encrypt_message(plaintext=plaintext.strip(), key=key)
		msg_id = save_encrypted_message(encrypted["ciphertext"], encrypted["nonce"], encrypted["tag"])
		db_note = f" (DB kayıt #{msg_id})" if msg_id else ""
		context["encrypt_result"] = {
			"ok": True,
			"message": f"Mesaj başarıyla şifrelendi ve veritabanına kaydedildi.{db_note}",
			"data": encrypted,
		}
	except ValueError as exc:
		context["encrypt_result"] = {
			"ok": False,
			"message": f"Hatalı Format: {exc}",
		}
	except Exception:
		logger.exception("encrypt_message failed")
		context["encrypt_result"] = {
			"ok": False,
			"message": "Geçersiz anahtar veya hatalı format.",
		}

	return templates.TemplateResponse(request, "index.html", context)


@app.post("/decrypt-message", response_class=HTMLResponse)
async def decrypt_endpoint(
	request: Request,
	ciphertext: str = Form(""),
	nonce: str = Form(""),
	tag: str = Form(""),
) -> HTMLResponse:
	context = _build_base_context()
	context["decrypt_form"] = {
		"ciphertext": ciphertext,
		"nonce": nonce,
		"tag": tag,
	}
	context["selected_feature"] = "crypto"

	try:
		key = _load_aes_key()
		plaintext = decrypt_message(
			ciphertext=ciphertext.strip(),
			nonce=nonce.strip(),
			tag=tag.strip(),
			key=key,
		)
		context["decrypt_result"] = {
			"ok": True,
			"message": "Mesaj başarıyla çözüldü.",
			"data": {"plaintext": plaintext},
		}
	except ValueError as exc:
		context["decrypt_result"] = {
			"ok": False,
			"message": f"Hatalı Format: {exc}",
		}
	except Exception:
		logger.exception("decrypt_message failed")
		context["decrypt_result"] = {
			"ok": False,
			"message": "Geçersiz anahtar veya hatalı format.",
		}

	return templates.TemplateResponse(request, "index.html", context)


@app.post("/keys/generate")
async def generate_keys_endpoint() -> dict[str, Any]:
	try:
		private_key_pem, public_key_pem = generate_rsa_keys()
		return _ok_response(
			{"private_key_pem": private_key_pem, "public_key_pem": public_key_pem},
			"RSA anahtarları başarıyla üretildi.",
		)
	except Exception:
		logger.exception("generate_keys_endpoint failed")
		return _error_response("Anahtar üretilirken hata oluştu.", 500)


@app.post("/keys/encrypt-aes")
async def encrypt_aes_key_endpoint(payload: EncryptAESKeyRequest) -> dict[str, Any]:
	try:
		aes_key = _parse_aes_key_from_input(payload.aes_key, payload.encoding)
		encrypted_key_b64 = encrypt_aes_key(aes_key, payload.public_key_pem)
		return _ok_response({"encrypted_key_b64": encrypted_key_b64}, "Anahtar başarıyla şifrelendi.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("encrypt_aes_key_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/keys/decrypt-aes")
async def decrypt_aes_key_endpoint(payload: DecryptAESKeyRequest) -> dict[str, Any]:
	try:
		aes_key = decrypt_aes_key(payload.encrypted_key_b64, payload.private_key_pem)
		return _ok_response(
			{
				"aes_key_base64": base64.b64encode(aes_key).decode("ascii"),
				"aes_key_plain": aes_key.decode("utf-8", errors="replace"),
			},
			"Anahtar başarıyla çözüldü.",
		)
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("decrypt_aes_key_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/sign")
async def sign_message_endpoint(payload: SignRequest) -> dict[str, Any]:
	try:
		signature_b64 = sign_message(payload.message, payload.private_key_pem)
		return _ok_response({"signature_b64": signature_b64}, "Mesaj başarıyla imzalandı.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("sign_message_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/verify")
async def verify_signature_endpoint(payload: VerifyRequest) -> dict[str, Any]:
	try:
		is_valid = verify_signature(payload.message, payload.signature_b64, payload.public_key_pem)
		return _ok_response({"valid": is_valid}, "İmza doğrulama sonucu ektedir.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("verify_signature_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/hash/password")
async def hash_password_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		password = _text_value(payload, "password")
		salt_b64 = _text_value(payload, "salt_b64")
		algorithm = _parse_optional_algorithm(payload, "algorithm", "pbkdf2_sha256")

		salt_bytes = _decode_optional_b64(salt_b64, "salt_b64")
		result = hash_password(password=password, salt=salt_bytes, algorithm=algorithm)
		return _ok_response(result, "Parola hashleme tamamlandı.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("hash_password_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/hash/verify")
async def verify_password_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		password = _text_value(payload, "password")
		salt_b64 = _text_value(payload, "salt_b64")
		password_hash_b64 = _text_value(payload, "password_hash_b64")
		algorithm = _parse_optional_algorithm(payload, "algorithm", "pbkdf2_sha256")
		is_valid = verify_password(password, salt_b64, password_hash_b64, algorithm=algorithm)
		return _ok_response({"valid": is_valid}, "Parola doğrulaması tamamlandı.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("verify_password_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/hash/text")
async def hash_text_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		text = _text_value(payload, "text")
		algorithm = _parse_optional_algorithm(payload, "algorithm", "sha256")
		text_hash = compute_text_hash(text, algorithm=algorithm)
		return _ok_response(
			{"algorithm": algorithm.lower(), "hash": text_hash},
			"Metin hashleme tamamlandı.",
		)
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("hash_text_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.post("/hash/file")
async def hash_file_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		algorithm = _parse_optional_algorithm(payload, "algorithm", "sha256")
		file_content = await _file_bytes_from_payload(payload)
		file_hash = compute_file_hash(file_content, algorithm=algorithm)
		return _ok_response(
			{"algorithm": algorithm.lower(), "hash": file_hash},
			"Dosya/veri hashleme tamamlandı.",
		)
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("hash_file_endpoint failed")
		return _error_response("Bozuk dosya veya hatalı format.", 400)


@app.post("/hash/check")
async def hash_check_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		expected_hash = _text_value(payload, "expected_hash")
		actual_hash = _text_value(payload, "actual_hash")
		matches = verify_hash(expected_hash, actual_hash)
		return _ok_response({"match": matches}, "Hash karşılaştırması tamamlandı.")
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("hash_check_endpoint failed")
		return _error_response("Hatalı format.", 400)


@app.get("/hash/logs")
async def hash_logs_endpoint() -> dict[str, Any]:
	return _ok_response(_sample_hash_logs(), "Hash kayıtları listelendi.")


@app.post("/integrate/all")
async def integrate_all_endpoint(request: Request) -> dict[str, Any]:
	try:
		payload = await _extract_payload(request)
		steps: list[dict[str, Any]] = []

		validation_data = {
			"email": _text_value(payload, "email"),
			"phone": _text_value(payload, "phone"),
			"iban": _text_value(payload, "iban"),
			"tckn": _text_value(payload, "tckn"),
			"credit_card": _text_value(payload, "credit_card"),
		}
		validation_results = validate_all(validation_data)
		validation_all_valid = all(result["valid"] for result in validation_results.values())
		valid_count = sum(1 for result in validation_results.values() if result["valid"])
		invalid_count = len(validation_results) - valid_count
		steps.append(
			_build_step(
				"Regex doğrulama",
				_step_status(validation_all_valid),
				"Tüm alanlar doğrulandı." if validation_all_valid else "Bazı alanlarda format hatası var.",
				{"valid": valid_count, "invalid": invalid_count},
			)
		)

		password = _text_value(payload, "password")
		password_algorithm = _parse_optional_algorithm(payload, "password_algorithm", "pbkdf2_sha256")
		salt_b64 = _text_value(payload, "salt_b64")
		salt_bytes = _decode_optional_b64(salt_b64, "salt_b64")
		password_result = None
		if password:
			password_result = hash_password(password=password, salt=salt_bytes, algorithm=password_algorithm)
			steps.append(
				_build_step(
					"Parola güvenliği (PBKDF2/Scrypt)",
					"success",
					f"{password_result['algorithm']} ile hash alındı.",
					{"algorithm": password_result["algorithm"]},
				)
			)
		else:
			steps.append(
				_build_step(
					"Parola güvenliği (PBKDF2/Scrypt)",
					"skipped",
					"Parola verilmedi, adım atlandı.",
				)
			)

		text = _text_value(payload, "text")
		text_algorithm = _parse_optional_algorithm(payload, "text_algorithm", "sha256")
		text_hash = compute_text_hash(text, algorithm=text_algorithm) if text else ""

		file_hash = ""
		file_content = b""
		if _has_uploaded_file(payload) or _text_value(payload, "file_content_b64") or _text_value(payload, "file_content_text"):
			file_content = await _file_bytes_from_payload(payload)
			file_hash = compute_file_hash(file_content, algorithm=text_algorithm)
		if text_hash or file_hash:
			hash_detail = "Metin ve/veya dosya için hash üretildi."
			steps.append(
				_build_step(
					"Bütünlük kontrolü (SHA-256/512)",
					"success",
					hash_detail,
					{"algorithm": text_algorithm.lower()},
				)
			)
		else:
			steps.append(
				_build_step(
					"Bütünlük kontrolü (SHA-256/512)",
					"skipped",
					"Metin veya dosya verilmedi, adım atlandı.",
				)
			)

		expected_hash = _text_value(payload, "expected_hash")
		hash_match = None
		if expected_hash and text_hash:
			hash_match = verify_hash(expected_hash, text_hash)
		elif expected_hash and file_hash:
			hash_match = verify_hash(expected_hash, file_hash)
		elif text_hash and file_hash:
			hash_match = verify_hash(text_hash, file_hash)
		if hash_match is None:
			steps.append(
				_build_step(
					"Hash karşılaştırma",
					"skipped",
					"Karşılaştırma için yeterli hash verilmedi.",
				)
			)
		else:
			steps.append(
				_build_step(
					"Hash karşılaştırma",
					_step_status(hash_match),
					"Hashler eşleşiyor." if hash_match else "Hashler eşleşmiyor.",
				)
			)

		aes_plaintext = _text_value(payload, "aes_plaintext")
		aes_result = None
		key_transport = None
		aes_key = None
		if aes_plaintext:
			aes_key = _load_aes_key()
			aes_result = encrypt_message(aes_plaintext, aes_key)
			steps.append(
				_build_step(
					"AES-256-GCM şifreleme",
					"success",
					"AES ile mesaj şifrelendi.",
				)
			)
		else:
			steps.append(
				_build_step(
					"AES-256-GCM şifreleme",
					"skipped",
					"AES için plaintext verilmedi.",
				)
			)

		message = _text_value(payload, "message")
		private_key_pem = _text_value(payload, "private_key_pem")
		public_key_pem = _text_value(payload, "public_key_pem")
		if not private_key_pem or not public_key_pem:
			private_key_pem, public_key_pem = generate_rsa_keys()

		if aes_key is not None:
			encrypted_key_b64 = encrypt_aes_key(aes_key, public_key_pem)
			decrypted_key = decrypt_aes_key(encrypted_key_b64, private_key_pem)
			key_transport = {
				"aes_key_base64": base64.b64encode(aes_key).decode("ascii"),
				"encrypted_key_b64": encrypted_key_b64,
				"decrypted_key_base64": base64.b64encode(decrypted_key).decode("ascii"),
				"match": decrypted_key == aes_key,
			}
			steps.append(
				_build_step(
					"RSA ile AES anahtarı iletimi",
					_step_status(decrypted_key == aes_key),
					"AES anahtarı RSA-OAEP ile şifrelendi ve çözüldü.",
				)
			)
		else:
			steps.append(
				_build_step(
					"RSA ile AES anahtarı iletimi",
					"skipped",
					"AES anahtarı iletimi için şifreleme adımı yok.",
				)
			)

		signature_b64 = sign_message(message, private_key_pem) if message else ""
		signature_valid = verify_signature(message, signature_b64, public_key_pem) if message else None
		if message:
			steps.append(
				_build_step(
					"Dijital imza (RSA-PSS + SHA-256)",
					_step_status(signature_valid),
					"İmza üretildi ve doğrulandı." if signature_valid else "İmza doğrulanamadı.",
				)
			)
		else:
			steps.append(
				_build_step(
					"Dijital imza (RSA-PSS + SHA-256)",
					"skipped",
					"İmzalanacak mesaj verilmedi.",
				)
			)

		workflow_steps = [
			"1. Regex doğrulama ile giriş formatları kontrol edilir.",
			"2. Parola PBKDF2/Scrypt ile salt kullanılarak hashlenir.",
			"3. Metin/dosya hash alınır ve gerekirse karşılaştırılır.",
			"4. AES-256-GCM ile mesaj şifrelenir.",
			"5. AES anahtarı RSA-OAEP ile güvenli taşınır.",
			"6. RSA-PSS ile dijital imza oluşturulur ve doğrulanır.",
		]

		message = "Entegre güvenlik akışı tamamlandı."
		if not validation_all_valid:
			message = "Entegre akış tamamlandı, ancak giriş doğrulamasında hatalar var."

		data = {
			"validation": {
				"all_valid": validation_all_valid,
				"results": validation_results,
			},
			"password_security": password_result,
			"integrity": {
				"text_hash": text_hash or None,
				"file_hash": file_hash or None,
				"hash_match": hash_match,
				"expected_hash": expected_hash or None,
				"hash_algorithm": text_algorithm.lower(),
			},
			"crypto": aes_result,
			"key_transport": key_transport,
			"signing": {
				"signature_b64": signature_b64 or None,
				"signature_valid": signature_valid,
			},
			"rsa_keys": {
				"private_key_pem": private_key_pem,
				"public_key_pem": public_key_pem,
			},
			"workflow_steps": workflow_steps,
			"steps": steps,
		}

		return _ok_response(data, message)
	except ValueError as exc:
		return _error_response(f"Hatalı Format: {exc}")
	except Exception:
		logger.exception("integrate_all_endpoint failed")
		return _error_response("Geçersiz anahtar veya hatalı format.", 400)


@app.get("/api/health")
async def health_check() -> dict[str, Any]:
	return {"status": "ok"}


@app.get("/api/messages")
async def get_messages_endpoint() -> dict[str, Any]:
	return _ok_response(fetch_messages(50), "Sifrelenmis mesajlar listelendi.")


@app.delete("/api/messages")
async def delete_messages_endpoint() -> dict[str, Any]:
	clear_messages()
	return _ok_response(None, "Mesajlar temizlendi.")


class SharePackageRequest(BaseModel):
	message: str
	file_content_b64: str = ""
	sender_name: str = ""


class VerifyPackageRequest(BaseModel):
	ciphertext: str
	nonce: str
	tag: str
	encrypted_aes_key_b64: str
	signature_b64: str
	integrity_hash: str
	public_key_pem: str
	private_key_pem: str
	file_ciphertext: str = ""
	file_nonce: str = ""
	file_tag: str = ""


@app.post("/package/share")
async def share_package_endpoint(payload: SharePackageRequest) -> dict[str, Any]:
	try:
		if not payload.message.strip():
			return _error_response("Message cannot be empty.")

		private_key_pem, public_key_pem = generate_rsa_keys()
		aes_key = os.urandom(AES_256_KEY_SIZE)

		aes_result = encrypt_message(payload.message.strip(), aes_key)

		file_result = None
		if payload.file_content_b64.strip():
			try:
				file_bytes = base64.b64decode(payload.file_content_b64.strip(), validate=True)
			except Exception as exc:
				return _error_response("Invalid Base64 file content.")
			file_plaintext_for_encryption = base64.b64encode(file_bytes).decode("ascii")
			file_result = encrypt_message(file_plaintext_for_encryption, aes_key)

		encrypted_aes_key_b64 = encrypt_aes_key(aes_key, public_key_pem)

		signature_b64 = sign_message(payload.message.strip(), private_key_pem)

		integrity_hash = compute_text_hash(payload.message.strip(), algorithm="sha256")

		steps = [
			_build_step("AES-256-GCM Encryption", "success", "Message encrypted with a random 256-bit key."),
			_build_step("RSA-OAEP Key Wrapping", "success", "AES key wrapped with 2048-bit RSA public key."),
			_build_step("RSA-PSS Digital Signature", "success", "Message signed for authenticity verification."),
			_build_step("SHA-256 Integrity Hash", "success", f"Hash: {integrity_hash[:16]}...{integrity_hash[-8:]}"),
		]

		if file_result:
			steps.insert(1, _build_step("File Encryption", "success", "Attached file encrypted with AES-256-GCM."))

		bundle: dict[str, Any] = {
			"ciphertext": aes_result["ciphertext"],
			"nonce": aes_result["nonce"],
			"tag": aes_result["tag"],
			"encrypted_aes_key_b64": encrypted_aes_key_b64,
			"signature_b64": signature_b64,
			"integrity_hash": integrity_hash,
			"public_key_pem": public_key_pem,
		}

		if file_result:
			bundle["file_ciphertext"] = file_result["ciphertext"]
			bundle["file_nonce"] = file_result["nonce"]
			bundle["file_tag"] = file_result["tag"]

		data = {
			"bundle": bundle,
			"private_key_pem": private_key_pem,
			"steps": steps,
			"sender_name": payload.sender_name.strip() or "Anonymous",
		}

		return _ok_response(data, "Secure package created successfully.")
	except ValueError as exc:
		return _error_response(str(exc))
	except Exception:
		logger.exception("share_package_endpoint failed")
		return _error_response("Failed to create secure package.", 500)


@app.post("/package/verify")
async def verify_package_endpoint(payload: VerifyPackageRequest) -> dict[str, Any]:
	try:
		steps: list[dict[str, Any]] = []

		decrypted_aes_key = decrypt_aes_key(payload.encrypted_aes_key_b64, payload.private_key_pem)
		steps.append(
			_build_step("RSA-OAEP Key Unwrap", "success", "AES key successfully decrypted with private key.")
		)

		try:
			decrypted_message = decrypt_message(
				ciphertext=payload.ciphertext,
				nonce=payload.nonce,
				tag=payload.tag,
				key=decrypted_aes_key,
			)
			steps.append(
				_build_step("AES-256-GCM Decryption", "success", "Message decrypted and authenticated.")
			)
		except ValueError:
			steps.append(
				_build_step("AES-256-GCM Decryption", "failed", "Decryption failed — data may be corrupted or wrong key.")
			)
			return _ok_response(
				{"steps": steps, "message": None, "signature_valid": False, "integrity_valid": False},
				"Decryption failed.",
			)

		decrypted_file_b64 = None
		if payload.file_ciphertext and payload.file_nonce and payload.file_tag:
			try:
				decrypted_file_text = decrypt_message(
					ciphertext=payload.file_ciphertext,
					nonce=payload.file_nonce,
					tag=payload.file_tag,
					key=decrypted_aes_key,
				)
				decrypted_file_b64 = decrypted_file_text
				steps.append(
					_build_step("File Decryption", "success", "Attached file decrypted successfully.")
				)
			except ValueError:
				steps.append(
					_build_step("File Decryption", "failed", "File decryption failed — data may be corrupted.")
				)

		try:
			sig_valid = verify_signature(decrypted_message, payload.signature_b64, payload.public_key_pem)
		except ValueError:
			sig_valid = False
		steps.append(
			_build_step(
				"RSA-PSS Signature Verification",
				"success" if sig_valid else "failed",
				"Signature is valid — message is authentic." if sig_valid else "Signature verification failed — message may be tampered.",
			)
		)

		recomputed_hash = compute_text_hash(decrypted_message, algorithm="sha256")
		integrity_valid = verify_hash(payload.integrity_hash, recomputed_hash)
		steps.append(
			_build_step(
				"SHA-256 Integrity Check",
				"success" if integrity_valid else "failed",
				"Integrity verified — content has not been modified." if integrity_valid else "Integrity check failed — content may have been altered.",
			)
		)

		data = {
			"message": decrypted_message,
			"file_content_b64": decrypted_file_b64,
			"signature_valid": sig_valid,
			"integrity_valid": integrity_valid,
			"steps": steps,
		}

		all_ok = sig_valid and integrity_valid
		msg = "Package verified successfully — all checks passed." if all_ok else "Package verified with warnings — some checks failed."
		return _ok_response(data, msg)
	except ValueError as exc:
		return _error_response(str(exc))
	except Exception:
		logger.exception("verify_package_endpoint failed")
		return _error_response("Failed to verify package.", 500)
