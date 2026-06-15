import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _b64_encode(value: bytes) -> str:
	return base64.b64encode(value).decode("ascii")


def _b64_decode(value: str, field_name: str) -> bytes:
	try:
		return base64.b64decode(value, validate=True)
	except (ValueError, binascii.Error) as exc:
		raise ValueError(f"{field_name} Base64 formatı geçersiz.") from exc


def _load_public_key(public_key_pem: str):
	try:
		return serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
	except ValueError as exc:
		raise ValueError("Public key PEM formatı geçersiz.") from exc


def _load_private_key(private_key_pem: str):
	try:
		return serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
	except ValueError as exc:
		raise ValueError("Private key PEM formatı geçersiz.") from exc


def generate_rsa_keys() -> tuple[str, str]:
	private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
	public_key = private_key.public_key()

	private_pem = private_key.private_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PrivateFormat.PKCS8,
		encryption_algorithm=serialization.NoEncryption(),
	).decode("utf-8")

	public_pem = public_key.public_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PublicFormat.SubjectPublicKeyInfo,
	).decode("utf-8")

	return private_pem, public_pem


def encrypt_aes_key(aes_key: bytes, public_key_pem: str) -> str:
	if not aes_key:
		raise ValueError("AES anahtarı boş olamaz.")

	public_key = _load_public_key(public_key_pem)
	encrypted = public_key.encrypt(
		aes_key,
		padding.OAEP(
			mgf=padding.MGF1(algorithm=hashes.SHA256()),
			algorithm=hashes.SHA256(),
			label=None,
		),
	)
	return _b64_encode(encrypted)


def decrypt_aes_key(encrypted_key_b64: str, private_key_pem: str) -> bytes:
	if not encrypted_key_b64:
		raise ValueError("Şifreli AES anahtarı boş olamaz.")

	private_key = _load_private_key(private_key_pem)
	encrypted_key = _b64_decode(encrypted_key_b64, "encrypted_key")

	try:
		return private_key.decrypt(
			encrypted_key,
			padding.OAEP(
				mgf=padding.MGF1(algorithm=hashes.SHA256()),
				algorithm=hashes.SHA256(),
				label=None,
			),
		)
	except ValueError as exc:
		raise ValueError("AES anahtarı çözülemedi. Anahtarlar veya veri hatalı olabilir.") from exc


def sign_message(message: str, private_key_pem: str) -> str:
	if not message:
		raise ValueError("İmzalanacak mesaj boş olamaz.")

	private_key = _load_private_key(private_key_pem)
	signature = private_key.sign(
		message.encode("utf-8"),
		padding.PSS(
			mgf=padding.MGF1(hashes.SHA256()),
			salt_length=padding.PSS.MAX_LENGTH,
		),
		hashes.SHA256(),
	)
	return _b64_encode(signature)


def verify_signature(message: str, signature_b64: str, public_key_pem: str) -> bool:
	if not message:
		raise ValueError("Doğrulanacak mesaj boş olamaz.")
	if not signature_b64:
		raise ValueError("İmza boş olamaz.")

	public_key = _load_public_key(public_key_pem)
	signature = _b64_decode(signature_b64, "signature")

	try:
		public_key.verify(
			signature,
			message.encode("utf-8"),
			padding.PSS(
				mgf=padding.MGF1(hashes.SHA256()),
				salt_length=padding.PSS.MAX_LENGTH,
			),
			hashes.SHA256(),
		)
		return True
	except InvalidSignature:
		return False
