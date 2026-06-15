import re
from typing import Dict


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^(?:\+?90|0)?\s*\(?\d{3}\)?[\s.-]*\d{3}[\s.-]*\d{2}[\s.-]*\d{2}$")
IBAN_TR_RE = re.compile(r"^TR\d{2}[A-Z0-9]{5}\d{17}$")
TCKN_RE = re.compile(r"^[1-9]\d{10}$")
CC_RE = re.compile(r"^(?:\d[ -]?){13,19}$")


def validate_email(value: str) -> tuple[bool, str]:
	if not value:
		return False, "Email boş bırakılamaz."
	if EMAIL_RE.fullmatch(value):
		return True, "Email formatı geçerli."
	return False, "Email formatı geçersiz."


def validate_phone(value: str) -> tuple[bool, str]:
	if not value:
		return False, "Telefon boş bırakılamaz."

	if not PHONE_RE.fullmatch(value):
		return False, "Telefon formatı geçersiz."

	digits = re.sub(r"\D", "", value)
	if digits.startswith("90"):
		local_digits = digits[2:]
	elif digits.startswith("0"):
		local_digits = digits[1:]
	else:
		local_digits = digits

	if len(local_digits) != 10:
		return False, "Telefon numarası 10 haneli TR formatına uymalı."

	return True, "Telefon formatı geçerli."


def validate_iban(value: str) -> tuple[bool, str]:
	if not value:
		return False, "IBAN boş bırakılamaz."

	normalized = value.replace(" ", "").upper()
	if IBAN_TR_RE.fullmatch(normalized):
		return True, "TR IBAN formatı geçerli."
	return False, "TR IBAN formatı geçersiz."


def validate_tckn(value: str) -> tuple[bool, str]:
	if not value:
		return False, "TCKN boş bırakılamaz."
	if TCKN_RE.fullmatch(value):
		return True, "TCKN 11 hane formatına uygun."
	return False, "TCKN sadece 11 haneli rakamlardan oluşmalı ve 0 ile başlamamalı."


def validate_credit_card(value: str) -> tuple[bool, str]:
	if not value:
		return False, "Kredi kartı boş bırakılamaz."

	if not CC_RE.fullmatch(value):
		return False, "Kredi kartı formatı geçersiz."

	digit_count = len(re.sub(r"\D", "", value))
	if 13 <= digit_count <= 19:
		return True, "Kredi kartı formatı geçerli."
	return False, "Kredi kartı 13 ile 19 hane arasında olmalı."


def validate_all(data: Dict[str, str]) -> Dict[str, Dict[str, str | bool]]:
	fields = {
		"email": validate_email,
		"phone": validate_phone,
		"iban": validate_iban,
		"tckn": validate_tckn,
		"credit_card": validate_credit_card,
	}

	results: Dict[str, Dict[str, str | bool]] = {}
	for field_name, validator in fields.items():
		raw_value = (data.get(field_name) or "").strip()
		is_valid, message = validator(raw_value)
		results[field_name] = {
			"value": raw_value,
			"valid": is_valid,
			"message": message,
		}

	return results
