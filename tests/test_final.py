import pytest
from fastapi.testclient import TestClient
from app.main import app
import base64
import os

client = TestClient(app)

def test_integrate_all_success():
    """
    Test the integrated flow including validation, hash, AES encryption, and RSA signature.
    """
    payload = {
        "email": "test@trustmail.com",
        "phone": "+90 555 123 45 67",
        "iban": "TR000000000000000000000000",
        "tckn": "11111111110",
        "credit_card": "4111 1111 1111 1111",
        "password": "SecurePassword123!",
        "password_algorithm": "pbkdf2_sha256",
        "text": "Secret Message for hashing",
        "text_algorithm": "sha256",
        "aes_plaintext": "Message to encrypt",
        "message": "Message to sign"
    }

    response = client.post("/integrate/all", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert data["ok"] is True
    payload = data["data"]
    assert payload["validation"]["all_valid"] is True
    
    # Check password hashing
    assert payload["password_security"] is not None
    assert "password_hash_b64" in payload["password_security"]
    
    # Check integrity
    assert payload["integrity"]["text_hash"] is not None
    
    # Check crypto (AES)
    assert payload["crypto"] is not None
    assert "ciphertext" in payload["crypto"]
    
    # Check signing (RSA)
    assert payload["signing"] is not None
    assert payload["signing"]["signature_valid"] is True
    assert payload["rsa_keys"]["private_key_pem"] is not None

def test_integrate_all_validation_failure():
    """
    Test the integrated flow with invalid regex inputs.
    """
    payload = {
        "email": "invalid-email",
        "phone": "123",
        "iban": "invalid-iban",
        "tckn": "123",
        "credit_card": "123"
    }

    response = client.post("/integrate/all", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert data["ok"] is True # Request succeeded but validation failed
    payload = data["data"]
    assert payload["validation"]["all_valid"] is False
    assert payload["validation"]["results"]["email"]["valid"] is False

def test_integrate_all_hash_match():
    """
    Test if hash matching works in the integrated flow.
    """
    # First, let's get a valid hash for "test text"
    import hashlib
    expected_hash = hashlib.sha256(b"test text").hexdigest()
    
    payload = {
        "text": "test text",
        "text_algorithm": "sha256",
        "expected_hash": expected_hash
    }

    response = client.post("/integrate/all", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert data["data"]["integrity"]["hash_match"] is True

def test_invalid_base64_in_integrate():
    """
    Test invalid salt base64 causes 400 Bad Request error.
    """
    payload = {
        "password": "SecurePassword123!",
        "salt_b64": "invalid_base64!!"
    }
    
    response = client.post("/integrate/all", json=payload)
    assert response.status_code == 400
    data = response.json()
    assert data["ok"] is False
    assert "Hatalı Format" in data["error"]
