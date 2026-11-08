"""Operaciones criptográficas. Es el ÚNICO módulo que usa primitivas de `cryptography`.

Algoritmos:
  - Contraseñas / KDF:   scrypt (N=2^15, r=8, p=1, sal 128 bits, salida 256 bits)
  - Cifrado autenticado: AES-256-GCM (nonce 96 bits aleatorio, nuevo en cada cifrado)
  - Cifrado híbrido:     X25519 (ECDH efímero) + HKDF-SHA256 + AES-256-GCM
  - Firma digital:       Ed25519
  - MAC:                 HMAC-SHA256 (para el registro de auditoría)
  - TOTP:                RFC 6238 (HMAC-SHA1, 6 dígitos, 30 s)
Toda la aleatoriedad procede de os.urandom / secrets (CSPRNG del sistema operativo).
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import struct
import time

from cryptography.exceptions import InvalidKey, InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat)

# Parámetros de coste de scrypt (más alto = más lento de atacar)
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


class CryptoError(Exception):
    """Fallo de verificación (tag, firma, MAC...). Los datos deben RECHAZARSE."""
    # Error propio: se lanza cuando algo no pasa la verificación


# Utilidades
def b64e(data: bytes) -> str:
    # bytes -> texto base64 (para guardar en JSON)
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    # texto base64 -> bytes; validate=True rechaza caracteres inválidos
    return base64.b64decode(text.encode(), validate=True)


def canon(obj) -> bytes:
    """JSON canónico (determinista) para firmar/MACear/usar como AAD."""
    # sort_keys y sin espacios: mismo objeto = mismos bytes siempre
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    # Hash SHA-256 en hexadecimal
    return hashlib.sha256(data).hexdigest()


def _hkdf(ikm: bytes, info: bytes) -> bytes:
    # Deriva una clave de 32 bytes; "info" separa usos distintos de la misma entrada
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


# Contraseñas
def derive_key(password: str, salt: bytes) -> bytes:
    # Contraseña + sal -> clave de 256 bits (misma entrada, misma clave)
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password.encode())


def hash_password(password: str) -> dict:
    # Sal nueva por contraseña; se guardan también los parámetros usados
    salt = os.urandom(16)
    return {"alg": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": b64e(salt), "hash": b64e(derive_key(password, salt))}


def verify_password(password: str, rec: dict) -> bool:
    try:
        # Usa los parámetros guardados en el registro, no los actuales
        kdf = Scrypt(salt=b64d(rec["salt"]), length=32, n=rec["n"], r=rec["r"], p=rec["p"])
        kdf.verify(password.encode(), b64d(rec["hash"]))  # comparación en tiempo constante
        return True
    except (InvalidKey, KeyError, ValueError, TypeError):
        # Contraseña incorrecta o registro malformado: ambos dan False
        return False


# Cifrado autenticado (AEAD)
def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    # aad = datos que se autentican pero no se cifran (ligan el cifrado a su contexto)
    nonce = os.urandom(12)  # 96 bits aleatorios; clave de datos nueva por denuncia
    return {"nonce": b64e(nonce), "ct": b64e(AESGCM(key).encrypt(nonce, plaintext, aad))}


def aead_decrypt(key: bytes, blob: dict, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(b64d(blob["nonce"]), b64d(blob["ct"]), aad)
    except (InvalidTag, KeyError, ValueError, TypeError) as exc:
        # Cualquier cambio en datos, aad o clave acaba aquí
        raise CryptoError("autenticación AEAD fallida: datos manipulados o clave incorrecta") from exc


def protect_bytes(secret: bytes, password: str, aad: bytes) -> dict:
    """Cifra un secreto (clave privada, secreto TOTP) con una clave derivada de la contraseña."""
    # Sal propia: la clave de cifrado sale de la contraseña, no se guarda
    salt = os.urandom(16)
    blob = aead_encrypt(derive_key(password, salt), secret, aad)
    blob["salt"] = b64e(salt)  # hace falta para volver a derivar la clave
    return blob


def unprotect_bytes(blob: dict, password: str, aad: bytes) -> bytes:
    try:
        # Rederiva la clave con la sal guardada
        key = derive_key(password, b64d(blob["salt"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise CryptoError("formato de clave protegida inválido") from exc
    return aead_decrypt(key, blob, aad)


# Claves asimétricas
def gen_x25519():
    # Par de claves para cifrar; devuelve (privada, pública) en bytes crudos
    k = x25519.X25519PrivateKey.generate()
    return (k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def gen_ed25519():
    # Par de claves para firmar; devuelve (privada, pública)
    k = ed25519.Ed25519PrivateKey.generate()
    return (k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def wrap_key(recipient_pub: bytes, secret: bytes, aad: bytes) -> dict:
    """Cifrado híbrido tipo ECIES: ECDH efímero + HKDF + AES-GCM."""
    try:
        # Clave temporal de un solo uso; solo se guarda su parte pública
        eph = x25519.X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        # Secreto compartido entre la clave temporal y la pública del destinatario
        shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(recipient_pub))
    except ValueError as exc:
        raise CryptoError("clave pública inválida") from exc
    # Las dos claves públicas en "info" atan la clave derivada a esta operación
    key = _hkdf(shared, b"buzon/v1/wrap|" + eph_pub + recipient_pub)
    blob = aead_encrypt(key, secret, aad)
    blob["eph"] = b64e(eph_pub)  # el destinatario la necesita para descifrar
    return blob


def unwrap_key(priv: bytes, blob: dict, aad: bytes) -> bytes:
    try:
        me = x25519.X25519PrivateKey.from_private_bytes(priv)
        my_pub = me.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        eph_pub = b64d(blob["eph"])
        # Mismo secreto compartido que calculó quien cifró
        shared = me.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    except (ValueError, KeyError, TypeError) as exc:
        raise CryptoError("clave envuelta inválida") from exc
    # "info" debe coincidir exactamente con el de wrap_key
    return aead_decrypt(_hkdf(shared, b"buzon/v1/wrap|" + eph_pub + my_pub), blob, aad)


def sign(priv: bytes, message: bytes) -> bytes:
    # Firma el mensaje con la clave privada Ed25519
    return ed25519.Ed25519PrivateKey.from_private_bytes(priv).sign(message)


def verify_signature(pub: bytes, message: bytes, signature: bytes) -> bool:
    try:
        # verify lanza excepción si la firma no es válida
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# Código de seguimiento
def new_tracking_code() -> bytes:
    # Genera un código de seguimiento aleatorio
    return secrets.token_bytes(16)  # 128 bits de entropía


def format_code(code: bytes) -> str:
    # Base32 sin relleno, en grupos de 4 separados por guiones (más fácil de copiar)
    text = base64.b32encode(code).decode().rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def parse_code(text: str) -> bytes:
    # Quita espacios y guiones, y pasa a mayúsculas
    clean = "".join(text.upper().split()).replace("-", "")
    try:
        # Repone el relleno "=" que quitó format_code
        code = base64.b32decode(clean + "=" * (-len(clean) % 8))
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("código de seguimiento con formato inválido") from exc
    if len(code) != 16:
        raise CryptoError("código de seguimiento con formato inválido")
    return code


def tracking_id(code: bytes) -> str:
    """Identificador público derivado del código. Con 128 bits de entropía basta SHA-256."""
    # Es público: no permite sacar el código original
    return sha256_hex(b"buzon/v1/track" + code)


def reply_key(code: bytes) -> bytes:
    # Clave para las respuestas, derivada del código (solo la tiene quien conoce el código)
    return _hkdf(code, b"buzon/v1/reply")


# HMAC
def hmac_tag(key: bytes, message: bytes) -> str:
    # Calcula el HMAC-SHA256 del mensaje con la clave
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def hmac_ok(key: bytes, message: bytes, tag_hex: str) -> bool:
    # compare_digest: comparación en tiempo constante
    return hmac.compare_digest(hmac_tag(key, message), tag_hex)


# TOTP (códigos temporales)
def _hotp(secret: bytes, counter: int) -> str:
    # HMAC-SHA1 del contador (8 bytes big-endian)
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    # Truncado dinámico: el último nibble marca desde dónde leer 4 bytes
    off = digest[-1] & 0x0F
    # Se quita el bit de signo y se queda con 6 dígitos
    num = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** 6
    return f"{num:06d}"

TOTP_PASO = 90  # segundos de validez de cada código (1 min 30 s). calculador.py debe usar el mismo valor.


def totp_now(secret: bytes, now: float = None, paso: int = TOTP_PASO) -> str:
    # Contador = tiempo actual // paso
    return _hotp(secret, int((time.time() if now is None else now) // paso))


def verify_totp(secret: bytes, code: str, now: float = None, window: int = 0, paso: int = TOTP_PASO):
    """Devuelve el contador TOTP que coincide (para impedir reutilización) o None."""
    base = int((time.time() if now is None else now) // paso)
    found = None
    # window = cuántos pasos antes/después se aceptan (tolerancia de reloj)
    for c in range(base - window, base + window + 1):
        # No se corta al encontrar: así el tiempo no revela cuál coincidió
        if hmac.compare_digest(_hotp(secret, c), str(code)):
            found = c
    return found