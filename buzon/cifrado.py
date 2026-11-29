# Algoritmos criptográficos base del sistema, los demás módulos no deben usar cryptography directamente, solo llamar a las funciones de este fichero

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

# parámetros de scrypt, n es lo que más cuesta, r y p se dejan bajos
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


class CryptoError(Exception):
    # error cuando algo no pasa una verificación, los datos se rechazan
    pass


# ---- utilidades ----

def b64e(data: bytes) -> str:
    # convierte datos binarios a texto en Base64 para guardarlos en los JSON.
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    # recupera los datos binarios originales comprobando que el texto sea válido
    return base64.b64decode(text.encode(), validate=True)


def canon(obj) -> bytes:
    # transforma un objeto a un JSON ordenado y sin espacios
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    # devuelve el resumen SHA-256 de los datos en formato texto
    return hashlib.sha256(data).hexdigest()


def _hkdf(ikm: bytes, info: bytes) -> bytes:
    # siempre 32 bytes, info separa los usos así una misma entrada no da la misma clave en dos sitios
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


# ---- contraseñas ----

def derive_key(password: str, salt: bytes) -> bytes:
    # genera una clave de 32 bytes a partir de la contraseña y la sal.
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password.encode())


def hash_password(password: str) -> dict:
    # sal nueva en cada registro
    salt = os.urandom(16)
    return {"alg": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": b64e(salt), "hash": b64e(derive_key(password, salt))}


def verify_password(password: str, rec: dict) -> bool:
    # comprueba si la contraseña coincide con los datos guardados en el registro.
    try:
        kdf = Scrypt(salt=b64d(rec["salt"]), length=32, n=rec["n"], r=rec["r"], p=rec["p"])
        kdf.verify(password.encode(), b64d(rec["hash"]))  # verify compara sin filtrar tiempo
        return True
    except (InvalidKey, KeyError, ValueError, TypeError):
        return False


# ---- cifrado autenticado ----

def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    # aad se autentica pero no se cifra
    nonce = os.urandom(12)
    return {"nonce": b64e(nonce), "ct": b64e(AESGCM(key).encrypt(nonce, plaintext, aad))}


def aead_decrypt(key: bytes, blob: dict, aad: bytes) -> bytes:
    # descifra los datos con AES-GCM y lanza un error si la clave falla o han sido manipulados
    try:
        return AESGCM(key).decrypt(b64d(blob["nonce"]), b64d(blob["ct"]), aad)
    except (InvalidTag, KeyError, ValueError, TypeError) as exc:
        raise CryptoError("autenticación AEAD fallida: datos manipulados o clave incorrecta") from exc


def protect_bytes(secret: bytes, password: str, aad: bytes) -> dict:
    # cifra datos sensibles con una contraseña y guarda la sal junto al resultado para poder descifrarlos después
    salt = os.urandom(16)
    blob = aead_encrypt(derive_key(password, salt), secret, aad)
    blob["salt"] = b64e(salt)
    return blob


def unprotect_bytes(blob: dict, password: str, aad: bytes) -> bytes:
    # recupera la clave a partir de la contraseña y la sal guardada para descifrar los datos protegidos
    try:
        key = derive_key(password, b64d(blob["salt"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise CryptoError("formato de clave protegida inválido") from exc
    return aead_decrypt(key, blob, aad)


# ---- claves asimétricas ----

def gen_x25519():
    # genera una calve privada y pública en binario de 32 bytes 
    k = x25519.X25519PrivateKey.generate()
    return (k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def gen_ed25519():
    # genera una clave privada y pública 
    k = x25519 and ed25519.Ed25519PrivateKey.generate()
    return (k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def wrap_key(recipient_pub: bytes, secret: bytes, aad: bytes) -> dict:
    try:
        # cifra una clave para un destinatario usando una clave temporal y añade la clave pública necesaria para abrirlo
        eph = x25519.X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(recipient_pub))
    except ValueError as exc:
        raise CryptoError("clave pública inválida") from exc
    key = _hkdf(shared, b"buzon/v1/wrap|" + eph_pub + recipient_pub)
    blob = aead_encrypt(key, secret, aad)
    blob["eph"] = b64e(eph_pub)  
    return blob


def unwrap_key(priv: bytes, blob: dict, aad: bytes) -> bytes:
    # descifra una clave usando la clave privada y la clave pública temporal
    try:
        me = x25519.X25519PrivateKey.from_private_bytes(priv)
        my_pub = me.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        eph_pub = b64d(blob["eph"])
        shared = me.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    except (ValueError, KeyError, TypeError) as exc:
        raise CryptoError("clave envuelta inválida") from exc
    return aead_decrypt(_hkdf(shared, b"buzon/v1/wrap|" + eph_pub + my_pub), blob, aad)


def sign(priv: bytes, message: bytes) -> bytes:
    # firma digitalmente un mensaje usando una clave privada
    return ed25519.Ed25519PrivateKey.from_private_bytes(priv).sign(message)


def verify_signature(pub: bytes, message: bytes, signature: bytes) -> bool:
    # comprueba si una firma Ed25519 es válida para un mensaje usando la clave pública
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---- código de seguimiento ----

def new_tracking_code() -> bytes:
    # eenera un código de seguimiento aleatorio de 16 bytes
    return secrets.token_bytes(16)  


def format_code(code: bytes) -> str:
    # convierte el código a texto legibile en Base32 separadolo en bloques de 4 caracteres
    text = base64.b32encode(code).decode().rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def parse_code(text: str) -> bytes:
    # normaliza antes de decodificar, mayúsculas, sin espacios ni guiones
    clean = "".join(text.upper().split()).replace("-", "")
    try:
        code = base64.b32decode(clean + "=" * (-len(clean) % 8))
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("código de seguimiento con formato inválido") from exc
    if len(code) != 16:
        raise CryptoError("código de seguimiento con formato inválido")
    return code


def tracking_id(code: bytes) -> str:
    # calcula el identificador público en texto a partir del código de seguimiento.
    return sha256_hex(b"buzon/v1/track" + code)


def reply_key(code: bytes) -> bytes:
    # deriva una clave simétrica a partir del código para proteger las respuestas
    return _hkdf(code, b"buzon/v1/reply")


# ---- hmac ----

def hmac_tag(key: bytes, message: bytes) -> str:
    # genera un código de autenticación HMAC-SHA256 para un mensaje.
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def hmac_ok(key: bytes, message: bytes, tag_hex: str) -> bool:
    # comprueba de forma segura si el código HMAC coincide con el del mensaje
    return hmac.compare_digest(hmac_tag(key, message), tag_hex)


# ---- totp ----

def _hotp(secret: bytes, counter: int) -> str:
    # genera un código numérico de 6 dígitos a partir de una clave y un contador 
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    num = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** 6
    return f"{num:06d}"


TOTP_PASO = 90  # 1 minuto y medio por código


def totp_now(secret: bytes, now: float = None, paso: int = TOTP_PASO) -> str:
    # calcula el código temporal TOTP actual dividiendo el tiempo en intervalos de 90 segundos.
    return _hotp(secret, int((time.time() if now is None else now) // paso))


def verify_totp(secret: bytes, code: str, now: float = None,
                window: int = 0, paso: int = TOTP_PASO):

    # comprueba que el código contiene exactamente 6 dígitos ASCII
    if not isinstance(code, str) or len(code) != 6:
        return None

    if not code.isascii() or not code.isdigit():
        return None

    # comprueba si el código TOTP es válido en el intervalo actual
    # y devuelve el contador
    base = int((time.time() if now is None else now) // paso)
    found = None

    for c in range(base - window, base + window + 1):
        if hmac.compare_digest(_hotp(secret, c), code):
            found = c

    return found
