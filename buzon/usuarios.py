# alta e inicio de sesion de los miembros del comite
# contrasena con scrypt y si se activa codigo de un solo uso como segunda verificacion

import re
import secrets
import time
from base64 import b32encode
from dataclasses import dataclass

from . import cifrado as cc

# 3-32, minusculas, numeros y guion bajo
USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")
MIN_PASSWORD = 12
# con 5 fallos seguidos la cuenta se bloquea 5 minutos
MAX_FAILS, LOCK_SECONDS = 5, 300


class BuzonError(Exception):
   # excepción base del sistema mostrada en la interfaz de usuario
    pass


class AuthError(BuzonError):
    # credenciales icorrectas
    pass


class AccountLockedError(AuthError):
    # Notifica el bloqueo de cuenta, no permite reintentos
    pass

def cert_message(username: str, enc_pub: bytes, sign_pub: bytes) -> bytes:
    """Datos que firma el sistema para certificar las claves públicas de un miembro."""
    return cc.canon({"tipo": "buzon/cert-miembro/v1", "user": username,
                     "enc_pub": cc.b64e(enc_pub), "sign_pub": cc.b64e(sign_pub)})

@dataclass
class Member:
    # guarda en memoria el usuario y sus claves privadas desencriptadas durante la sesión
    username: str
    enc_priv: bytes    # x25519, abre las denuncias
    sign_priv: bytes   # ed25519, firma las respuestas


class AuthService:

    def __init__(self, store, log):
        # guarda las referencias al almacenamiento de archivos y al registro de auditoría
        self.store, self.log = store, log

    def _users(self) -> dict:
        # carga y devuelve el diccionario de usuarios registrados o uno vacío si aún no existe el archivo.
        return self.store.read_json(self.store.users_path, {})

    def members_public(self) -> dict:
        # devuelve las claves públicas activas necesarias para el cifrado híbrido y la verificación en 'submit'
        return {name: {"enc_pub": cc.b64d(u["enc_pub"]), "sign_pub": cc.b64d(u["sign_pub"]), "cert": u.get("cert")}
                for name, u in self._users().items()}

    def user_exists(self, username: str) -> bool:
        # comprueba si el nombre de usuario ya está registrado en el sistema
        return username in self._users()

    def has_totp(self, username: str) -> bool:
        #  verifica que el usuario exista y tenga la clave TOTP asignada
        u = self._users().get(username)
        return bool(u and u.get("totp") is not None)

    def check_username(self, username: str):
        # valida que el nombre de usuario cumpla el formato permitido y que no esté repetido
        if not USER_RE.match(username or ""):
            raise BuzonError("usuario inválido (3-32 caracteres: solo minúsculas, números y _)")
        if username in self._users():
            raise BuzonError("el usuario ya existe")

    def check_password(self, username: str, password: str):
        # revisa que la contraseña de usario tenga longitud mínima, cumpla con los requuisitos y nada de datos personales
        faltan = []
        if len(password) < MIN_PASSWORD:
            faltan.append(f"mínimo {MIN_PASSWORD} caracteres")
        if username and username in password.lower():
            faltan.append("no puede contener el nombre de usuario")
        if not any(c.isupper() for c in password):
            faltan.append("una mayúscula")
        if not any(c.isdigit() for c in password):
            faltan.append("un número")
        if not any(not c.isalnum() and not c.isspace() for c in password):
            faltan.append("un símbolo (. , ? ¿ ! - _ ...)")
        if faltan:
            raise BuzonError("contraseña débil, no cumple: " + ", ".join(faltan))

    def register(self, username: str, password: str, use_totp: bool = True, certificar=None):
        # registra un nuevo miembro, crea sus claves de cifrado y firma protegidas con su contraseña y devuelve la clave TOTP.
        self.check_username(username)
        self.check_password(username, password)
        users = self._users()
        otp_secret = secrets.token_bytes(20) if use_totp else None
        # generación de pares asimétricos independientes intercambio de claves y firma digital
        enc_priv, enc_pub = cc.gen_x25519()
        sign_priv, sign_pub = cc.gen_ed25519()
        u = username.encode()
        # la calve TOTP y las claves privadas van cifradas con la contrasena
        # etiqueta AAD, evita sustituir o intercambiar tipos de claves durante el descifrado
        users[username] = {
            "pw": cc.hash_password(password),
            "totp": cc.protect_bytes(otp_secret, password, b"totp|" + u) if use_totp else None,
            "enc_priv": cc.protect_bytes(enc_priv, password, b"enc|" + u),
            "enc_pub": cc.b64e(enc_pub),
            "sign_priv": cc.protect_bytes(sign_priv, password, b"sign|" + u),
            "cert": certificar(username, enc_pub, sign_pub) if certificar else None,
            "sign_pub": cc.b64e(sign_pub),
            # reinicia el contador de intentos fallidos a 0 
            "failed": 0, "locked_until": 0, "last_totp": 0,
        }
        self.store.write_json(self.store.users_path, users)
        self.log.append("member_registered", {"user": username})
        return b32encode(otp_secret).decode() if use_totp else None

    def authenticate(self, username: str, password: str, otp: str, now: float = None, solo_contrasena: bool = False) -> Member:
        # Comprueba si el usuario existe y si no tiene la cuenta bloqueada antes de validar su contraseña y código temporal
        now = int(time.time() if now is None else now)
        users = self._users()
        u = users.get(username)
        if u is None:
            self.log.append("login_fail", {"user": str(username)[:32], "motivo": "usuario_inexistente"})
            raise AuthError("Usuario no encontrado")
        # si se bloquea no se comprueba nada mas
        if now < u["locked_until"]:
            self.log.append("login_blocked", {"user": username})
            raise AccountLockedError("Cuenta bloqueada temporalmente por demasiados intentos")

        def fail(motivo, mensaje):
            # sube el contador y escribe, si es el quinto se bloquea bloquea
            u["failed"] += 1
            locked = u["failed"] >= MAX_FAILS
            if locked:
                u["locked_until"], u["failed"] = now + LOCK_SECONDS, 0
            self.store.write_json(self.store.users_path, users)
            self.log.append("login_fail", {"user": username, "motivo": motivo})
            if locked:
                self.log.append("account_locked", {"user": username})
                raise AccountLockedError("Demasiados intentos fallidos, cuenta bloqueada 5 minutos")
            raise AuthError(mensaje)

        if not cc.verify_password(password, u["pw"]):
            fail("password", "Contraseña incorrecta")
        if solo_contrasena:  # primer paso del login: solo se comprueba la contraseña
            return None
        name = username.encode()
        counter = u["last_totp"]
        if u.get("totp") is not None:
            try:
                # la misma contrasena abre la clave
                secret = cc.unprotect_bytes(u["totp"], password, b"totp|" + name)
            except cc.CryptoError:
                fail("password", "Contraseña incorrecta")
            counter = cc.verify_totp(secret, otp, now=now)
            if counter is None or counter <= u["last_totp"]:
                fail("totp", "Código del móvil incorrecto, caducado o ya usado")
        member = Member(username,
                        cc.unprotect_bytes(u["enc_priv"], password, b"enc|" + name),
                        cc.unprotect_bytes(u["sign_priv"], password, b"sign|" + name))
        u["failed"], u["last_totp"] = 0, counter
        self.store.write_json(self.store.users_path, users)
        self.log.append("login_ok", {"user": username})
        return member
