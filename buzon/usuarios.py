"""Registro y autenticación del comité: contraseña (scrypt) + segundo factor TOTP."""
import re
import secrets
import time
from base64 import b32encode
from dataclasses import dataclass

from . import cifrado as cc

# Usuario: 3-32 caracteres, solo minúsculas, números y _
USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")
MIN_PASSWORD = 12
# Tras 5 fallos seguidos, la cuenta se bloquea 300 s (5 min)
MAX_FAILS, LOCK_SECONDS = 5, 300


class BuzonError(Exception):
    """Error de la aplicación (entrada inválida, permisos...)."""
    # Error base de la aplicación; los demás errores heredan de este


class AuthError(BuzonError):
    # Error de autenticación (usuario, contraseña o código incorrectos)
    pass


class AccountLockedError(AuthError):
    """La cuenta está bloqueada temporalmente por demasiados intentos fallidos."""
    # Subtipo de AuthError: permite tratar el bloqueo aparte


@dataclass
class Member:
    # Miembro con sesión iniciada; sus claves ya están descifradas (solo en memoria)
    username: str
    enc_priv: bytes    # X25519: descifrar denuncias
    sign_priv: bytes   # Ed25519: firmar respuestas




class AuthService:
    # Gestiona el alta y el inicio de sesión de los miembros
    def __init__(self, store, log):
        self.store, self.log = store, log

    def _users(self) -> dict:
        # Lee users.json; si no existe, devuelve un diccionario vacío
        return self.store.read_json(self.store.users_path, {})

    def members_public(self) -> dict:
        # Claves públicas de todos los miembros (las usa submit para cifrar)
        return {name: {"enc_pub": cc.b64d(u["enc_pub"]), "sign_pub": cc.b64d(u["sign_pub"])}
                for name, u in self._users().items()}

    def user_exists(self, username: str) -> bool:
        # Comprueba si el usuario está registrado
        return username in self._users()

    def has_totp(self, username: str) -> bool:
        """True si el usuario tiene activado el segundo factor (código del móvil)."""
        # totp vale None cuando no se activó el segundo factor
        u = self._users().get(username)
        return bool(u and u.get("totp") is not None)

    def check_username(self, username: str):
        """Valida el nombre de usuario (formato y que no exista ya)."""
        if not USER_RE.match(username or ""):
            raise BuzonError("usuario inválido (3-32 caracteres: solo minúsculas, números y _)")
        if username in self._users():
            raise BuzonError("el usuario ya existe")

    def check_password(self, username: str, password: str):
        """Valida la política de contraseñas."""
        # Mínimo 12 caracteres y que no contenga el nombre de usuario
        if len(password) < MIN_PASSWORD or username in password.lower():
            raise BuzonError(f"contraseña débil: mínimo {MIN_PASSWORD} caracteres y sin el nombre de usuario")

    def register(self, username: str, password: str, use_totp: bool = True):
        """Crea un miembro del comité.

        Devuelve el secreto TOTP en Base32 (se muestra una sola vez) o None si no se activa
        el segundo factor (la contraseña es el mínimo que pide el enunciado).
        """
        self.check_username(username)
        self.check_password(username, password)
        users = self._users()
        # Secreto TOTP aleatorio de 20 bytes (solo si se activa el segundo factor)
        otp_secret = secrets.token_bytes(20) if use_totp else None
        # Un par de claves para cifrar y otro para firmar
        enc_priv, enc_pub = cc.gen_x25519()
        sign_priv, sign_pub = cc.gen_ed25519()
        u = username.encode()
        # Las claves privadas y el secreto TOTP se guardan cifrados con la contraseña
        # El prefijo del AAD (totp|, enc|, sign|) ata cada dato a su usuario y a su uso
        users[username] = {
            "pw": cc.hash_password(password),
            "totp": cc.protect_bytes(otp_secret, password, b"totp|" + u) if use_totp else None,
            "enc_priv": cc.protect_bytes(enc_priv, password, b"enc|" + u),
            "enc_pub": cc.b64e(enc_pub),
            "sign_priv": cc.protect_bytes(sign_priv, password, b"sign|" + u),
            "sign_pub": cc.b64e(sign_pub),
            # failed: intentos fallidos | locked_until: fin del bloqueo | last_totp: último código usado
            "failed": 0, "locked_until": 0, "last_totp": 0,
        }
        self.store.write_json(self.store.users_path, users)
        self.log.append("member_registered", {"user": username})
        return b32encode(otp_secret).decode() if use_totp else None

    def authenticate(self, username: str, password: str, otp: str, now: float = None) -> Member:
        # Valida usuario, contraseña y TOTP; devuelve el Member con sus claves descifradas
        now = int(time.time() if now is None else now)
        users = self._users()
        u = users.get(username)
        if u is None:
            self.log.append("login_fail", {"user": str(username)[:32], "motivo": "usuario_inexistente"})
            raise AuthError("Usuario no encontrado")
        # Si la cuenta sigue bloqueada, se rechaza sin comprobar nada más
        if now < u["locked_until"]:
            self.log.append("login_blocked", {"user": username})
            raise AccountLockedError("Cuenta bloqueada temporalmente por demasiados intentos")

        def fail(motivo, mensaje):
            # Cuenta el fallo; al llegar a MAX_FAILS bloquea la cuenta y reinicia el contador
            u["failed"] += 1
            locked = u["failed"] >= MAX_FAILS
            if locked:
                u["locked_until"], u["failed"] = now + LOCK_SECONDS, 0
            self.store.write_json(self.store.users_path, users)
            self.log.append("login_fail", {"user": username, "motivo": motivo})
            if locked:
                self.log.append("account_locked", {"user": username})
                raise AccountLockedError("Demasiados intentos fallidos: cuenta bloqueada 5 minutos")
            raise AuthError(mensaje)

        if not cc.verify_password(password, u["pw"]):
            fail("password", "Contraseña incorrecta")
        name = username.encode()
        counter = u["last_totp"]
        if u.get("totp") is not None:  # segundo factor activado para este usuario
            try:
                # La contraseña también es la clave que abre el secreto TOTP
                secret = cc.unprotect_bytes(u["totp"], password, b"totp|" + name)
            except cc.CryptoError:
                fail("password", "Contraseña incorrecta")
            counter = cc.verify_totp(secret, otp, now=now)
            # Un contador menor o igual al último usado es un código reutilizado
            if counter is None or counter <= u["last_totp"]:  # TOTP erróneo o REUTILIZADO
                fail("totp", "Código del móvil incorrecto, caducado o ya usado")
        # Todo correcto: descifra las claves privadas del miembro
        member = Member(username,
                        cc.unprotect_bytes(u["enc_priv"], password, b"enc|" + name),
                        cc.unprotect_bytes(u["sign_priv"], password, b"sign|" + name))
        # Reinicia los fallos y guarda el último contador TOTP usado
        u["failed"], u["last_totp"] = 0, counter
        self.store.write_json(self.store.users_path, users)
        self.log.append("login_ok", {"user": username})
        return member