# Lógica de aplicación del buzón, aquí no hay primitivas criptográficas directas, todo se delega en el módulo cifrado

import hmac
import re
import secrets
import time

from . import cifrado as cc
from .registro import AuditLog
from .usuarios import AuthService, BuzonError, Member, cert_message
from .ficheros import Store

# un id válido son 32 caracteres hexadecimales
ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_TEXT = 10_000
# el mismo aviso para un código que no existe, para no dar pistas
NOT_FOUND = "Código de seguimiento no válido"

MAX_ADMIN_FAILS, ADMIN_LOCK_SECONDS = 3, 300


def _check_text(text: str) -> str:
    # quita espacios y comprueba longitud, devuelve el texto limpio
    text = (text or "").strip()
    if not text:
        raise BuzonError("el texto no puede estar vacío")
    if len(text) > MAX_TEXT:
        raise BuzonError(f"el texto supera {MAX_TEXT} caracteres")
    return text


class Buzon:
    # clase principal, tiene el almacén, el registro y la autenticación

    def __init__(self, data_dir):
        self.store = Store(data_dir)
        self.log = AuditLog(self.store)
        self.auth = AuthService(self.store, self.log)

    # ---- sistema ----

    def check_passphrase(self, passphrase: str):
        # la frase de paso del sistema debe tener las mismas caracteristicas que la contraseña de usuario
        try:
            self.auth.check_password("", passphrase)
        except BuzonError as exc:
            raise BuzonError(str(exc).replace("contraseña débil", "frase de paso débil")) from exc
        
    def check_admin_password(self, password: str, passphrase: str = None):
        # comprueba que la contraseña de administración cumple las reglas y es distinta de la frase del sistema
        try:
            self.auth.check_password("", password)
        except BuzonError as exc:
            raise BuzonError(str(exc).replace("contraseña débil", "contraseña de administración débil")) from exc
        if passphrase is not None and password == passphrase:
            raise BuzonError("la contraseña de administración debe ser distinta de la frase de paso del sistema")

    def verify_admin(self, admin_password: str, now: float = None):
        # Comprueba la contraseña de administración 
        ahora = int(time.time() if now is None else now)
        sys_data = self._system()
        record = sys_data.get("admin")
        if record is None:
            raise BuzonError("este sistema no tiene contraseña de administración: borra la carpeta data y créalo de nuevo")

        if ahora < sys_data.get("admin_locked_until", 0):
            self.log.append("admin_blocked", {})
            raise BuzonError("registro bloqueado temporalmente por demasiados intentos fallidos")

        if not cc.verify_password(admin_password, record):
            sys_data["admin_failed"] = sys_data.get("admin_failed", 0) + 1
            bloqueado = sys_data["admin_failed"] >= MAX_ADMIN_FAILS
            if bloqueado:
                sys_data["admin_locked_until"] = ahora + ADMIN_LOCK_SECONDS
                sys_data["admin_failed"] = 0
            self.store.write_json(self.store.system_path, sys_data)
            self.log.append("admin_fail", {})
            if bloqueado:
                self.log.append("admin_locked", {})
                raise BuzonError("Demasiados intentos fallidos: registro bloqueado 5 minutos")
            raise BuzonError("contraseña de administración incorrecta")

        if sys_data.get("admin_failed", 0) != 0:
            sys_data["admin_failed"] = 0
            self.store.write_json(self.store.system_path, sys_data)

    def init(self, passphrase: str, admin_password: str):
        # inicia el sistema por primera vez creando las carpetas, la clave del registro y el par de claves de firma protegido
        if self.store.system_path.exists():
            raise BuzonError("el sistema ya está inicializado")
        self.check_passphrase(passphrase)
        self.check_admin_password(admin_password, passphrase)
        self.store.init_dirs()
        priv, pub = cc.gen_ed25519()
        self.store.create_bytes(self.store.logkey_path, secrets.token_bytes(32))
        self.store.write_json(self.store.system_path, {
            "v": 1, "sign_pub": cc.b64e(pub),
            "sign_priv": cc.protect_bytes(priv, passphrase, b"system-sign"),
            "admin": cc.hash_password(admin_password),
            "admin_failed": 0, "admin_locked_until": 0})
        self.log.append("system_init")

    def _system(self) -> dict:
        # lee system.json
        s = self.store.read_json(self.store.system_path)
        if s is None:
            raise BuzonError("sistema sin inicializar (ejecuta 'init')")
        return s

    def unlock_system(self, passphrase: str) -> bytes:
        # descifra y devuelve la clave privada de firma del sistema usando la frase de paso
        try:
            return cc.unprotect_bytes(self._system()["sign_priv"], passphrase, b"system-sign")
        except cc.CryptoError as exc:
            raise BuzonError("frase de paso del sistema incorrecta") from exc

    def register_member(self, username: str, password: str, passphrase: str, admin_password: str, use_totp: bool = True):
        # Da de alta a un miembro nuevo y firma sus claves públicas con la clave del sistema
        self.verify_admin(admin_password)
        sys_priv = self.unlock_system(passphrase)  # comprueba la frase; BuzonError si es incorrecta

        def certificar(user, enc_pub, sign_pub):
            return cc.b64e(cc.sign(sys_priv, cert_message(user, enc_pub, sign_pub)))

        return self.auth.register(username, password, use_totp=use_totp, certificar=certificar)

    def _members(self) -> dict:
        # Obtiene las claves públicas de los miembros tras comprobar que su firma del sistema es auténtica
        system_pub = cc.b64d(self._system()["sign_pub"])
        members = self.auth.members_public()
        for name, m in members.items():
            try:
                ok = bool(m["cert"]) and cc.verify_signature(
                    system_pub, cert_message(name, m["enc_pub"], m["sign_pub"]), cc.b64d(m["cert"]))
            except ValueError:
                ok = False
            if not ok:
                raise cc.CryptoError(f"las claves públicas de '{name}' no están certificadas por el sistema "
                                     "(users.json alterado o usuario sin certificar)")
        return members

    # ---- denunciante ----

    def submit(self, text: str, passphrase: str):
        # crea una denuncia cifrada para todos los miembros registrados y devuelve el código de seguimiento y el recibo firmado.
        text = _check_text(text)
        text = _check_text(text)
        sys_priv = self.unlock_system(passphrase)
        members = self._members()
        if not members:
            raise BuzonError("no hay miembros del comité registrados")
        rid = secrets.token_hex(16)
        created = int(time.time())
        meta = cc.canon({"v": 1, "id": rid, "created": created})
        # clave de datos nueva para cada denuncia
        data_key = secrets.token_bytes(32)
        code = cc.new_tracking_code()
        rkey = cc.reply_key(code)
        body = cc.aead_encrypt(data_key, text.encode(), meta)
        # la clave de datos se cifra para cada miembro con su clave pública
        wraps = {u: cc.wrap_key(p["enc_pub"], data_key, meta + b"|data|" + u.encode())
                 for u, p in members.items()}
        # la clave de datos respuestas se cifra igual, pero con otro AAD para que no se puedan intercambiar
        rwraps = {u: cc.wrap_key(p["enc_pub"], rkey, meta + b"|reply|" + u.encode())
                  for u, p in members.items()}
        # recibo: id, fecha y hash del cifrado, firmado por el sistema
        body_hash = cc.sha256_hex(cc.canon(body))
        receipt = {"id": rid, "created": created, "hash": body_hash}
        receipt["sig"] = cc.b64e(cc.sign(sys_priv, cc.canon({k: receipt[k] for k in ("id", "created", "hash")})))
        report = {"v": 1, "id": rid, "created": created, "tracking_id": cc.tracking_id(code),
                  "body": body, "wraps": wraps, "reply_wraps": rwraps,
                  "receipt_sig": receipt["sig"], "replies": []}
        self.store.create_json(self.store.reports / f"{rid}.json", report)  
        self.log.append("report_submitted", {"id": rid})
        return cc.format_code(code), receipt

    def verify_receipt(self, receipt: dict) -> bool:
        # mira la firma del recibo y si la denuncia está, que el hash siga cuadrando
        try:
            msg = cc.canon({k: receipt[k] for k in ("id", "created", "hash")})
            ok = cc.verify_signature(cc.b64d(self._system()["sign_pub"]), msg, cc.b64d(receipt["sig"]))
        except (KeyError, ValueError, TypeError):
            return False
        if ok:  # la firma es correcta la denuncia existe y su heulla coincide
            rid = str(receipt["id"])
            if not ID_RE.match(rid):
                return False
            report = self._load(rid)
            if report is None:
                raise BuzonError("la firma del recibo es correcta, pero la denuncia ya no existe")
            ok = cc.sha256_hex(cc.canon(report["body"])) == receipt["hash"]
        return ok

    def check(self, code_text: str):
        # busca la denuncia mediante el código de seguimiento, verifica la firma de cada respuesta y las devuelve descifradas
        code = cc.parse_code(code_text)
        tid = cc.tracking_id(code)
        report = next((r for r in self._all() if hmac.compare_digest(r["tracking_id"], tid)), None)
        if report is None:
            raise BuzonError(NOT_FOUND)
        rkey, pubs, out = cc.reply_key(code), self._members(), []
        for i, rep in enumerate(report["replies"], 1):
            # el numero de orden va en el AAD, así se detectan respuestas repetidas o cambiadas de sitio
            aad = cc.canon({"v": 1, "id": report["id"], "seq": i, "tid": tid})
            if rep.get("seq") != i or rep.get("author") not in pubs:
                raise cc.CryptoError(f"respuesta {i} inválida: repetida, reordenada o autor desconocido")
            text = cc.aead_decrypt(rkey, rep["body"], aad)
            if not cc.verify_signature(pubs[rep["author"]]["sign_pub"], self._reply_msg(report["id"], rep),
                                       cc.b64d(rep["sig"])):
                raise cc.CryptoError(f"respuesta {i} inválida: firma incorrecta")
            out.append({"seq": i, "author": rep["author"], "created": rep["created"], "text": text.decode()})
        return out

    # ---- comité ----

    def list_reports(self):
        # id, fecha y número de respuestas, ordenado por fecha
        return [(r["id"], r["created"], len(r["replies"])) for r in sorted(self._all(), key=lambda r: r["created"])]

    def read_report(self, member: Member, rid: str) -> str:
        # un miembro descifra una denuncia
        report = self._need(rid)
        if member.username not in report["wraps"]:
            raise BuzonError("no tienes acceso a esta denuncia")
        meta = cc.canon({"v": 1, "id": report["id"], "created": report["created"]})
        # la copia de la clave de datos se abre con la privada del miembro
        key = cc.unwrap_key(member.enc_priv, report["wraps"][member.username],
                            meta + b"|data|" + member.username.encode())
        text = cc.aead_decrypt(key, report["body"], meta)
        # se vuelve a verificar la firma del recibo sobre el cuerpo que hay en disco
        msg = cc.canon({"id": report["id"], "created": report["created"],
                        "hash": cc.sha256_hex(cc.canon(report["body"]))})
        if not cc.verify_signature(cc.b64d(self._system()["sign_pub"]), msg, cc.b64d(report["receipt_sig"])):
            raise cc.CryptoError("el recibo firmado del sistema no verifica: denuncia alterada")
        self.log.append("report_read", {"id": rid, "by": member.username})
        return text.decode()

    def reply(self, member: Member, rid: str, text: str):
        # añade una respuesta cifrada y firmada, devuelve el número de orden
        text = _check_text(text)
        report = self._need(rid)
        if member.username not in report["reply_wraps"]:
            raise BuzonError("no tienes acceso a esta denuncia")
        meta = cc.canon({"v": 1, "id": report["id"], "created": report["created"]})
        # la clave de respuestas también va cifrada por miembro
        rkey = cc.unwrap_key(member.enc_priv, report["reply_wraps"][member.username],
                             meta + b"|reply|" + member.username.encode())
        seq = len(report["replies"]) + 1
        aad = cc.canon({"v": 1, "id": report["id"], "seq": seq, "tid": report["tracking_id"]})
        rep = {"seq": seq, "author": member.username, "created": int(time.time()),
               "body": cc.aead_encrypt(rkey, text.encode(), aad)}
        # firma la clave de firma del miembro
        rep["sig"] = cc.b64e(cc.sign(member.sign_priv, self._reply_msg(report["id"], rep)))
        report["replies"].append(rep)
        self.store.write_json(self.store.reports / f"{rid}.json", report)
        self.log.append("report_replied", {"id": rid, "by": member.username, "seq": seq})
        return seq

    # ---- auxiliares ----

    @staticmethod
    def _reply_msg(rid, rep) -> bytes:
        # qué campos de la respuesta entran en la firma
        return cc.canon({"id": rid, "seq": rep["seq"], "author": rep["author"], "created": rep["created"],
                         "hash": cc.sha256_hex(cc.canon(rep["body"]))})

    def _load(self, rid: str):
        # carga una denuncia devuelve None si no hay fichero
        if not ID_RE.match(rid or ""): 
            raise BuzonError("identificador de denuncia inválido")
        return self.store.read_json(self.store.reports / f"{rid}.json")

    def _need(self, rid: str) -> dict:
        # carga una denuncia devuelve None si no hay fichero, falla si no existe
        report = self._load(rid)
        if report is None:
            raise BuzonError("la denuncia no existe")
        return report

    def _all(self):
        # carga y devuelve una lista con todas las denuncias guardadas en la carpeta de reportes
        if not self.store.reports.exists():
            return []
        return [self.store.read_json(p) for p in self.store.reports.glob("*.json")]
