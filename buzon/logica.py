"""Lógica de aplicación del buzón (sin primitivas criptográficas directas)."""
import hmac
import re
import secrets
import time

from . import cifrado as cc
from .registro import AuditLog
from .usuarios import AuthService, BuzonError, Member
from .ficheros import Store

# Un id válido son 32 caracteres hexadecimales
ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_TEXT = 10_000
# Mensaje único para código inexistente (no revela si el código existe o no)
NOT_FOUND = "Código de seguimiento no válido"


def _check_text(text: str) -> str:
    # Limpia el texto y valida que no esté vacío ni sea demasiado largo
    text = (text or "").strip()
    if not text:
        raise BuzonError("el texto no puede estar vacío")
    if len(text) > MAX_TEXT:
        raise BuzonError(f"el texto supera {MAX_TEXT} caracteres")
    return text


class Buzon:
    # Clase principal: junta almacén, registro de auditoría y autenticación
    def __init__(self, data_dir):
        self.store = Store(data_dir)
        self.log = AuditLog(self.store)
        self.auth = AuthService(self.store, self.log)

    # Sistema
    def init(self, passphrase: str):
        # Inicializa el sistema: clave de firma, clave del log y ficheros base
        if self.store.system_path.exists():
            raise BuzonError("el sistema ya está inicializado")
        if len(passphrase) < 12:
            raise BuzonError("la frase de paso del sistema debe tener al menos 12 caracteres")
        self.store.init_dirs()
        priv, pub = cc.gen_ed25519()
        # Clave aleatoria para el HMAC del registro de auditoría
        self.store.create_bytes(self.store.logkey_path, secrets.token_bytes(32))
        # La clave privada de firma se guarda cifrada con la frase de paso
        self.store.write_json(self.store.system_path, {
            "v": 1, "sign_pub": cc.b64e(pub),
            "sign_priv": cc.protect_bytes(priv, passphrase, b"system-sign")})
        self.log.append("system_init")

    def _system(self) -> dict:
        # Lee system.json; falla si aún no se ha hecho init
        s = self.store.read_json(self.store.system_path)
        if s is None:
            raise BuzonError("sistema sin inicializar (ejecuta 'init')")
        return s

    def unlock_system(self, passphrase: str) -> bytes:
        # Descifra la clave privada de firma del sistema con la frase de paso
        try:
            return cc.unprotect_bytes(self._system()["sign_priv"], passphrase, b"system-sign")
        except cc.CryptoError as exc:
            raise BuzonError("frase de paso del sistema incorrecta") from exc

    # Denunciante
    def submit(self, text: str, passphrase: str):
        # Registra una denuncia: la cifra para cada miembro y devuelve (código, recibo)
        text = _check_text(text)
        sys_priv = self.unlock_system(passphrase)
        members = self.auth.members_public()
        if not members:
            raise BuzonError("no hay miembros del comité registrados")
        rid = secrets.token_hex(16)
        created = int(time.time())
        # meta se usa como AAD: ata el cifrado a este id y fecha
        meta = cc.canon({"v": 1, "id": rid, "created": created})
        # Clave de datos nueva para esta denuncia
        data_key = secrets.token_bytes(32)
        code = cc.new_tracking_code()
        rkey = cc.reply_key(code)
        body = cc.aead_encrypt(data_key, text.encode(), meta)
        # La clave de datos se cifra para cada miembro con su clave pública
        wraps = {u: cc.wrap_key(p["enc_pub"], data_key, meta + b"|data|" + u.encode())
                 for u, p in members.items()}
        # Igual con la clave de respuestas: así el comité puede responder al denunciante
        rwraps = {u: cc.wrap_key(p["enc_pub"], rkey, meta + b"|reply|" + u.encode())
                  for u, p in members.items()}
        # Recibo: id, fecha y hash del contenido cifrado, firmado por el sistema
        body_hash = cc.sha256_hex(cc.canon(body))
        receipt = {"id": rid, "created": created, "hash": body_hash}
        receipt["sig"] = cc.b64e(cc.sign(sys_priv, cc.canon({k: receipt[k] for k in ("id", "created", "hash")})))
        # Solo se guarda tracking_id (público), nunca el código en sí
        report = {"v": 1, "id": rid, "created": created, "tracking_id": cc.tracking_id(code),
                  "body": body, "wraps": wraps, "reply_wraps": rwraps,
                  "receipt_sig": receipt["sig"], "replies": []}
        self.store.create_json(self.store.reports / f"{rid}.json", report)  # exclusivo: no repite IDs
        self.log.append("report_submitted", {"id": rid})
        return cc.format_code(code), receipt

    def verify_receipt(self, receipt: dict) -> bool:
        # Comprueba la firma del recibo y, si la denuncia existe, que no ha cambiado
        try:
            msg = cc.canon({k: receipt[k] for k in ("id", "created", "hash")})
            ok = cc.verify_signature(cc.b64d(self._system()["sign_pub"]), msg, cc.b64d(receipt["sig"]))
        except (KeyError, ValueError, TypeError):
            # Recibo malformado = inválido
            return False
        # Solo busca la denuncia si la firma es válida y el id tiene formato correcto
        report = self._load(receipt.get("id", "")) if ok and ID_RE.match(str(receipt.get("id", ""))) else None
        if ok and report is not None:  # si la denuncia existe, el hash debe seguir coincidiendo
            ok = cc.sha256_hex(cc.canon(report["body"])) == receipt["hash"]
        return ok

    def check(self, code_text: str):
        """El denunciante consulta las respuestas con su código. Verifica AEAD y firmas."""
        # Localiza la denuncia comparando el tracking_id derivado del código
        code = cc.parse_code(code_text)
        tid = cc.tracking_id(code)
        report = next((r for r in self._all() if hmac.compare_digest(r["tracking_id"], tid)), None)
        if report is None:
            raise BuzonError(NOT_FOUND)
        rkey, pubs, out = cc.reply_key(code), self.auth.members_public(), []
        for i, rep in enumerate(report["replies"], 1):
            # AAD con el número de orden: detecta respuestas repetidas o reordenadas
            aad = cc.canon({"v": 1, "id": report["id"], "seq": i, "tid": tid})
            if rep.get("seq") != i or rep.get("author") not in pubs:
                raise cc.CryptoError(f"respuesta {i} inválida: repetida, reordenada o autor desconocido")
            text = cc.aead_decrypt(rkey, rep["body"], aad)
            # Comprueba que la respuesta la firmó el miembro indicado como autor
            if not cc.verify_signature(pubs[rep["author"]]["sign_pub"], self._reply_msg(report["id"], rep),
                                       cc.b64d(rep["sig"])):
                raise cc.CryptoError(f"respuesta {i} inválida: firma incorrecta")
            out.append({"seq": i, "author": rep["author"], "created": rep["created"], "text": text.decode()})
        return out

    # Comité
    def list_reports(self):
        # Devuelve (id, fecha, nº de respuestas) ordenado por fecha
        return [(r["id"], r["created"], len(r["replies"])) for r in sorted(self._all(), key=lambda r: r["created"])]

    def read_report(self, member: Member, rid: str) -> str:
        # Descifra una denuncia para un miembro con acceso
        report = self._need(rid)
        if member.username not in report["wraps"]:
            raise BuzonError("no tienes acceso a esta denuncia")
        meta = cc.canon({"v": 1, "id": report["id"], "created": report["created"]})
        # El miembro abre su copia de la clave de datos con su clave privada
        key = cc.unwrap_key(member.enc_priv, report["wraps"][member.username],
                            meta + b"|data|" + member.username.encode())
        text = cc.aead_decrypt(key, report["body"], meta)
        # Comprueba la firma del recibo: detecta si la denuncia fue alterada
        msg = cc.canon({"id": report["id"], "created": report["created"],
                        "hash": cc.sha256_hex(cc.canon(report["body"]))})
        if not cc.verify_signature(cc.b64d(self._system()["sign_pub"]), msg, cc.b64d(report["receipt_sig"])):
            raise cc.CryptoError("el recibo firmado del sistema no verifica: denuncia alterada")
        self.log.append("report_read", {"id": rid, "by": member.username})
        return text.decode()

    def reply(self, member: Member, rid: str, text: str):
        # Añade una respuesta cifrada y firmada; devuelve su número
        text = _check_text(text)
        report = self._need(rid)
        if member.username not in report["reply_wraps"]:
            raise BuzonError("no tienes acceso a esta denuncia")
        meta = cc.canon({"v": 1, "id": report["id"], "created": report["created"]})
        # El miembro recupera la clave de respuestas con su clave privada
        rkey = cc.unwrap_key(member.enc_priv, report["reply_wraps"][member.username],
                             meta + b"|reply|" + member.username.encode())
        seq = len(report["replies"]) + 1
        aad = cc.canon({"v": 1, "id": report["id"], "seq": seq, "tid": report["tracking_id"]})
        rep = {"seq": seq, "author": member.username, "created": int(time.time()),
               "body": cc.aead_encrypt(rkey, text.encode(), aad)}
        # Firma con la clave del miembro: prueba quién escribió la respuesta
        rep["sig"] = cc.b64e(cc.sign(member.sign_priv, self._reply_msg(report["id"], rep)))
        report["replies"].append(rep)
        self.store.write_json(self.store.reports / f"{rid}.json", report)
        self.log.append("report_replied", {"id": rid, "by": member.username, "seq": seq})
        return seq

    # Auxiliares
    @staticmethod
    def _reply_msg(rid, rep) -> bytes:
        # Mensaje que se firma de una respuesta (datos + hash del cuerpo cifrado)
        return cc.canon({"id": rid, "seq": rep["seq"], "author": rep["author"], "created": rep["created"],
                         "hash": cc.sha256_hex(cc.canon(rep["body"]))})

    def _load(self, rid: str):
        # Carga una denuncia por id; devuelve None si no existe
        if not ID_RE.match(rid or ""):  # validación de entrada: evita path traversal
            raise BuzonError("identificador de denuncia inválido")
        return self.store.read_json(self.store.reports / f"{rid}.json")

    def _need(self, rid: str) -> dict:
        # Como _load, pero falla si la denuncia no existe
        report = self._load(rid)
        if report is None:
            raise BuzonError("la denuncia no existe")
        return report

    def _all(self):
        # Carga todas las denuncias del directorio
        if not self.store.reports.exists():
            return []
        return [self.store.read_json(p) for p in self.store.reports.glob("*.json")]