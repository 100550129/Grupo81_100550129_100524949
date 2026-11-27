# Menu interactivo por consola
# La frase del sistema se pide una vez al principio y se guarda en memoria
# La sesion del miembro se mantiene hasta que se cierra o se sale del programa

import getpass
from pathlib import Path
import json

from .usuarios import AccountLockedError, AuthError, BuzonError
from .cifrado import CryptoError
from .logica import Buzon

# textos de los menus
MAIN = """
=========== VozSegura ===========
 1. Registrar usuario del consejo
 2. Iniciar sesión (solo miembros del consejo)
 3. Enviar una denuncia (anónima)
 4. Consultar una denuncia con mi código
 5. Verificar un recibo
 6. Verificar el registro de auditoría
 0. Salir"""

SESSION = """
--- Sesión de {user} ---
 1. Ver denuncias
 2. Leer una denuncia
 3. Responder a una denuncia
 0. Cerrar sesión"""


class Menu:

    def __init__(self, app: Buzon, ask=input, ask_secret=getpass.getpass, out=print):
        self.app = app
        self.ask = ask
        self.ask_secret = ask_secret
        self.out = print
        # frase del sistema, esta en memoria mientras dure el programa
        self.passphrase = None
        # miembro con sesión iniciada, None si no hay
        self.member = None

    def _crear_admin(self, frase: str) -> str:
        # Crea la contraseña de administracion, distinta de la frase de paso del sistema
        self.out("Crea la nueva contraseña de administración, necesaria para dar de alta miembros.")
        while True:
            a = self.ask_secret("Nueva contraseña de administración: ")
            try:
                self.app.check_admin_password(a, frase)
            except BuzonError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")
                continue
            if a != self.ask_secret("Repite la contraseña de administración: "):
                self.out("Las dos contraseñas no coinciden.")
                continue
            return a

    def _pedir_admin(self):
        # Pide la contraseña de administración
        for _ in range(3):
            a = self.ask_secret("Contraseña de administración: ")
            try:
                self.app.verify_admin(a)
                return a
            except BuzonError as exc:
                self.out(f"Error: {exc}.")
                if "bloqueado" in str(exc):
                    return None
        self.out("Demasiados intentos: alta cancelada.")
        return None
    
    # abre el sistema, lo crea si es la primera vez, si no pide la frase
    def _unlock(self) -> bool:
        if not self.app.store.system_path.exists():
            self.out("Primer uso: se debe crear la frase de paso del sistema [mínimo 12 caracteres con una mayúscula, un número y un símbolo (. , ? ¿ ! - _ ...)].")
            while True:
                p = self.ask_secret("Nueva frase de paso del sistema: ")
                try:
                    self.app.check_passphrase(p)  
                except BuzonError as exc:
                    self.out(f"Error: {exc}. Inténtalo de nuevo.")
                    continue
                if p != self.ask_secret("Repítela: "):
                    self.out("Las dos frases no coinciden.")
                    continue
                admin = self._crear_admin(p)
                try:
                    self.app.init(p, admin)
                except BuzonError as exc:
                    self.out(f"Error: {exc}")
                    continue
                self.passphrase = p
                return True

        # si ya existe, se piden 3 intentos de frase
        for _ in range(3):
            p = self.ask_secret("Frase de paso del sistema: ")
            try:
                self.app.unlock_system(p)
                self.passphrase = p
                return True
            except BuzonError as exc:
                self.out(f"Error: {exc}")
        self.out("Demasiados intentos fallidos.")
        return False

    # bucle principal, devuelve 1 si no se pudo abrir el sistema y 0 al salir
    def run(self) -> int:
        if not self._unlock():
            return 1
        actions = {"1": self.register, "2": self.login, "3": self.submit,
                   "4": self.check, "5": self.verify_receipt, "6": self.verify_log}
        while True:
            self.out(MAIN)
            choice = self.ask("Elige una opción: ").strip()
            if choice == "0":
                self.out("Adiós.")
                return 0
            fn = actions.get(choice)
            if fn is None:
                self.out("Opción no válida.")
                continue
            self._safe(fn)

    # ejecuta la acción y muestra el error en pantalla sin cerrar el programa
    def _safe(self, fn):
        try:
            fn()
        except BuzonError as exc:
            self.out(f"Error: {exc}")
        except CryptoError as exc:
            # datos alterados o clave que no corresponde
            self.out(f"VERIFICACIÓN FALLIDA, datos rechazados: {exc}")
        except (OSError, ValueError) as exc:
            self.out(f"Error: fichero ilegible o con formato inválido ({exc})")

    # pregunta sí o no, repite hasta que la respuesta sea válida
    def _si_no(self, pregunta: str) -> bool:
        while True:
            r = self.ask(pregunta).strip().lower()
            if r in ("s", "si", "sí"):
                return True
            if r in ("n", "no"):
                return False
            self.out("Respuesta no válida: escribe s (sí) o n (no).")

    # ---- acciones ----

    def register(self):
        # se valida el usuario hasta que sea correcto, un enter vacío cancela
        import time
        if int(time.time()) < self.app._system().get("admin_locked_until", 0):
            self.out("Error: registro bloqueado temporalmente por demasiados intentos fallidos.")
            return
        while True:
            user = self.ask("Nuevo usuario (sin mayúsculas y sin espacios). Pulsa enter para cancelar: ").strip()
            if not user:
                self.out("Registro cancelado.")
                return
            try:
                self.app.auth.check_username(user)
                break
            except BuzonError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")

        # se valida la contraseña y se pide repetirla
        while True:
            pw = self.ask_secret("Contraseña (mín 12 caracteres, con mayúscula, número y símbolo): ")
            try:
                self.app.auth.check_password(user, pw)
            except BuzonError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")
                continue
            if pw != self.ask_secret("Repite la contraseña: "):
                self.out("Las contraseñas no coinciden.")
                continue
            break

        use_totp = self._si_no("¿Activar segunda verificación? (s/n): ")
        # register devuelve el secreto TOTP, o None si no se ha activado
        admin = self._pedir_admin()
        if admin is None:
            return
        secret = self.app.register_member(user, pw, self.passphrase, admin, use_totp=use_totp)
        self.out(f"Usuario '{user}' creado.")
        if secret:
            self.out("Segundo verificación activada. ")

    def login(self):
        # primero el usuario, que tiene que existir
        while True:
            user = self.ask("Usuario (Enter para cancelar): ").strip()
            if not user:
                self.out("Inicio de sesión cancelado.")
                return
            if self.app.auth.user_exists(user):
                break
            self.out("El usuario no existe.")

        # después la contraseña y si tiene, el código del móvil
        while True:
            pw = self.ask_secret("Contraseña: ")
            try:
                self.app.auth.authenticate(user, pw, "", solo_contrasena=True)
                break
            except AccountLockedError as exc:
                self.out(f"Error: {exc}")
                return
            except AuthError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")
        # solo si ese usuario tiene el segundo paso activado
        while True:
            otp = self.ask("Código de la segunda verificacion: ").strip() if self.app.auth.has_totp(user) else ""
            try:
                self.member = self.app.auth.authenticate(user, pw, otp)
                break
            except AccountLockedError as exc:
                self.out(f"Error: {exc}")
                return
            except AuthError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")

        self.out(f"Sesión iniciada como {user}.")
        try:
            self._session()
        finally:
            # al cerrar se quita la referencia y las claves dejan de ser accesibles
            self.member = None

    # menú que se muestra dentro de una sesión iniciada
    def _session(self):
        actions = {"1": self.list_reports, "2": self.read_report, "3": self.reply}
        while True:
            self.out(SESSION.format(user=self.member.username))
            choice = self.ask("Elige una opción: ").strip()
            if choice == "0":
                self.out("Sesión cerrada.")
                return
            self._safe(actions.get(choice, lambda: self.out("Opción no válida.")))

    def list_reports(self):
        # se muestra el id solo a 8 caracteres para que quepa en la línea
        reports = self.app.list_reports()
        if not reports:
            self.out("No hay denuncias todavía.")
        for i, (rid, created, n) in enumerate(reports, 1):
            self.out(f" {i}. {rid[:8]}…  respuestas: {n}")
        # se devuelve la lista para no volver a leerla en _pick
        return reports

    def _pick(self):
        # pide un número de la lista y devuelve el id completo de esa denuncia
        reports = self.list_reports()
        if not reports:
            raise BuzonError("no hay denuncias")
        n = self.ask("Número de la denuncia: ").strip()
        if not n.isdigit() or not 1 <= int(n) <= len(reports):
            raise BuzonError("número no válido")
        return reports[int(n) - 1][0]

    def read_report(self):
        # texto descifrado de la denuncia elegida
        self.out("\n" + self.app.read_report(self.member, self._pick()))

    def reply(self):
        # respuesta a la denuncia elegida
        rid = self._pick()
        seq = self.app.reply(self.member, rid, self.ask("Tu respuesta: "))
        self.out(f"Respuesta #{seq} guardada.")

    def submit(self):
        # pide el texto de la denuncia al usuario, la envía para registrarla y guarda el recibo firmado en la carpeta recibos/.
        text = self.ask("Escribe tu denuncia: ")
        code, receipt = self.app.submit(text, self.passphrase)
        Path("recibos").mkdir(exist_ok=True)
        path = Path("recibos") / f"recibo_{receipt['id']}.json"
        path.write_text(json.dumps(receipt, indent=1), encoding="utf-8")
        self.out("Denuncia registrada y cifrada.")
        self.out(f"  TU CÓDIGO DE SEGUIMIENTO (apúntalo, no se puede recuperar): {code}")

    def check(self):
        # pide el código de seguimiento al usuario y muestra por pantalla las respuestas descifradas de su denuncia.
        replies = self.app.check(self.ask("Tu código de seguimiento: "))
        if not replies:
            self.out("Tu denuncia está registrada. Aún no hay respuestas.")
        for r in replies:
            self.out(f" [{r['seq']}] {r['author']}: {r['text']}  ")

    def verify_receipt(self):
        # muestra la lista de recibos guardados, pide al usuario elegir uno y comprueba si su firma digital es válida
        files = sorted(Path("recibos").glob("recibo_*.json"))
        if not files:
            raise BuzonError("no hay recibos en la carpeta 'recibos' (envía antes una denuncia)")
        for i, f in enumerate(files, 1):
            self.out(f" {i}. {f.name}")
        choice = self.ask("Número del recibo: ").strip()
        if not choice.isdigit() or not 1 <= int(choice) <= len(files):
            raise BuzonError("número no válido")
        path = files[int(choice) - 1]
        ok = self.app.verify_receipt(json.loads(path.read_text(encoding="utf-8")))
        self.out("Recibo VÁLIDO." if ok else "Recibo INVÁLIDO, rechazado.")

    def verify_log(self):
        # comprueba si el registro de auditoría está intacto y muestra por pantalla el resultado
        ok, n = self.app.log.verify()
        self.out(f"Registro ÍNTEGRO." if ok
                 else f"Registro MANIPULADO: se han detectado cambios a partir de la línea {n}.")
