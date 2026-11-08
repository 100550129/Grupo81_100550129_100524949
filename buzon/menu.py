"""Menú interactivo: se usa como una aplicación normal (elige opción, escribe usuario y contraseña).

La frase de paso del sistema se pide UNA vez al arrancar, y el miembro del comité mantiene su
sesión (claves descifradas solo en memoria) hasta que cierra sesión o sale del programa.
"""
import getpass
from pathlib import Path
import json

from .usuarios import AccountLockedError, AuthError, BuzonError
from .cifrado import CryptoError
from .logica import Buzon

# Textos de los dos menús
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
    # Menú de consola; ask, ask_secret y out se pueden sustituir (útil para tests)
    def __init__(self, app: Buzon, ask=input, ask_secret=getpass.getpass, out=print):
        self.app, self.ask, self.ask_secret, self.out = app, ask, ask_secret, out
        # passphrase: frase del sistema (se guarda en memoria hasta salir)
        self.passphrase = None
        # member: miembro con sesión iniciada (None si no hay)
        self.member = None

    # Arranque
    def _unlock(self) -> bool:
        # Primer uso: crea el sistema. Si ya existe: pide la frase (3 intentos)
        if not self.app.store.system_path.exists():
            self.out("Primer uso: crea la frase de paso del sistema (mín. 12 caracteres).")
            while True:
                p = self.ask_secret("Nueva frase de paso del sistema: ")
                if p != self.ask_secret("Repítela: "):
                    self.out("Error ambas frases son distintas, inténtalo de nuevo.")
                    continue
                try:
                    self.app.init(p)
                except BuzonError as exc:
                    # Por ejemplo, frase demasiado corta: vuelve a pedirla
                    self.out(f"Error: {exc}")
                    continue
                self.passphrase = p
                self.out("[debug] Sistema creado: firma Ed25519, clave protegida con scrypt + AES-256-GCM")
                return True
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

    # Bucle principal
    def run(self) -> int:
        # Devuelve 1 si no se pudo desbloquear, 0 al salir con normalidad
        if not self._unlock():
            return 1
        # Cada opción del menú enlaza con su método
        actions = {"1": self.register, "2": self.login, "3": self.submit,
                   "4": self.check, "5": self.verify_receipt, "6": self.verify_log}
        while True:
            self.out(MAIN)
            choice = self.ask("Elige una opción: ").strip()
            if choice == "0":
                self.out("Adios.")
                return 0
            # Si la opción no existe, se muestra un aviso
            self._safe(actions.get(choice, lambda: self.out("Opción no válida.")))

    def _safe(self, fn):
        """Ejecuta una acción mostrando los errores sin cerrar el programa."""
        try:
            fn()
        except BuzonError as exc:
            # Error de uso o de lógica
            self.out(f"Error: {exc}")
        except CryptoError as exc:
            # Datos manipulados o clave incorrecta
            self.out(f"VERIFICACIÓN FALLIDA, datos rechazados: {exc}")
        except (OSError, ValueError) as exc:
            self.out(f"Error: fichero ilegible o con formato inválido ({exc})")

    def _si_no(self, pregunta: str) -> bool:
        """Pregunta s/n y repite hasta recibir una respuesta válida."""
        while True:
            r = self.ask(pregunta).strip().lower()
            if r in ("s", "si", "sí"):
                return True
            if r in ("n", "no"):
                return False
            self.out("Respuesta no válida: escribe s (sí) o n (no).")

    # Acciones
    def register(self):
        # Registra un usuario nuevo del consejo
        # 1) Usuario: se repite hasta que sea válido (Enter vacío cancela)
        while True:
            user = self.ask("Nuevo usuario (minúsculas, números y sin espacios(_). Pulsa enter para cancelar): ").strip()
            if not user:
                self.out("Registro cancelado.")
                return
            try:
                self.app.auth.check_username(user)
                break
            except BuzonError as exc:
                self.out(f"Error: {exc}. Inténtalo de nuevo.")
        # 2) Contraseña: se repite si no cumple la política o si la repetición no coincide
        while True:
            pw = self.ask_secret("Contraseña (mín. 12 caracteres): ")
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
        # register devuelve el secreto TOTP, o None si no se activó
        secret = self.app.auth.register(user, pw, use_totp=use_totp)
        self.out(f"Usuario '{user}' creado.")
        if secret:
            self.out("Añade este secreto a tu app de códigos (se muestra una sola vez):")
            self.out(f"  {secret}")
        self.out("[debug] scrypt (N=2^15,r=8,p=1) | claves X25519 y Ed25519 protegidas con AES-256-GCM")

    def login(self):
        # Inicia sesión de un miembro y abre el menú de sesión
        # Paso 1: usuario (se repite hasta que exista; Enter vacío cancela)
        while True:
            user = self.ask("Usuario (Enter para cancelar): ").strip()
            if not user:
                self.out("Inicio de sesión cancelado.")
                return
            if self.app.auth.user_exists(user):
                break
            self.out("El usuario no existe.")
        # Paso 2: contraseña (y código del móvil solo si ese usuario lo tiene activado)
        while True:
            pw = self.ask_secret("Contraseña: ")
            otp = self.ask("Código del móvil: ").strip() if self.app.auth.has_totp(user) else ""
            try:
                self.member = self.app.auth.authenticate(user, pw, otp)
                break
            except AccountLockedError as exc:
                # Cuenta bloqueada: se sale (no se puede seguir intentando)
                self.out(f"Error: {exc}")
                return
            except AuthError as exc:
                # Credenciales incorrectas: se vuelve a pedir
                self.out(f"Error: {exc}. Inténtalo de nuevo.")
        self.out(f"Sesión iniciada como {user}.")
        try:
            self._session()
        finally:
            self.member = None  # las claves descifradas desaparecen de memoria al cerrar sesión

    def _session(self):
        # Menú del miembro con sesión iniciada
        actions = {"1": self.list_reports, "2": self.read_report, "3": self.reply}
        while True:
            self.out(SESSION.format(user=self.member.username))
            choice = self.ask("Elige una opción: ").strip()
            if choice == "0":
                self.out("Sesión cerrada.")
                return
            self._safe(actions.get(choice, lambda: self.out("Opción no válida.")))

    def list_reports(self):
        # Muestra las denuncias numeradas (solo los 8 primeros caracteres del id)
        reports = self.app.list_reports()
        if not reports:
            self.out("No hay denuncias todavía.")
        for i, (rid, created, n) in enumerate(reports, 1):
            self.out(f" {i}. {rid[:8]}…  respuestas: {n}")
        # Devuelve la lista para que _pick pueda usarla
        return reports

    def _pick(self):
        # Pide un número de la lista y devuelve el id completo de esa denuncia
        reports = self.list_reports()
        if not reports:
            raise BuzonError("no hay denuncias")
        n = self.ask("Número de la denuncia: ").strip()
        # Valida que sea un número dentro del rango de la lista
        if not n.isdigit() or not 1 <= int(n) <= len(reports):
            raise BuzonError("número no válido")
        return reports[int(n) - 1][0]

    def read_report(self):
        # Muestra el texto descifrado de la denuncia elegida
        self.out("\n" + self.app.read_report(self.member, self._pick()))

    def reply(self):
        # Responde a la denuncia elegida
        rid = self._pick()
        seq = self.app.reply(self.member, rid, self.ask("Tu respuesta: "))
        self.out(f"Respuesta #{seq} guardada (cifrada y firmada).")

    def submit(self):
        # Envía una denuncia anónima y guarda el recibo en recibos/
        text = self.ask("Escribe tu denuncia: ")
        code, receipt = self.app.submit(text, self.passphrase)
        Path("recibos").mkdir(exist_ok=True)
        path = Path("recibos") / f"recibo_{receipt['id']}.json"
        path.write_text(json.dumps(receipt, indent=1), encoding="utf-8")
        self.out("Denuncia registrada y cifrada.")
        self.out(f"  TU CÓDIGO DE SEGUIMIENTO (apúntalo, no se puede recuperar): {code}")
        self.out(f"  Recibo firmado guardado en: {path}")
        self.out("[debug] AES-256-GCM (nonce 96 bits) | X25519 + HKDF-SHA256 | recibo firmado Ed25519")

    def check(self):
        # Muestra las respuestas a una denuncia usando el código de seguimiento
        replies = self.app.check(self.ask("Tu código de seguimiento: "))
        if not replies:
            self.out("Tu denuncia está registrada. Aún no hay respuestas.")
        for r in replies:
            self.out(f" [{r['seq']}] {r['author']}: {r['text']}   (cifrado y firma verificados)")

    def verify_receipt(self):
        # Lista los recibos guardados y verifica el elegido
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
        self.out("Recibo VÁLIDO (firma Ed25519 correcta)." if ok else "Recibo INVÁLIDO: rechazado.")

    def verify_log(self):
        # Comprueba la integridad del registro de auditoría
        # n = nº de entradas si es correcto, o la entrada donde se rompe la cadena
        ok, n = self.app.log.verify()
        self.out(f"Registro ÍNTEGRO ({n} entradas, cadena HMAC-SHA256 correcta)." if ok
                 else f"Registro MANIPULADO: la cadena se rompe en la entrada {n}.")