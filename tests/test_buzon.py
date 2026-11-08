"""Pruebas positivas y NEGATIVAS. Ejecutar:  python -m unittest discover -s tests -v"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# Permite importar el paquete buzon desde la carpeta superior
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from buzon import cifrado as cc
from buzon.usuarios import AccountLockedError, AuthError, BuzonError
from buzon.logica import Buzon

# Frase del sistema y contraseñas de los usuarios de prueba
SYS = "frase-de-paso-del-sistema"
PW_A, PW_B = "clave-larga-segura-1234", "otra-clave-larga-5678"


class Base(unittest.TestCase):
    # Clase base: prepara un sistema nuevo con dos miembros (ana y beto) para cada test
    def setUp(self):
        # Directorio temporal propio para cada test
        self.dir = tempfile.mkdtemp()
        self.app = Buzon(self.dir)
        self.app.init(SYS)
        import base64
        # Guarda los secretos TOTP para poder generar códigos válidos
        self.sec_a = base64.b32decode(self.app.auth.register("ana", PW_A))
        self.sec_b = base64.b32decode(self.app.auth.register("beto", PW_B))
        self.t = 1_800_000_000  # reloj simulado: cada login usa un paso TOTP nuevo

    def tearDown(self):
        # Borra el directorio temporal al terminar el test
        shutil.rmtree(self.dir, ignore_errors=True)

    def login(self, user="ana", pw=None, secret=None, bump=True):
        # Inicia sesión con un TOTP válido; bump=True avanza el reloj para no repetir código
        if bump:
            self.t += 100
        secret = secret or (self.sec_a if user == "ana" else self.sec_b)
        pw = pw or (PW_A if user == "ana" else PW_B)
        return self.app.auth.authenticate(user, pw, cc.totp_now(secret, self.t), now=self.t)

    def report_path(self, rid):
        # Ruta del fichero de una denuncia
        return Path(self.dir) / "reports" / f"{rid}.json"

    def edit_report(self, rid, fn):
        # Modifica el JSON de una denuncia en disco (simula a un atacante)
        p = self.report_path(rid)
        data = json.loads(p.read_text())
        fn(data)
        p.write_text(json.dumps(data))


class Positivas(Base):
    # Casos que deben funcionar bien
    def test_flujo_completo(self):
        # Denuncia, lectura por ambos miembros, respuestas y comprobación del registro
        code, receipt = self.app.submit("Hay irregularidades en compras.", SYS)
        rid = receipt["id"]
        self.assertTrue(self.app.verify_receipt(receipt))
        self.assertEqual(self.app.read_report(self.login("ana"), rid), "Hay irregularidades en compras.")
        self.assertEqual(self.app.read_report(self.login("beto"), rid), "Hay irregularidades en compras.")
        # Aún sin respuestas
        self.assertEqual(self.app.check(code), [])
        self.app.reply(self.login("ana"), rid, "Recibido, investigamos.")
        self.app.reply(self.login("beto"), rid, "¿Puedes aportar fechas?")
        # El denunciante ve las respuestas en orden y con su autor
        res = self.app.check(code)
        self.assertEqual([r["text"] for r in res], ["Recibido, investigamos.", "¿Puedes aportar fechas?"])
        self.assertEqual([r["author"] for r in res], ["ana", "beto"])
        ok, n = self.app.log.verify()
        self.assertTrue(ok)
        self.assertGreater(n, 5)

    def test_nonces_distintos(self):
        # Cifrar lo mismo dos veces debe dar nonce y resultado distintos
        k = cc.secrets.token_bytes(32)
        a, b = cc.aead_encrypt(k, b"x", b""), cc.aead_encrypt(k, b"x", b"")
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ct"], b["ct"])

    def test_codigos_unicos_y_longitud(self):
        # Los códigos miden 16 bytes, no se repiten y se pueden formatear y leer de vuelta
        c1, c2 = cc.new_tracking_code(), cc.new_tracking_code()
        self.assertEqual(len(c1), 16)
        self.assertNotEqual(c1, c2)
        self.assertEqual(cc.parse_code(cc.format_code(c1)), c1)

    def test_totp_vector_rfc6238(self):
        # Vector de prueba del RFC 6238 (SHA-1, t=59 -> 94287082; los 6 últimos dígitos: 287082)
        self.assertEqual(cc.totp_now(b"12345678901234567890", 59, paso=30), "287082")

    @unittest.skipIf(sys.platform.startswith("win"), "no aplica en Windows")
    def test_permisos_ficheros(self):
        # Los ficheros sensibles deben tener permisos 0600
        self.app.submit("x", SYS)
        for p in [self.app.store.users_path, self.app.store.logkey_path, self.app.store.system_path]:
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)


class NegativasAutenticacion(Base):
    # Casos de login que deben fallar
    def test_password_incorrecta(self):
        # Contraseña equivocada: debe fallar
        with self.assertRaises(AuthError):
            self.login("ana", "contraseña-equivocada-99")

    def test_usuario_inexistente(self):
        # Usuario que no existe: debe fallar
        with self.assertRaises(AuthError):
            self.login("nadie", PW_A, secret=self.sec_a)

    def test_totp_incorrecto(self):
        # Código TOTP erróneo: debe fallar
        self.t += 60
        with self.assertRaises(AuthError):
            self.app.auth.authenticate("ana", PW_A, "000000", now=self.t)

    def test_totp_reutilizado_replay(self):
        # El mismo código TOTP no se puede usar dos veces
        self.login("ana")
        with self.assertRaises(AuthError):
            self.login("ana", bump=False)  # mismo código TOTP, mismo paso de tiempo

    def test_bloqueo_tras_intentos(self):
        # 5 fallos bloquean la cuenta, incluso con credenciales correctas
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.login("ana", "contraseña-equivocada-99")
        with self.assertRaises(AuthError) as ctx:
            self.login("ana")  # ahora con credenciales correctas, sigue bloqueada
        self.assertIn("bloqueada", str(ctx.exception))
        self.t += 400  # pasado el bloqueo vuelve a funcionar
        self.login("ana", bump=False)

    def test_login_sin_totp_y_password_incorrecta(self):
        # Usuario sin segundo factor: entra solo con contraseña, y falla si es incorrecta
        self.app.auth.register("carla", "clave-larga-cc-9999", use_totp=False)
        self.app.auth.authenticate("carla", "clave-larga-cc-9999", "", now=self.t)  # sin segundo factor
        with self.assertRaises(AuthError):
            self.app.auth.authenticate("carla", "clave-incorrecta-123", "", now=self.t)

    def test_politica_de_contrasenas(self):
        # Rechaza contraseña corta y nombre de usuario con caracteres peligrosos
        with self.assertRaises(BuzonError):
            self.app.auth.register("carla", "corta")
        with self.assertRaises(BuzonError):
            self.app.auth.register("../hack", "una-contraseña-larga-123")


class MensajesDeLogin(Base):
    # Comprueba que cada fallo da su mensaje concreto
    def msg(self, user, pw, otp, exc=AuthError):
        # Intenta un login que debe fallar y devuelve el texto del error
        with self.assertRaises(exc) as ctx:
            self.t += 60
            self.app.auth.authenticate(user, pw, otp, now=self.t)
        return str(ctx.exception)

    def test_mensajes_especificos(self):
        # Un mensaje distinto para usuario, contraseña y código del móvil
        self.assertEqual(self.msg("nadie", PW_A, ""), "Usuario no encontrado")
        self.assertEqual(self.msg("ana", "clave-incorrecta-123", ""), "Contraseña incorrecta")
        self.assertIn("Código del móvil incorrecto", self.msg("ana", PW_A, "000000"))

    def test_bloqueo_lanza_error_especifico(self):
        # Al bloquearse se lanza AccountLockedError, y sigue así aunque la contraseña sea correcta
        for _ in range(4):
            self.msg("ana", "clave-incorrecta-123", "")
        self.assertIn("bloqueada", self.msg("ana", "clave-incorrecta-123", "", AccountLockedError))
        self.assertIn("bloqueada", self.msg("ana", PW_A, "", AccountLockedError))

    def test_el_motivo_queda_en_el_registro(self):
        # El motivo del fallo se guarda en el registro de auditoría, que sigue íntegro
        self.msg("nadie", PW_A, "")
        self.assertIn("usuario_inexistente", self.app.store.log_path.read_text())
        self.assertTrue(self.app.log.verify()[0])


class NegativasCifradoYFirma(Base):
    # Modifica datos guardados y comprueba que se detecta
    def setUp(self):
        # Además de la base, crea una denuncia para manipular
        super().setUp()
        self.code, self.receipt = self.app.submit("texto secreto", SYS)
        self.rid = self.receipt["id"]

    @staticmethod
    def flip(b64text):
        # Cambia un bit del primer byte (modificación mínima)
        raw = bytearray(cc.b64d(b64text))
        raw[0] ^= 1
        return cc.b64e(bytes(raw))

    def test_ciphertext_modificado(self):
        # Cambiar el texto cifrado: el AEAD debe detectarlo
        self.edit_report(self.rid, lambda d: d["body"].update(ct=self.flip(d["body"]["ct"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_nonce_modificado(self):
        # Cambiar el nonce: el descifrado debe fallar
        self.edit_report(self.rid, lambda d: d["body"].update(nonce=self.flip(d["body"]["nonce"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_metadatos_modificados_aad(self):
        # Cambiar la fecha (va en el AAD) debe romper el descifrado
        self.edit_report(self.rid, lambda d: d.update(created=d["created"] + 1))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_clave_envuelta_modificada(self):
        # Cambiar la clave cifrada de ana: ya no puede abrirla
        self.edit_report(self.rid, lambda d: d["wraps"]["ana"].update(ct=self.flip(d["wraps"]["ana"]["ct"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login("ana"), self.rid)

    def test_firma_de_recibo_alterada(self):
        # Un recibo con firma o datos cambiados, o inventado, no es válido
        bad = dict(self.receipt, sig=self.flip(self.receipt["sig"]))
        self.assertFalse(self.app.verify_receipt(bad))
        self.assertFalse(self.app.verify_receipt(dict(self.receipt, created=self.receipt["created"] + 1)))
        self.assertFalse(self.app.verify_receipt({"basura": 1}))

    def test_recibo_con_denuncia_sustituida(self):
        # Si la denuncia cambia, el hash del recibo ya no coincide
        self.edit_report(self.rid, lambda d: d["body"].update(ct=self.flip(d["body"]["ct"])))
        self.assertFalse(self.app.verify_receipt(self.receipt))

    def test_firma_de_otro_sistema_rechazada(self):
        # Un recibo de otro sistema (otra clave de firma) no se acepta
        other = Buzon(tempfile.mkdtemp())
        other.init(SYS)
        self.assertFalse(other.verify_receipt(self.receipt))

    def test_passphrase_del_sistema_incorrecta(self):
        # Con la frase del sistema incorrecta no se puede enviar una denuncia
        with self.assertRaises(BuzonError):
            self.app.submit("otra", "frase-incorrecta-123")

    def test_miembro_sin_acceso(self):
        # Un miembro registrado después de la denuncia no puede leerla
        self.app.auth.register("carla", "clave-larga-cc-9999")
        import base64
        sec = base64.b32decode(self.app.auth.register("dani", "clave-larga-dd-1111"))
        member = self.app.auth.authenticate("dani", "clave-larga-dd-1111", cc.totp_now(sec, self.t + 200), now=self.t + 200)
        with self.assertRaises(BuzonError):
            self.app.read_report(member, self.rid)  # registrado DESPUÉS: no tiene clave envuelta

    def test_id_con_path_traversal(self):
        # Ids con formato inválido (como ../) se rechazan antes de tocar el disco
        member = self.login()
        for bad in ["../users", "..%2f", "a" * 31, ""]:
            with self.assertRaises(BuzonError):
                self.app.read_report(member, bad)


class NegativasSeguimiento(Base):
    # Manipulaciones de las respuestas que ve el denunciante
    def setUp(self):
        # Crea una denuncia con dos respuestas (ana y beto)
        super().setUp()
        self.code, self.receipt = self.app.submit("denuncia", SYS)
        self.rid = self.receipt["id"]
        self.app.reply(self.login("ana"), self.rid, "primera")
        self.app.reply(self.login("beto"), self.rid, "segunda")

    def test_codigo_incorrecto(self):
        # Código bien formado pero inexistente -> BuzonError; formato inválido -> CryptoError
        with self.assertRaises(BuzonError):
            self.app.check(cc.format_code(cc.new_tracking_code()))
        with self.assertRaises(cc.CryptoError):
            self.app.check("no-es-un-codigo")

    def test_respuesta_manipulada(self):
        # Cambiar el texto cifrado de una respuesta debe detectarse
        def tamper(d):
            ct = bytearray(cc.b64d(d["replies"][0]["body"]["ct"]))
            ct[0] ^= 1
            d["replies"][0]["body"]["ct"] = cc.b64e(bytes(ct))
        self.edit_report(self.rid, tamper)
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_replay_respuesta_duplicada(self):
        # Una respuesta copiada al final se detecta (el número de orden no cuadra)
        self.edit_report(self.rid, lambda d: d["replies"].append(dict(d["replies"][0])))
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_respuestas_reordenadas(self):
        # Cambiar el orden de las respuestas se detecta
        self.edit_report(self.rid, lambda d: d["replies"].reverse())
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_autor_falsificado(self):
        # Cambiar el autor de una respuesta rompe la firma
        def tamper(d):
            d["replies"][0]["author"] = "beto"  # firmada por ana, atribuida a beto
        self.edit_report(self.rid, tamper)
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_respuesta_eliminada_intermedia(self):
        # Borrar la primera respuesta se detecta (la segunda queda con otro número)
        self.edit_report(self.rid, lambda d: d["replies"].pop(0))
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)


class NegativasLog(Base):
    # Manipulaciones del registro de auditoría
    def test_log_manipulado(self):
        # Cambiar una línea del registro rompe la cadena en esa entrada
        self.app.submit("a", SYS)
        self.app.submit("b", SYS)
        self.assertTrue(self.app.log.verify()[0])
        path = self.app.store.log_path
        lines = path.read_text().splitlines()
        entry = json.loads(lines[2])
        entry["detail"] = {"id": "falsificado"}
        lines[2] = json.dumps(entry, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        ok, bad = self.app.log.verify()
        self.assertFalse(ok)
        # La entrada 3 es la que se rompe (lines[2], contando desde 1)
        self.assertEqual(bad, 3)

    def test_log_entrada_borrada(self):
        # Borrar una línea del registro también se detecta
        for _ in range(3):
            self.app.submit("a", SYS)
        path = self.app.store.log_path
        lines = path.read_text().splitlines()
        del lines[3]
        path.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.app.log.verify()[0])


if __name__ == "__main__":
    unittest.main()