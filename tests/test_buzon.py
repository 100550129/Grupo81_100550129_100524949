# Pruebas positivas y NEGATIVAS. Ejecutar con:  python -m unittest discover -s tests -v
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# permite importar el paquete buzon desde la carpeta superior
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from buzon import cifrado as cc
from buzon.usuarios import AccountLockedError, AuthError, BuzonError
from buzon.logica import Buzon

# frase del sistema y contraseñas de los usuarios de prueba
SYS = "Frase-de-paso-del-sistema-1"
ADM = "Admin-del-buzon-2026!"
PW_A, PW_B = "Clave-larga-segura-1234", "Otra-clave-larga-5678"


class Base(unittest.TestCase):
    # clase base: prepara un sistema nuevo con dos miembros para cada test
    def setUp(self):
        # directorio temporal propio para cada test
        self.dir = tempfile.mkdtemp()
        self.app = Buzon(self.dir)
        self.app.init(SYS, ADM)
        import base64
        # guarda los secretos TOTP para poder generar códigos validos
        self.sec_a = base64.b32decode(self.app.register_member("ana", PW_A, SYS, ADM))
        self.sec_b = base64.b32decode(self.app.register_member("beto", PW_B, SYS, ADM))
        self.t = 1_800_000_000  # reloj simulado: cada login usa un paso TOTP nuevo

    def tearDown(self):
        # borra el directorio temporal al terminar el test
        shutil.rmtree(self.dir, ignore_errors=True)

    def login(self, user="ana", pw=None, secret=None, bump=True):
        # inicia sesión con un TOTP valido
        if bump:
            self.t += 100
        secret = secret or (self.sec_a if user == "ana" else self.sec_b)
        pw = pw or (PW_A if user == "ana" else PW_B)
        return self.app.auth.authenticate(user, pw, cc.totp_now(secret, self.t), now=self.t)

    def report_path(self, rid):
        # ruta del fichero de una denuncia
        return Path(self.dir) / "reports" / f"{rid}.json"

    def edit_report(self, rid, fn):
        # modifica el JSON de una denuncia en disco 
        p = self.report_path(rid)
        data = json.loads(p.read_text())
        fn(data)
        p.write_text(json.dumps(data))


class Positivas(Base):
    # casos que deben funcionar bien
    def test_flujo_completo(self):
        # denuncia, lectura por ambos miembros, respuestas y comprobación del registro
        code, receipt = self.app.submit("Hay irregularidades en compras.", SYS)
        rid = receipt["id"]
        self.assertTrue(self.app.verify_receipt(receipt))
        self.assertEqual(self.app.read_report(self.login("ana"), rid), "Hay irregularidades en compras.")
        self.assertEqual(self.app.read_report(self.login("beto"), rid), "Hay irregularidades en compras.")
        self.assertEqual(self.app.check(code), [])
        self.app.reply(self.login("ana"), rid, "Recibido, investigamos.")
        self.app.reply(self.login("beto"), rid, "¿Puedes aportar fechas?")
        # el denunciante ve las respuestas en orden y con su autor
        res = self.app.check(code)
        self.assertEqual([r["text"] for r in res], ["Recibido, investigamos.", "¿Puedes aportar fechas?"])
        self.assertEqual([r["author"] for r in res], ["ana", "beto"])
        ok, n = self.app.log.verify()
        self.assertTrue(ok)
        self.assertGreater(n, 5)

    def test_nonces_distintos(self):
        # cifrar lo mismo dos veces debe dar nonce y resultado distintos
        k = cc.secrets.token_bytes(32)
        a, b = cc.aead_encrypt(k, b"x", b""), cc.aead_encrypt(k, b"x", b"")
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ct"], b["ct"])

    def test_codigos_unicos_y_longitud(self):
        # los códigos miden 16 bytes, no se repiten y se pueden formatear y leer de vuelta
        c1, c2 = cc.new_tracking_code(), cc.new_tracking_code()
        self.assertEqual(len(c1), 16)
        self.assertNotEqual(c1, c2)
        self.assertEqual(cc.parse_code(cc.format_code(c1)), c1)

    def test_totp_vector_rfc6238(self):
        # vector de prueba del RFC 6238 
        self.assertEqual(cc.totp_now(b"12345678901234567890", 59, paso=30), "287082")

    @unittest.skipIf(sys.platform.startswith("win"), "no aplica en Windows")
    def test_permisos_ficheros(self):
        # los ficheros sensibles deben tener permisos 0600
        self.app.submit("x", SYS)
        for p in [self.app.store.users_path, self.app.store.logkey_path, self.app.store.system_path]:
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)


class NegativasAutenticacion(Base):
    # casos de login que deben fallar
    def test_password_incorrecta(self):
        # contraseña equivocada, debe fallar
        with self.assertRaises(AuthError):
            self.login("ana", "contraseña-equivocada-99")

    def test_usuario_inexistente(self):
        # usuario que no existe, debe fallar
        with self.assertRaises(AuthError):
            self.login("nadie", PW_A, secret=self.sec_a)

    def test_totp_incorrecto(self):
        # codigo TOTP erróneo: debe fallar
        self.t += 60
        with self.assertRaises(AuthError):
            self.app.auth.authenticate("ana", PW_A, "000000", now=self.t)

    def test_totp_reutilizado_replay(self):
        # el mismo código TOTP no se puede usar dos veces
        self.login("ana")
        with self.assertRaises(AuthError):
            self.login("ana", bump=False)  # mismo código TOTP, mismo paso de tiempo

    def test_bloqueo_tras_intentos(self):
        # 5 fallos bloquean la cuenta
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.login("ana", "contraseña-equivocada-99")
        with self.assertRaises(AuthError) as ctx:
            self.login("ana")  
        self.assertIn("bloqueada", str(ctx.exception))
        self.t += 400  # pasado el bloqueo vuelve a funcionar
        self.login("ana", bump=False)

    def test_login_sin_totp_y_password_incorrecta(self):
        # usuario sin segundo factor, entra solo con contraseña y falla si es incorrecta
        self.app.auth.register("carla", "Clave-larga-cc-9999", use_totp=False)
        self.app.auth.authenticate("carla", "Clave-larga-cc-9999", "", now=self.t)  # sin segundo factor
        with self.assertRaises(AuthError):
            self.app.auth.authenticate("carla", "clave-incorrecta-123", "", now=self.t)

    def test_politica_de_la_frase_de_paso_del_sistema(self):
        # comprueba que el sistema rechace frases de paso debiles y acepte una que cumpla las reglas
        otro = Buzon(tempfile.mkdtemp())
        for mala in ("frase-de-paso-del-sistema-1", "Frase-1-ab"):
            with self.assertRaises(BuzonError) as ctx:
                otro.init(mala, ADM)
            self.assertIn("frase de paso débil", str(ctx.exception))
        otro.init("Frase-de-paso-del-sistema-1", ADM)

    def test_politica_de_contrasenas(self):
        # rechaza contraseña corta y nombre de usuario con caracteres que no se permiten
        with self.assertRaises(BuzonError):
            self.app.auth.register("carla", "corta")
        with self.assertRaises(BuzonError):
            self.app.auth.register("../hack", "una-contraseña-larga-123")

    def test_politica_mayuscula_numero_simbolo(self):
        # comprueba que el registro rechace contraseñas debiles indicando que requisito falta y acepte una valida
        malas = {"clave-larga-sin-mayus-1": "mayúscula", "Clave-larga-sin-numero-": "número",
                 "ClaveLargaSinSimbolo1": "símbolo", "Corta1-": "mínimo", "Carla-larga-clave-1": "nombre de usuario"}
        for mala, falta in malas.items():
            with self.assertRaises(BuzonError) as ctx:
                self.app.auth.register("carla", mala)
            self.assertIn(falta, str(ctx.exception))
        self.app.auth.register("carla", "Clave-larga-cc-9999")


class MensajesDeLogin(Base):
    # comprueba que cada fallo da su mensaje concreto
    def msg(self, user, pw, otp, exc=AuthError):
        # intenta un login que debe fallar y devuelve el texto del error
        with self.assertRaises(exc) as ctx:
            self.t += 60
            self.app.auth.authenticate(user, pw, otp, now=self.t)
        return str(ctx.exception)

    def test_mensajes_especificos(self):
        # un mensaje distinto para usuario, contraseña y código del móvil
        self.assertEqual(self.msg("nadie", PW_A, ""), "Usuario no encontrado")
        self.assertEqual(self.msg("ana", "clave-incorrecta-123", ""), "Contraseña incorrecta")
        self.assertIn("Código del móvil incorrecto", self.msg("ana", PW_A, "000000"))

    def test_bloqueo_lanza_error_especifico(self):
        # al bloquearse se lanza AccountLockedError, y sigue asi aunque la contraseña sea correcta
        for _ in range(4):
            self.msg("ana", "clave-incorrecta-123", "")
        self.assertIn("bloqueada", self.msg("ana", "clave-incorrecta-123", "", AccountLockedError))
        self.assertIn("bloqueada", self.msg("ana", PW_A, "", AccountLockedError))

    def test_el_motivo_queda_en_el_registro(self):
        # el motivo del fallo se guarda en el registro de auditoria, que sigue integro
        self.msg("nadie", PW_A, "")
        self.assertIn("usuario_inexistente", self.app.store.log_path.read_text())
        self.assertTrue(self.app.log.verify()[0])


class NegativasCifradoYFirma(Base):
    # modifica datos guardados y comprueba que se detecta
    def setUp(self):
        # ademas de la base, crea una denuncia para manipular
        super().setUp()
        self.code, self.receipt = self.app.submit("texto secreto", SYS)
        self.rid = self.receipt["id"]

    @staticmethod
    def flip(b64text):
        # cambia un bit del primer byte 
        raw = bytearray(cc.b64d(b64text))
        raw[0] ^= 1
        return cc.b64e(bytes(raw))

    def test_ciphertext_modificado(self):
        # cambiar el texto cifrado, el AEAD debe detectarlo
        self.edit_report(self.rid, lambda d: d["body"].update(ct=self.flip(d["body"]["ct"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_nonce_modificado(self):
        # cambiar el nonce, el descifrado debe fallar
        self.edit_report(self.rid, lambda d: d["body"].update(nonce=self.flip(d["body"]["nonce"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_metadatos_modificados_aad(self):
        # cambiar la fecha debe romper el descifrado
        self.edit_report(self.rid, lambda d: d.update(created=d["created"] + 1))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login(), self.rid)

    def test_clave_envuelta_modificada(self):
        # cambiar la clave cifrada de ana, ya no puede abrirla
        self.edit_report(self.rid, lambda d: d["wraps"]["ana"].update(ct=self.flip(d["wraps"]["ana"]["ct"])))
        with self.assertRaises(cc.CryptoError):
            self.app.read_report(self.login("ana"), self.rid)

    def test_firma_de_recibo_alterada(self):
        # un recibo con firma o datos cambiados, o inventado, no es valido
        bad = dict(self.receipt, sig=self.flip(self.receipt["sig"]))
        self.assertFalse(self.app.verify_receipt(bad))
        self.assertFalse(self.app.verify_receipt(dict(self.receipt, created=self.receipt["created"] + 1)))
        self.assertFalse(self.app.verify_receipt({"basura": 1}))

    def test_recibo_con_denuncia_sustituida(self):
        # si la denuncia cambia, el hash del recibo ya no coincide
        self.edit_report(self.rid, lambda d: d["body"].update(ct=self.flip(d["body"]["ct"])))
        self.assertFalse(self.app.verify_receipt(self.receipt))

    def test_firma_de_otro_sistema_rechazada(self):
        # un recibo de otro sistema (otra clave de firma) no se acepta
        other = Buzon(tempfile.mkdtemp())
        other.init(SYS, ADM)
        self.assertFalse(other.verify_receipt(self.receipt))

    def test_passphrase_del_sistema_incorrecta(self):
        # con la frase del sistema incorrecta no se puede enviar una denuncia
        with self.assertRaises(BuzonError):
            self.app.submit("otra", "frase-incorrecta-123")

    def test_miembro_sin_acceso(self):
        # un miembro registrado despues de la denuncia no puede leerla
        self.app.auth.register("carla", "Clave-larga-cc-9999")
        import base64
        sec = base64.b32decode(self.app.auth.register("dani", "Clave-larga-dd-1111"))
        member = self.app.auth.authenticate("dani", "Clave-larga-dd-1111", cc.totp_now(sec, self.t + 200), now=self.t + 200)
        with self.assertRaises(BuzonError):
            self.app.read_report(member, self.rid)  # registrado DESPUES: no tiene clave envuelta

    def test_id_con_path_traversal(self):
        # ids con formato invalido 
        member = self.login()
        for bad in ["../users", "..%2f", "a" * 31, ""]:
            with self.assertRaises(BuzonError):
                self.app.read_report(member, bad)

    def test_recibo_de_denuncia_borrada(self):
        # denuncia borrada
        self.report_path(self.rid).unlink()
        with self.assertRaises(BuzonError) as ctx:
            self.app.verify_receipt(self.receipt)
        self.assertIn("ya no existe", str(ctx.exception))


class NegativasSeguimiento(Base):
    # manipulaciones de las respuestas que ve el denunciante
    def setUp(self):
        # crea una denuncia con dos respuestas 
        super().setUp()
        self.code, self.receipt = self.app.submit("denuncia", SYS)
        self.rid = self.receipt["id"]
        self.app.reply(self.login("ana"), self.rid, "primera")
        self.app.reply(self.login("beto"), self.rid, "segunda")

    def test_codigo_incorrecto(self):
        # codigo bien formado pero inexistente 
        with self.assertRaises(BuzonError):
            self.app.check(cc.format_code(cc.new_tracking_code()))
        with self.assertRaises(cc.CryptoError):
            self.app.check("no-es-un-codigo")

    def test_respuesta_manipulada(self):
        # cambiar el texto cifrado de una respuesta debe detectarse
        def tamper(d):
            ct = bytearray(cc.b64d(d["replies"][0]["body"]["ct"]))
            ct[0] ^= 1
            d["replies"][0]["body"]["ct"] = cc.b64e(bytes(ct))
        self.edit_report(self.rid, tamper)
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_replay_respuesta_duplicada(self):
        # una respuesta copiada al final se detecta 
        self.edit_report(self.rid, lambda d: d["replies"].append(dict(d["replies"][0])))
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_respuestas_reordenadas(self):
        # cambiar el orden de las respuestas se detecta
        self.edit_report(self.rid, lambda d: d["replies"].reverse())
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_autor_falsificado(self):
        # cambiar el autor de una respuesta rompe la firma
        def tamper(d):
            d["replies"][0]["author"] = "beto"  
        self.edit_report(self.rid, tamper)
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

    def test_respuesta_eliminada_intermedia(self):
        # borrar la primera respuesta se detecta 
        self.edit_report(self.rid, lambda d: d["replies"].pop(0))
        with self.assertRaises(cc.CryptoError):
            self.app.check(self.code)

class ClavesPublicasCertificadas(Base):
    # pruebas que comprueban la autenticidad de las claves publicas de los miembros y detectan manipulaciones
    def usuarios(self):
        # lee y devuelve el diccionario de usuarios guardado en el archivo JSON
        return json.loads(self.app.store.users_path.read_text())

    def guardar(self, usuarios):
        # sobrescribe el archivo de usuarios para simular manipulaciones en las pruebas
        self.app.store.users_path.write_text(json.dumps(usuarios))

    def test_el_alta_certifica_las_claves(self):
        # comprueba que al dar de alta a un miembro se guarda su certificado y puede recibir denuncias
        self.assertTrue(self.usuarios()["ana"]["cert"])
        self.app.submit("con claves certificadas", SYS)  

    def test_sustituir_la_clave_de_cifrado_se_detecta(self):
        # comprueba que el sistema bloquea el envio si alguien cambia la clave publica de cifrado de un miembro
        u = self.usuarios()
        u["ana"]["enc_pub"] = cc.b64e(cc.gen_x25519()[1])  
        self.guardar(u)
        with self.assertRaises(cc.CryptoError):
            self.app.submit("nunca se cifra para el atacante", SYS)

    def test_sustituir_la_clave_de_firma_se_detecta_al_consultar(self):
        # comprueba que al consultar una respuesta se detecta si la clave publica de firma fue alterada
        code, receipt = self.app.submit("denuncia", SYS)
        self.app.reply(self.login("ana"), receipt["id"], "respuesta")
        u = self.usuarios()
        u["ana"]["sign_pub"] = cc.b64e(cc.gen_ed25519()[1])
        self.guardar(u)
        with self.assertRaises(cc.CryptoError):
            self.app.check(code)

    def test_miembro_sin_certificado_se_rechaza(self):
        # comprueba que el sistema rechaza operar si a un miembro se le borra su certificado
        u = self.usuarios()
        u["ana"]["cert"] = None
        self.guardar(u)
        with self.assertRaises(cc.CryptoError):
            self.app.submit("denuncia", SYS)

    def test_certificado_alterado_se_rechaza(self):
        # comprueba que el sistema detecta si el texto del certificado ha sido modificado
        u = self.usuarios()
        u["ana"]["cert"] = NegativasCifradoYFirma.flip(u["ana"]["cert"])
        self.guardar(u)
        with self.assertRaises(cc.CryptoError):
            self.app.submit("denuncia", SYS)

    def test_certificado_firmado_por_otro_sistema_se_rechaza(self):
        # comprueba que no se acepta un certificado emitido por la clave maestra de otro buzón distinto
        otro = Buzon(tempfile.mkdtemp())
        otro.init(SYS, ADM)
        otro.register_member("falso", "Clave-larga-ff-9999", SYS, ADM)
        cert_ajeno = json.loads(otro.store.users_path.read_text())["falso"]["cert"]
        u = self.usuarios()
        u["ana"]["cert"] = cert_ajeno  
        self.guardar(u)
        with self.assertRaises(cc.CryptoError):
            self.app.submit("denuncia", SYS)

    def test_frase_incorrecta_no_crea_el_usuario(self):
        # comprueba que si la frase de paso del sistema falla, no se registra el usuario nuevo
        with self.assertRaises(BuzonError):
            self.app.register_member("carla", "Clave-larga-cc-9999", "Frase-incorrecta-123", ADM)
        self.assertFalse(self.app.auth.user_exists("carla"))

class ContrasenaDeAdministracion(Base):
    # pruebas que verifican la contraseña de administración
    def test_el_alta_exige_la_contrasena_de_administracion(self):
        # comprueba que no se puede registrar un usuario sin la clave correcta de administración
        with self.assertRaises(BuzonError) as ctx:
            self.app.register_member("carla", "Clave-larga-cc-9999", SYS, "Admin-incorrecta-1!")
        self.assertIn("administración incorrecta", str(ctx.exception))
        self.assertFalse(self.app.auth.user_exists("carla"))
        self.app.register_member("carla", "Clave-larga-cc-9999", SYS, ADM)
        self.assertTrue(self.app.auth.user_exists("carla"))

    def test_politica_y_distinta_de_la_frase(self):
        # verifica que la clave de administración cumpla las reglas y no coincida con la frase del sistema
        otro = Buzon(tempfile.mkdtemp())
        with self.assertRaises(BuzonError) as ctx:
            otro.init(SYS, "corta")
        self.assertIn("administración débil", str(ctx.exception))
        with self.assertRaises(BuzonError) as ctx:
            otro.init(SYS, SYS)
        self.assertIn("distinta", str(ctx.exception))
        otro.init(SYS, ADM)

    def test_los_fallos_quedan_en_el_registro(self):
        # asegura que los intentos fallidos de administración se guarden en el log manteniendo su integridad
        with self.assertRaises(BuzonError):
            self.app.register_member("carla", "Clave-larga-cc-9999", SYS, "Admin-incorrecta-1!")
        self.assertIn("admin_fail", self.app.store.log_path.read_text())
        self.assertTrue(self.app.log.verify()[0])

    def test_no_se_guarda_en_claro(self):
        # comprueba que la clave de administración se almacena como hash y nunca en texto plano en system.json
        datos = self.app.store.system_path.read_text()
        self.assertIn('"admin"', datos)
        self.assertNotIn(ADM, datos)

class NegativasLog(Base):
    # manipulaciones del registro de auditoria
    def test_log_manipulado(self):
        # cambiar una linea del registro rompe la cadena en esa entrada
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
        self.assertEqual(bad, 3)

    def test_log_entrada_borrada(self):
        # borrar una linea del registro tambien se detecta
        for _ in range(3):
            self.app.submit("a", SYS)
        path = self.app.store.log_path
        lines = path.read_text().splitlines()
        del lines[3]
        path.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.app.log.verify()[0])

    


if __name__ == "__main__":
    unittest.main()