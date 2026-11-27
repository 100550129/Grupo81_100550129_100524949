# pruebas del calculador de segundo paso
import base64
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# permite importar calculador.py y buzon
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import calculador as calc
from buzon import cifrado as cc
from buzon.logica import Buzon
from buzon.usuarios import AccountLockedError, AuthError

SYS = "Frase-de-paso-del-sistema-1"
ADM = "Admin-del-buzon-2026!"
PW = "Clave-larga-dd-1111"
MALA = "Clave-incorrecta-123"


class TestCalculador(unittest.TestCase):
    def setUp(self):
        # crea un entorno temporal con un miembro con segunda verificación y otro sin ella
        self.dir = tempfile.mkdtemp()
        self.app = Buzon(self.dir)
        self.app.init(SYS, ADM)
        self.secreto = base64.b32decode(self.app.register_member("dani", PW, SYS, ADM))
        self.app.register_member("beto", "Clave-larga-bb-2222", SYS, ADM, use_totp=False)
        self.ruta = Path(self.dir) / "users.json"

    def tearDown(self):
        # limpia los archivos temporales al terminar cada test
        shutil.rmtree(self.dir, ignore_errors=True)

    def fallar(self, veces):
        # repite intentos fallidos de contraseña en el calculador
        for _ in range(veces):
            with self.assertRaises(calc.ErrorCalculador):
                calc.obtener_secreto("dani", MALA, self.ruta)

    # funcionamiento básico del calculador y generación de códigos
    def test_devuelve_el_secreto_con_la_contrasena_correcta(self):
        self.assertEqual(calc.obtener_secreto("dani", PW, self.ruta), self.secreto)

    def test_el_codigo_del_calculador_inicia_sesion(self):
        t = 1_800_000_000
        otp = calc.codigo(calc.obtener_secreto("dani", PW, self.ruta), t)
        self.assertEqual(self.app.auth.authenticate("dani", PW, otp, now=t).username, "dani")

    def test_segundos_restantes_en_rango(self):
        self.assertEqual(calc.segundos_restantes(0), cc.TOTP_PASO)
        self.assertEqual(calc.segundos_restantes(cc.TOTP_PASO - 1), 1)

    # errores de usuario y ficheros inexistentes
    def test_usuario_inexistente(self):
        with self.assertRaises(calc.ErrorCalculador) as ctx:
            calc.obtener_secreto("nadie", PW, self.ruta)
        self.assertIn("Usuario no encontrado", str(ctx.exception))

    def test_usuario_sin_segunda_verificacion(self):
        with self.assertRaises(calc.ErrorCalculador) as ctx:
            calc.obtener_secreto("beto", "Clave-larga-bb-2222", self.ruta)
        self.assertIn("no tiene activada", str(ctx.exception))

    def test_el_usuario_se_comprueba_antes_de_la_contrasena(self):
        self.assertIn("totp", calc.cargar_usuario("dani", self.ruta))
        with self.assertRaises(calc.ErrorCalculador):
            calc.cargar_usuario("nadie", self.ruta)
        with self.assertRaises(calc.ErrorCalculador):
            calc.cargar_usuario("beto", self.ruta)

    def test_sin_datos(self):
        with self.assertRaises(calc.SinDatos):
            calc.cargar_usuario("dani", Path(self.dir) / "no_existe.json")

    # bloqueo de cuenta tras 5 intentos fallidos
    def test_contrasena_incorrecta(self):
        with self.assertRaises(calc.ErrorCalculador) as ctx:
            calc.obtener_secreto("dani", MALA, self.ruta)
        self.assertIn("Contraseña incorrecta", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, calc.Bloqueado)

    def test_5_fallos_seguidos_bloquean_la_cuenta(self):
        self.fallar(4)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", MALA, self.ruta)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", PW, self.ruta)

    def test_4_fallos_no_bloquean(self):
        self.fallar(4)
        self.assertEqual(calc.obtener_secreto("dani", PW, self.ruta), self.secreto)

    def test_el_bloqueo_se_levanta_pasado_el_tiempo(self):
        self.fallar(4)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", MALA, self.ruta)
        usuarios = json.loads(self.ruta.read_text())
        usuarios["dani"]["locked_until"] = 0
        self.ruta.write_text(json.dumps(usuarios))
        self.assertEqual(calc.obtener_secreto("dani", PW, self.ruta), self.secreto)

    def test_el_bloqueo_no_afecta_a_otros_usuarios(self):
        self.fallar(4)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", MALA, self.ruta)
        self.assertEqual(self.app.auth.authenticate("beto", "Clave-larga-bb-2222", "").username, "beto")

    # sincronización de fallos y bloqueo entre calculador y menú principal
    def test_los_fallos_del_calculador_y_del_menu_suman(self):
        self.fallar(3)
        with self.assertRaises(AuthError):
            self.app.auth.authenticate("dani", MALA, "", solo_contrasena=True)
        with self.assertRaises(AccountLockedError):
            self.app.auth.authenticate("dani", MALA, "", solo_contrasena=True)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", PW, self.ruta)

    def test_el_bloqueo_del_menu_tambien_bloquea_el_calculador(self):
        for _ in range(4):
            with self.assertRaises(AuthError):
                self.app.auth.authenticate("dani", MALA, "", solo_contrasena=True)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", MALA, self.ruta)
        with self.assertRaises(AccountLockedError):
            self.app.auth.authenticate("dani", PW, "", solo_contrasena=True)

    # registro de intentos fallidos y bloqueos en la auditoría
    def test_los_fallos_quedan_en_el_registro_de_auditoria(self):
        self.fallar(2)
        texto = self.app.store.log_path.read_text()
        self.assertEqual(texto.count('"motivo": "password"'), 2)
        self.assertTrue(self.app.log.verify()[0])

    def test_el_bloqueo_tambien_queda_en_el_registro(self):
        self.fallar(4)
        with self.assertRaises(calc.Bloqueado):
            calc.obtener_secreto("dani", MALA, self.ruta)
        self.assertIn("account_locked", self.app.store.log_path.read_text())


if __name__ == "__main__":
    unittest.main()