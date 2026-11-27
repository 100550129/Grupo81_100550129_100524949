# Prueba del menú interactivo con entradas simuladas
import re
import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

# permite importar el paquete buzon desde la carpeta superior
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from buzon.menu import Menu
from buzon.logica import Buzon

# frase del sistema y contraseña de los usuarios de prueba
SYS, PW = "Frase-de-paso-del-sistema-1", "Clave-larga-segura-1234"
ADM = "Admin-del-buzon-2026!"


class TestMenu(unittest.TestCase):
    # pruebas del menú, las respuestas del usuario se simulan con listas
    def setUp(self):
        # directorio temporal y cambio de carpeta actual
        self.dir = tempfile.mkdtemp()
        self.cwd = Path.cwd()
        import os
        os.chdir(self.dir)  # los recibos se guardan en el directorio actual

    def tearDown(self):
        # vuelve a la carpeta original y borra el directorio temporal
        import os
        os.chdir(self.cwd)
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_menu(self, answers, secrets_in, admin=None):
        # ejecuta el menú con respuestas simuladas y devuelve
        buf, ans, sec = io.StringIO(), deque(answers), deque(secrets_in)
        adm = deque(admin or [])

        def ask(_prompt):
            # cada pregunta toma la siguiente respuesta; si es una función, se llama con la salida
            item = ans.popleft()
            return item(buf.getvalue()) if callable(item) else item  
        
        def ask_secret(prompt):
            # las contraseñas de administración se responden aparte
            if "administración" in prompt:  
                return adm.popleft() if adm else ADM
            return sec.popleft()

        menu = Menu(Buzon(Path(self.dir) / "data"), ask=ask, ask_secret=ask_secret)
        with contextlib.redirect_stdout(buf):
            code = menu.run()
        return code, buf.getvalue()

    def test_flujo_completo_por_menu(self):
        # recorre todo el menú: registrar, denunciar, iniciar sesión, responder y consultar
        def tracking_code(out):
            # extrae de la salida el código de seguimiento que mostró el menú
            return re.search(r"SEGUIMIENTO[^:]*: ([A-Z2-7-]+)", out).group(1)
        code, text = self.run_menu(
            ["1", "juan", "n",            # registrar usuario sin segundo factor
             "3", "Hay fraude en compras",  # enviar denuncia
             "2", "juan",               # iniciar sesión
             "1", "2", "1", "3", "1", "Recibido", "0",  # ver, leer, responder, cerrar sesión
             "4", tracking_code,            # el denunciante consulta
             "6", "0"],                     # verificar log y salir
            [SYS, SYS, PW, PW, PW])        # frase (x2 primer uso), contraseña registro (x2), login
        self.assertEqual(code, 0)
        self.assertIn("Hay fraude en compras", text)
        self.assertIn("Recibido", text)
        self.assertIn("Registro ÍNTEGRO.", text)
        self.assertIn("ÍNTEGRO", text)

    def test_errores_no_cierran_el_menu(self):
        # entradas inválidas muestran un error pero el menú sigue funcionando
        code, text = self.run_menu(
            ["1", "Juan", "juan", "n",   # usuario inválido y se vuelve a pedir
             "2", "nadie", "",   # usuario inexistente y se cancela
             "4", "no-es-codigo",
             "9", "0"],
            [SYS, SYS, PW, PW, PW])
        self.assertEqual(code, 0)
        self.assertIn("usuario inválido", text)
        self.assertIn("El usuario no existe", text)
        self.assertIn("formato inválido", text)
        self.assertIn("Opción no válida", text)


    def test_registro_repite_hasta_ser_valido(self):
        # el registro vuelve a pedir usuario y contraseña hasta que sean válidos
        code, text = self.run_menu(
            ["1", "Ana", "ana", "n", "0"],
            [SYS, SYS, "corta", PW, "otra-distinta-123", PW, PW])  
        self.assertEqual(code, 0)
        self.assertIn("usuario inválido", text)
        self.assertIn("contraseña débil", text)
        self.assertIn("no coinciden", text)
        self.assertIn("Usuario 'ana' creado", text)

    def test_login_repite_contrasena_hasta_acertar(self):
        # con una contraseña incorrecta, el login la vuelve a pedir
        code, text = self.run_menu(
            ["1", "juan", "n", "2", "juan", "0", "0"],
            [SYS, SYS, PW, PW, "mala-clave-123", PW])
        self.assertIn("Contraseña incorrecta", text)
        self.assertIn("Sesión iniciada como juan", text)

    def test_login_bloqueo_por_intentos(self):
        # 5 contraseñas incorrectas bloquean la cuenta y no se inicia sesión
        code, text = self.run_menu(
            ["1", "juan", "n", "2", "juan", "0"],
            [SYS, SYS, PW, PW] + ["mala-clave-123"] * 5)
        self.assertIn("bloqueada", text)
        self.assertNotIn("Sesión iniciada", text)

    def test_registro_cancelado(self):
        # pulsar Enter sin escribir usuario cancela el registro
        code, text = self.run_menu(["1", "", "0"], [SYS, SYS])
        self.assertIn("Registro cancelado", text)


    def test_verificar_recibo_eligiendo_por_numero(self):
        # verifica un recibo eligiéndolo por número
        code, text = self.run_menu(
            ["1", "juan", "n", "3", "texto de prueba", "5", "1", "5", "9", "0"],
            [SYS, SYS, PW, PW])
        self.assertIn("1. recibo_", text)
        self.assertIn("Recibo VÁLIDO", text)
        self.assertIn("número no válido", text)

    def test_verificar_recibo_sin_recibos(self):
        # sin recibos guardados, avisa en vez de fallar
        code, text = self.run_menu(["5", "0"], [SYS, SYS])
        self.assertIn("no hay recibos", text)

    def test_contrasena_incorrecta_se_avisa_antes_de_pedir_el_codigo(self):
        # comprueba que si la contraseña falla al iniciar sesión, el menú avisa antes de pedir el código TOTP
        import calculador

        def codigo_del_calculador(_texto):
            ruta = Path(self.dir) / "data" / "users.json"
            return calculador.codigo(calculador.obtener_secreto("dani", PW, ruta))

        code, text = self.run_menu(
            ["1", "dani", "s", "2", "dani", codigo_del_calculador, "0", "0"],
            [SYS, SYS, PW, PW, "mala-clave-123", PW])
        self.assertIn("Contraseña incorrecta", text)
        self.assertIn("Sesión iniciada como dani", text)
        self.assertEqual(text.count("Contraseña incorrecta"), 1)

    def test_segunda_verificacion_solo_acepta_s_o_n(self):
        # comprueba que al preguntar si se quiere activar la segunda verificación solo se aceptan respuestas válidas
        code, text = self.run_menu(
            ["1", "ana", "r", "", "no", "0"],   # "r" y Enter se rechazan; "no" se acepta
            [SYS, SYS, PW, PW])
        self.assertEqual(text.count("Respuesta no válida"), 2)
        self.assertIn("Usuario 'ana' creado", text)

    def test_frase_del_sistema_debil_se_vuelve_a_pedir(self):
        # comprueba que se vuelve a pedir la frase de paso del sistema cada vez que se introduce una debil
        code, text = self.run_menu(["0"], ["corta", "sinmayuscula-123456", SYS, SYS])
        self.assertEqual(text.count("frase de paso débil"), 2)

    def test_alta_exige_la_contrasena_de_administracion(self):
        # comprueba que para registrar un usuario se exige la contraseña de administración y permite reintentar tras un fallo
        code, text = self.run_menu(
            ["1", "ana", "n", "0"],
            [SYS, SYS, PW, PW],
            admin=[ADM, ADM, "Mala-admin-123!", ADM])  
        self.assertIn("contraseña de administración incorrecta", text)
        self.assertIn("Usuario 'ana' creado", text)

    def test_alta_cancelada_tras_tres_fallos_de_administracion(self):
        # verifica que el alta de usuario se cancela tras fallar tres veces la clave de administración
        code, text = self.run_menu(
            ["1", "ana", "n", "0"],
            [SYS, SYS, PW, PW],
            admin=[ADM, ADM, "Mala-admin-1!", "Mala-admin-2!", "Mala-admin-3!"])
        self.assertIn("Demasiados intentos", text)
        self.assertNotIn("Usuario 'ana' creado", text)

if __name__ == "__main__":
    unittest.main()