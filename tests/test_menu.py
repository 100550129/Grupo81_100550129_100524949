"""Prueba del menú interactivo con entradas simuladas."""
import re
import shutil
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

# Permite importar el paquete buzon desde la carpeta superior
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from buzon.menu import Menu
from buzon.logica import Buzon

# Frase del sistema y contraseña de los usuarios de prueba
SYS, PW = "frase-de-paso-del-sistema", "clave-larga-segura-1234"


class TestMenu(unittest.TestCase):
    # Pruebas del menú: las respuestas del usuario se simulan con listas
    def setUp(self):
        # Directorio temporal y cambio de carpeta actual
        self.dir = tempfile.mkdtemp()
        self.cwd = Path.cwd()
        import os
        os.chdir(self.dir)  # los recibos se guardan en el directorio actual

    def tearDown(self):
        # Vuelve a la carpeta original y borra el directorio temporal
        import os
        os.chdir(self.cwd)
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_menu(self, answers, secrets_in):
        # Ejecuta el menú con respuestas simuladas y devuelve (código de salida, texto mostrado)
        # answers: lo que se escribe | secrets_in: contraseñas y frases (entrada oculta)
        out, ans, sec = [], deque(answers), deque(secrets_in)

        def ask(_prompt):
            # Cada pregunta toma la siguiente respuesta; si es una función, se llama con la salida
            item = ans.popleft()
            return item(out) if callable(item) else item

        menu = Menu(Buzon(Path(self.dir) / "data"), ask=ask, ask_secret=lambda _p: sec.popleft(), out=out.append)
        code = menu.run()
        return code, "\n".join(out)

    def test_flujo_completo_por_menu(self):
        # Recorre todo el menú: registrar, denunciar, iniciar sesión, responder y consultar
        def tracking_code(out):
            # Extrae de la salida el código de seguimiento que mostró el menú
            return re.search(r"SEGUIMIENTO[^:]*: ([A-Z2-7-]+)", "\n".join(out)).group(1)
        code, text = self.run_menu(
            ["1", "juan", "n",            # registrar usuario sin segundo factor
             "3", "Hay fraude en compras",  # enviar denuncia
             "2", "juan", "",               # iniciar sesión
             "1", "2", "1", "3", "1", "Recibido", "0",  # ver, leer, responder, cerrar sesión
             "4", tracking_code,            # el denunciante consulta
             "6", "0"],                     # verificar log y salir
            [SYS, SYS, PW, PW, PW])        # frase (x2 primer uso), contraseña registro (x2), login
        self.assertEqual(code, 0)
        self.assertIn("Hay fraude en compras", text)
        self.assertIn("Recibido", text)
        self.assertIn("verificados", text)
        self.assertIn("ÍNTEGRO", text)

    def test_errores_no_cierran_el_menu(self):
        # Entradas inválidas muestran un error pero el menú sigue funcionando
        code, text = self.run_menu(
            ["1", "Juan", "juan", "n",   # usuario inválido (mayúscula) y se vuelve a pedir
             "2", "nadie", "",   # login: usuario inexistente y se cancela
             "4", "no-es-codigo",
             "9", "0"],
            [SYS, SYS, PW, PW, PW])
        self.assertEqual(code, 0)
        self.assertIn("usuario inválido", text)
        self.assertIn("El usuario no existe", text)
        self.assertIn("formato inválido", text)
        self.assertIn("Opción no válida", text)


    def test_registro_repite_hasta_ser_valido(self):
        # El registro vuelve a pedir usuario y contraseña hasta que sean válidos
        code, text = self.run_menu(
            ["1", "Ana", "ana", "n", "0"],
            [SYS, SYS, "corta", PW, "otra-distinta-123", PW, PW])  # débil -> no coincide -> correcta
        self.assertEqual(code, 0)
        self.assertIn("usuario inválido", text)
        self.assertIn("contraseña débil", text)
        self.assertIn("no coinciden", text)
        self.assertIn("Usuario 'ana' creado", text)

    def test_login_repite_contrasena_hasta_acertar(self):
        # Con una contraseña incorrecta, el login la vuelve a pedir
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
        # Pulsar Enter sin escribir usuario cancela el registro
        code, text = self.run_menu(["1", "", "0"], [SYS, SYS])
        self.assertIn("Registro cancelado", text)


    def test_verificar_recibo_eligiendo_por_numero(self):
        # Verifica un recibo eligiéndolo por número; un número fuera de rango da error
        code, text = self.run_menu(
            ["1", "juan", "n", "3", "texto de prueba", "5", "1", "5", "9", "0"],
            [SYS, SYS, PW, PW])
        self.assertIn("1. recibo_", text)
        self.assertIn("Recibo VÁLIDO", text)
        self.assertIn("número no válido", text)

    def test_verificar_recibo_sin_recibos(self):
        # Sin recibos guardados, avisa en vez de fallar
        code, text = self.run_menu(["5", "0"], [SYS, SYS])
        self.assertIn("no hay recibos", text)

    def test_segunda_verificacion_solo_acepta_s_o_n(self):
        code, text = self.run_menu(
            ["1", "ana", "r", "", "no", "0"],   # "r" y Enter se rechazan; "no" se acepta
            [SYS, SYS, PW, PW])
        self.assertEqual(text.count("Respuesta no válida"), 2)
        self.assertIn("Usuario 'ana' creado", text)

if __name__ == "__main__":
    unittest.main()