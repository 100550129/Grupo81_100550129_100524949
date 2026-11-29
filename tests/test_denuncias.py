
import tempfile
import unittest
from buzon.logica import Buzon
from buzon.usuarios import BuzonError


class TestValoresLimiteDenuncias(unittest.TestCase):

    def setUp(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.app = Buzon(carpeta.name)

        self.sys = "Frase-sistema-123!"
        admin = "Admin-segura-456!"
        pw = "Clave-segura-789!"

        self.app.init(self.sys, admin)
        self.app.register_member(
            "ana", pw, self.sys, admin, use_totp=False
        )
        self.miembro = self.app.auth.authenticate("ana", pw, "")

    # PRUEBA 1: Cifrado y recuperación de textos Unicode con longitudes límite
    def test_longitudes_validas_unicode(self):

        for longitud in (1, 9999, 10000):
            with self.subTest(longitud=longitud):

                texto = "🔐" * longitud

                codigo, recibo = self.app.submit(texto, self.sys)
                rid = recibo["id"]

                # Verifica el recibo
                self.assertTrue(
                    self.app.verify_receipt(recibo)
                )

                # Comprueba que la denuncia se recupera intacta
                self.assertEqual(
                    self.app.read_report(self.miembro, rid),
                    texto
                )

                # Envía una respuesta de la misma longitud
                self.assertEqual(
                    self.app.reply(self.miembro, rid, texto), 1
                )

                # Comprueba que la respuesta se recupera intacta
                self.assertEqual(
                    self.app.check(codigo)[0]["text"],
                    texto
                )

    # PRUEBA 2: Las denuncias inválidas no deben generar archivos ni modificar el registro
    def test_denuncias_invalidas(self):

        archivos = set(self.app.store.reports.iterdir())
        log = self.app.store.log_path.read_bytes()

        for texto in ("", " \t\n", "A" * 10001):
            with self.subTest(longitud=len(texto)):

                with self.assertRaises(BuzonError):
                    self.app.submit(texto, self.sys)

                self.assertEqual(
                    set(self.app.store.reports.iterdir()),
                    archivos
                )

                self.assertEqual(
                    self.app.store.log_path.read_bytes(),
                    log
                )

    # PRUEBA 3: Las respuestas inválidas no deben modificar una denuncia existente
    def test_respuestas_invalidas_no_modifican_denuncia(self):

        codigo, recibo = self.app.submit(
            "Denuncia de prueba", self.sys
        )
        rid = recibo["id"]

        self.app.reply(
            self.miembro, rid, "Primera respuesta"
        )

        ruta = self.app.store.reports / f"{rid}.json"
        original = ruta.read_bytes()
        log = self.app.store.log_path.read_bytes()

        for texto in ("", " \t\n", "A" * 10001):
            with self.subTest(longitud=len(texto)):

                with self.assertRaises(BuzonError):
                    self.app.reply(self.miembro, rid, texto)

                # Comprueba que el archivo no se ha modificado
                self.assertEqual(ruta.read_bytes(), original)

                self.assertEqual(
                    self.app.store.log_path.read_bytes(),
                    log
                )

        # Comprueba que todavía se puede responder
        self.assertEqual(
            self.app.reply(
                self.miembro, rid, "Segunda respuesta"
            ), 2
        )

        # Comprueba que las respuestas mantienen su orden
        self.assertEqual(
            [r["text"] for r in self.app.check(codigo)],
            ["Primera respuesta", "Segunda respuesta"]
        )


if __name__ == "__main__":
    unittest.main()
