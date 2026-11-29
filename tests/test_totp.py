
import unittest
from buzon import cifrado as cc


class TestValoresLimiteTOTP(unittest.TestCase):

    def setUp(self):
        self.secret = b"12345678901234567890"
        self.t = 900

    # Longitud inferior al mínimo: 5 caracteres
    def test_totp_5_digitos(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "12345", now=self.t)
        )

    # Longitud exacta: 6 caracteres
    def test_totp_6_digitos(self):
        codigo = cc.totp_now(self.secret, self.t)
        self.assertEqual(
            cc.verify_totp(self.secret, codigo, now=self.t), 10
        )

    # Longitud superior al máximo: 7 caracteres
    def test_totp_7_digitos(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "1234567", now=self.t)
        )

    #Seis dígitos Unicode que no pertenecen a ASCII
    def test_totp_unicode(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "１２３４５６", now=self.t)
        )

    #Mezcla de dígitos ASCII y Unicode
    def test_totp_unicode_mixto(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "12345６", now=self.t)
        )

    #Superíndice reconocido por isdigit()
    def test_totp_superindice(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "12345²", now=self.t)
        )

    #Seis caracteres ASCII, pero no todos numéricos
    def test_totp_letra(self):
        self.assertIsNone(
            cc.verify_totp(self.secret, "12345A", now=self.t)
        )

    #Código válido que comienza por cero
    def test_totp_cero_inicial(self):
        for contador in range(1, 1000):
            tiempo = contador * 90
            codigo = cc.totp_now(self.secret, tiempo)

            if codigo.startswith("0"):
                self.assertEqual(len(codigo), 6)
                self.assertEqual(
                    cc.verify_totp(self.secret, codigo, now=tiempo),
                    contador
                )
                return

        self.fail("No se ha encontrado un TOTP con cero inicial")

    #Un milisegundo antes de caducar
    def test_totp_antes_caducidad(self):
        codigo = cc.totp_now(self.secret, 900)
        self.assertEqual(
            cc.verify_totp(self.secret, codigo, now=989.999), 10
        )

    #Instante exacto de caducidad
    def test_totp_caducidad_exacta(self):
        codigo = cc.totp_now(self.secret, 900)
        self.assertIsNone(
            cc.verify_totp(self.secret, codigo, now=990)
        )

    #Un milisegundo después de caducar
    def test_totp_despues_caducidad(self):
        codigo = cc.totp_now(self.secret, 900)
        self.assertIsNone(
            cc.verify_totp(self.secret, codigo, now=990.001)
        )


if __name__ == "__main__":
    unittest.main()
