
import base64
import tempfile
import unittest
from buzon import cifrado as cc
from buzon.logica import Buzon
from buzon.usuarios import AuthError, AccountLockedError, BuzonError


class TestBloqueos(unittest.TestCase):

    def setUp(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.ruta = carpeta.name
        self.app = Buzon(self.ruta)

        self.sys = "Frase-sistema-123!"
        self.admin = "Admin-segura-456!"
        self.pw = "Clave-segura-789!"
        self.mala = "Clave-incorrecta-123!"
        self.t = 1800000000

        self.app.init(self.sys, self.admin)

        self.secret = base64.b32decode(
            self.app.register_member(
                "ana", self.pw, self.sys, self.admin
            )
        )

    #PRUEBA 1: Bloqueo mixto, persistencia y desbloqueo exacto
    def test_bloqueo_mixto_y_desbloqueo_exacto(self):

        # Dos contraseñas incorrectas
        for _ in range(2):
            with self.assertRaises(AuthError) as error:
                self.app.auth.authenticate(
                    "ana", self.mala, "", now=self.t
                )
            self.assertNotIsInstance(
                error.exception, AccountLockedError
            )

        # Dos TOTP incorrectos, todavía no hay bloqueo
        for _ in range(2):
            with self.assertRaises(AuthError) as error:
                self.app.auth.authenticate(
                    "ana", self.pw, "", now=self.t
                )
            self.assertNotIsInstance(
                error.exception, AccountLockedError
            )

        # Quinto fallo: bloqueo de la cuenta
        with self.assertRaises(AccountLockedError):
            self.app.auth.authenticate(
                "ana", self.pw, "", now=self.t
            )

        # Nueva instancia del programa con los mismos datos
        app = Buzon(self.ruta)

        # Intenta acceder antes de finalizar el bloqueo
        for tiempo in (self.t + 299, self.t + 299.999):
            with self.assertRaises(AccountLockedError):
                app.auth.authenticate(
                    "ana", self.pw,
                    cc.totp_now(self.secret, tiempo),
                    now=tiempo
                )

        # Acceso en el instante exacto del desbloqueo
        tiempo = self.t + 300
        miembro = app.auth.authenticate(
            "ana", self.pw,
            cc.totp_now(self.secret, tiempo),
            now=tiempo
        )

        self.assertEqual(miembro.username, "ana")

    #PRUEBA 2: Un inicio de sesión correcto reinicia los fallos
    def test_login_completo_reinicia_fallos(self):

        # Cuatro contraseñas incorrectas
        for _ in range(4):
            with self.assertRaises(AuthError) as error:
                self.app.auth.authenticate(
                    "ana", self.mala, "", now=self.t
                )
            self.assertNotIsInstance(
                error.exception, AccountLockedError
            )

        # Inicio de sesión correcto
        self.app.auth.authenticate(
            "ana", self.pw,
            cc.totp_now(self.secret, self.t),
            now=self.t
        )

        # Un nuevo fallo no debe bloquear la cuenta
        with self.assertRaises(AuthError) as error:
            self.app.auth.authenticate(
                "ana", self.mala, "", now=self.t
            )

        self.assertNotIsInstance(
            error.exception, AccountLockedError
        )

        # El contador debe tener únicamente un fallo
        self.assertEqual(
            self.app.auth._users()["ana"]["failed"], 1
        )

    #PRUEBA 3: Bloqueo y desbloqueo de administración
    def test_bloqueo_admin_limite_exacto(self):

        # Dos intentos incorrectos sin bloqueo
        for _ in range(2):
            with self.assertRaisesRegex(BuzonError, "incorrecta"):
                self.app.verify_admin(self.mala, now=self.t)

        # Tercer intento: bloqueo del registro
        with self.assertRaisesRegex(BuzonError, "bloqueado"):
            self.app.verify_admin(self.mala, now=self.t)

        # Nueva instancia con los mismos datos
        app = Buzon(self.ruta)

        # Contraseña correcta antes del desbloqueo
        for tiempo in (self.t + 299, self.t + 299.999):
            with self.assertRaisesRegex(BuzonError, "bloqueado"):
                app.verify_admin(self.admin, now=tiempo)

        # Contraseña correcta en el instante del desbloqueo
        app.verify_admin(self.admin, now=self.t + 300)


if __name__ == "__main__":
    unittest.main()
