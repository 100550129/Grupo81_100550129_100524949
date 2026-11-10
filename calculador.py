# muestra los codigos de segundo paso de un miembro del comite
# uso: python calculador.py
# pide usuario y contrasena
# qda un codigo y cuanto queda para que cambie. ctrl-c para salir

import getpass
import json
import os
import sys
import time
from pathlib import Path

from buzon import cifrado as cc


class ErrorCalculador(Exception):
    pass


class SinDatos(ErrorCalculador):
    # no existe el fichero de usuarios
    pass


def ruta_usuarios() -> Path:
    # mismo sitio que usa el programa, asi si cambias BUZON_DATA esto also va detras
    return Path(os.environ.get("BUZON_DATA", "data")) / "users.json"


def cargar_usuario(usuario: str, ruta: Path = None) -> dict:
    # primero se mira el usuario y luego se pide la contrasena
    try:
        usuarios = json.loads((ruta or ruta_usuarios()).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SinDatos("No hay datos: crea antes un usuario en VozSegura")
    u = usuarios.get(usuario)
    if u is None:
        raise ErrorCalculador("Usuario no encontrado")
    if u.get("totp") is None:
        raise ErrorCalculador("Este usuario no tiene activada la segunda verificación")
    return u


def obtener_secreto(usuario: str, password: str, ruta: Path = None) -> bytes:
    # autentica la contraseña y descifra el secreto TOTP usando el AAD correspondiente 
    u = cargar_usuario(usuario, ruta)
    if not cc.verify_password(password, u["pw"]):
        raise ErrorCalculador("Contraseña incorrecta")
    try:
        return cc.unprotect_bytes(u["totp"], password, b"totp|" + usuario.encode())
    except cc.CryptoError:
        raise ErrorCalculador("Contraseña incorrecta")


def codigo(secreto: bytes, ahora: float = None) -> str:
    return cc.totp_now(secreto, ahora)


def segundos_restantes(ahora: float = None) -> int:
    # calcula los segundos restantes antes de que expire el TOTP actual
    paso = cc.TOTP_PASO
    return paso - int((time.time() if ahora is None else ahora) % paso)


def main() -> int:
    # valida usuario, autentica credenciales y crea el código TOTP en consola
    while True:
        usuario = input("Usuario (Enter para salir): ").strip()
        if not usuario:
            return 0
        try:
            cargar_usuario(usuario)
            break
        except SinDatos as exc:
            print(f"Error: {exc}")
            return 1
        except ErrorCalculador as exc:
            print(f"Error: {exc}. Inténtalo de nuevo.")
    for _ in range(3):
        password = getpass.getpass("Contraseña (no se ve al escribir): ")
        try:
            secreto = obtener_secreto(usuario, password)
            break
        except ErrorCalculador as exc:
            print(f"Error: {exc}. Inténtalo de nuevo.")
    else:
        print("Demasiados intentos.")
        return 1
    print(f"Código de segundo paso de {usuario} (cada código dura {cc.TOTP_PASO} s). Ctrl+C para salir:")
    try:
        while True:
            # sobrescribe constantemente la línea de consola con el código actual y su tiempo restante
            texto = f"{usuario}: {codigo(secreto)}   (cambia en {segundos_restantes():3d} s)"
            print("\r" + texto.ljust(60), end="", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nHasta pronto.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
