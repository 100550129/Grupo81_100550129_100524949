"""Calculador de códigos de segundo paso de VozSegura (TOTP, RFC 6238).

Programa APARTE de la aplicación: simula la app autenticadora del móvil.

Uso: ejecútalo sin más (python calculador.py). Muestra el código vigente de cada usuario con la cuenta
atrás y se actualiza solo. Ctrl+C para salir.

Cálculo: HMAC-SHA1(secreto, nº de tramo) -> truncamiento dinámico -> 6 dígitos. 
"""
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

# Fichero con los secretos, junto a este script
FICHERO = Path(__file__).with_name("segunda_verificacion") / "secretos.json"
PASO = 90      # segundos de validez de cada código: debe coincidir con TOTP_PASO de buzon/cifrado.py
DIGITOS = 6


def codigo(secreto_b32: str, ahora: float = None, paso: int = PASO) -> str:
    """Código de 6 dígitos vigente para ese secreto (Base32) en el instante `ahora`."""
    # Quita espacios y pasa a mayúsculas antes de decodificar
    limpio = "".join(secreto_b32.split()).upper()
    try:
        # Repone el relleno "=" que falta en Base32
        clave = base64.b32decode(limpio + "=" * (-len(limpio) % 8))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("token inválido: debe estar en Base32 (letras A-Z y números 2-7)") from exc
    if not clave:
        raise ValueError("token vacío")
    # Contador = tiempo actual // paso (cambia cada PASO segundos)
    contador = int((time.time() if ahora is None else ahora) // paso)
    # HMAC-SHA1 del contador (8 bytes big-endian)
    digest = hmac.new(clave, struct.pack(">Q", contador), hashlib.sha1).digest()
    # Truncado dinámico: el último nibble marca desde dónde leer 4 bytes
    desplazamiento = digest[-1] & 0x0F
    # Se quita el bit de signo y se queda con los últimos 6 dígitos
    numero = struct.unpack(">I", digest[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF
    return f"{numero % 10 ** DIGITOS:0{DIGITOS}d}"


def segundos_restantes(ahora: float = None, paso: int = PASO) -> int:
    # Segundos que quedan hasta que cambie el código
    return paso - int((time.time() if ahora is None else ahora) % paso)


def cargar(ruta: Path = None) -> dict:
    # Lee los secretos {usuario: secreto}; si el fichero no existe, devuelve {}
    try:
        return json.loads((ruta or FICHERO).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def guardar(secretos: dict, ruta: Path = None):
    # Guarda la segunda verificación; 0o600 = solo el propietario puede leer y escribir
    ruta = ruta or FICHERO
    ruta.parent.mkdir(exist_ok=True)  # crea la carpeta segunda_verificacion si no existe
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(secretos, fh, indent=1)


def pedir_secreto():
    """Solo si aún no hay ninguno: permite escribir el secreto a mano."""
    usuario = input("Usuario: ").strip()
    # Enter vacío = salir sin guardar
    if not usuario:
        return
    # getpass oculta lo que se escribe
    secreto = getpass.getpass("Clave: ")
    try:
        codigo(secreto)  # comprueba que es válido antes de guardarlo
    except ValueError as exc:
        print(f"Error: {exc}")
        return
    guardar({usuario: "".join(secreto.split()).upper()})


def linea(secretos: dict) -> str:
    # Construye la línea a mostrar: "usuario: código | ..." y la cuenta atrás
    partes = [f"{u}: {codigo(s)}" for u, s in secretos.items()]
    return "  |  ".join(partes) + f"   (cambia en {segundos_restantes():3d} s)"


def main():
    # Muestra los códigos y los actualiza cada segundo hasta hacer Ctrl+C
    secretos = cargar()
    if not secretos:
        print("Aún no hay usuarios con segundo paso. (Enter para salir)")
        pedir_secreto()
        secretos = cargar()
        # Si sigue sin haber secretos, termina
        if not secretos:
            return 0
    print(f"Token de segunda verificación (cada código dura {PASO} s). Ctrl+C para salir:")
    try:
        while True:
            secretos = cargar()  # por si se registra otro usuario mientras está abierto
            # \r vuelve al inicio de la línea para sobrescribirla; ljust borra restos de la anterior
            print("\r" + linea(secretos).ljust(79), end="", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nHasta pronto.")
    return 0


if __name__ == "__main__":
    sys.exit(main())