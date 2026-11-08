"""Interfaz de línea de comandos.  Uso: python -m buzon <comando> [--data DIR]"""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .usuarios import BuzonError
from .cifrado import CryptoError
from .menu import Menu
from .logica import Buzon


def ask(prompt, env=None, secret=False):
    """Pide un dato. Las variables de entorno permiten uso no interactivo (demos/tests)."""
    # Si la variable de entorno existe, se usa y no se pregunta
    if env and os.environ.get(env):
        return os.environ[env]
    # secret=True oculta lo que se escribe (contraseñas)
    return getpass.getpass(prompt) if secret else input(prompt)


def read_text(args):
    # Orden de prioridad: fichero, texto por argumento, entrada estándar
    if args.file:
        return Path(args.file).read_text(encoding="utf-8")
    if args.text:
        return args.text
    # Solo avisa si es una terminal (no si viene por pipe)
    if sys.stdin.isatty():
        print("Escribe el texto (termina con Ctrl-D):")
    return sys.stdin.read()


def login(app):
    # Pide usuario, contraseña y TOTP, y devuelve el miembro autenticado
    return app.auth.authenticate(ask("Usuario: ", "BUZON_USER"),
                                 ask("Contraseña: ", "BUZON_PASSWORD", True),
                                 ask("Código TOTP: ", "BUZON_OTP"))


def cmd_init(app, args):
    # Inicializa el sistema con una frase de paso
    p = ask("Frase de paso del sistema: ", "BUZON_SYSTEM_PASSPHRASE", True)
    # Pide repetirla solo en modo interactivo (sin variable de entorno)
    if not os.environ.get("BUZON_SYSTEM_PASSPHRASE") and p != getpass.getpass("Repítela: "):
        raise BuzonError("las frases no coinciden")
    app.init(p)
    print("[debug] Sistema inicializado: firma Ed25519 (256 bits), clave privada protegida con scrypt+AES-256-GCM")


def cmd_register(app, args):
    # Alta de un miembro; requiere la frase de paso del sistema
    app.unlock_system(ask("Frase de paso del sistema (autoriza el alta): ", "BUZON_SYSTEM_PASSPHRASE", True))
    user = ask("Nuevo usuario: ", "BUZON_USER")
    pw = ask("Contraseña (mín. 12 caracteres): ", "BUZON_PASSWORD", True)
    if not os.environ.get("BUZON_PASSWORD") and pw != getpass.getpass("Repítela: "):
        raise BuzonError("las contraseñas no coinciden")
    # register devuelve el secreto TOTP, o None si no se usa segundo factor
    secret = app.auth.register(user, pw, use_totp=not args.sin_totp)
    if secret is None:
        print(f"Miembro '{user}' creado (solo contraseña, sin segundo factor).")
    else:
        # El secreto solo se muestra ahora; no se puede volver a ver
        print(f"Miembro '{user}' creado. Configura tu app TOTP (se muestra UNA sola vez):")
        print(f"  Secreto Base32: {secret}")
        print(f"  URI: otpauth://totp/VozSegura:{user}?secret={secret}&issuer=VozSegura")
    print("[debug] scrypt (N=2^15,r=8,p=1) | claves X25519 y Ed25519 (256 bits) protegidas con AES-256-GCM")


def cmd_menu(app, args):
    # Abre el menú interactivo
    return Menu(app).run()


def cmd_submit(app, args):
    # Envía una denuncia: devuelve el código de seguimiento y un recibo firmado
    code, receipt = app.submit(read_text(args), ask("Frase de paso del sistema: ", "BUZON_SYSTEM_PASSPHRASE", True))
    # Guarda el recibo en recibos/ salvo que se indique otra ruta
    Path("recibos").mkdir(exist_ok=True)
    out = Path(args.receipt_out or Path("recibos") / f"recibo_{receipt['id']}.json")
    out.write_text(json.dumps(receipt, indent=1), encoding="utf-8")
    print("Denuncia registrada y cifrada.")
    print(f"  CÓDIGO DE SEGUIMIENTO (guárdalo, no se puede recuperar): {code}")
    print(f"  Recibo firmado guardado en: {out}")
    print("[debug] AES-256-GCM (nonce 96 bits) | X25519+HKDF-SHA256 | recibo firmado Ed25519")


def cmd_check(app, args):
    # Consulta las respuestas a una denuncia con su código de seguimiento
    replies = app.check(args.code or ask("Código de seguimiento: ", "BUZON_CODE", True))
    if not replies:
        print("Tu denuncia está registrada. Aún no hay respuestas.")
    for r in replies:
        print(f"[{r['seq']}] {r['author']}: {r['text']}   (AEAD y firma Ed25519 verificados)")


def cmd_verify_receipt(app, args):
    # Comprueba la firma de un recibo guardado
    ok = app.verify_receipt(json.loads(Path(args.file).read_text(encoding="utf-8")))
    print("Recibo VÁLIDO (firma Ed25519 correcta)" if ok else "Recibo INVÁLIDO: rechazado")
    # Código de salida 2 si es inválido
    return 0 if ok else 2


def cmd_list(app, args):
    # Lista las denuncias (solo para miembros autenticados)
    login(app)
    for rid, created, n in app.list_reports():
        print(f"{rid}  creada={created}  respuestas={n}")


def cmd_read(app, args):
    # Lee una denuncia por id (solo miembros)
    print(app.read_report(login(app), args.id))


def cmd_reply(app, args):
    # Responde a una denuncia; reply devuelve el número de la respuesta
    member = login(app)
    print(f"Respuesta #{app.reply(member, args.id, read_text(args))} registrada (cifrada y firmada)")


def cmd_verify_log(app, args):
    # Comprueba la integridad del registro de auditoría
    # n = nº de entradas si es correcto, o la entrada donde se rompe la cadena
    ok, n = app.log.verify()
    print(f"Registro de auditoría ÍNTEGRO ({n} entradas, cadena HMAC-SHA256 correcta)" if ok
          else f"Registro MANIPULADO: la cadena se rompe en la entrada {n}")
    return 0 if ok else 2


def build_parser():
    # Define los comandos y sus argumentos; cada uno enlaza con su función cmd_*
    p = argparse.ArgumentParser(prog="buzon", description="VozSegura: buzón de denuncias anónimas cifrado")
    p.add_argument("--data", default=os.environ.get("BUZON_DATA", "data"), help="directorio de datos")
    p.set_defaults(fn=cmd_menu)  # sin subcomando: abre el menú interactivo
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("menu", help="menú interactivo (por defecto)").set_defaults(fn=cmd_menu)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    s = sub.add_parser("register-member")
    s.add_argument("--sin-totp", action="store_true", help="no activar el segundo factor (código del móvil)")
    s.set_defaults(fn=cmd_register)
    s = sub.add_parser("submit")
    s.add_argument("--file"), s.add_argument("--text"), s.add_argument("--receipt-out")
    s.set_defaults(fn=cmd_submit)
    s = sub.add_parser("check")
    s.add_argument("--code")
    s.set_defaults(fn=cmd_check)
    s = sub.add_parser("verify-receipt")
    s.add_argument("--file", required=True)
    s.set_defaults(fn=cmd_verify_receipt)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    s = sub.add_parser("read")
    s.add_argument("--id", required=True)
    s.set_defaults(fn=cmd_read)
    s = sub.add_parser("reply")
    s.add_argument("--id", required=True)
    s.add_argument("--file"), s.add_argument("--text")
    s.set_defaults(fn=cmd_reply)
    sub.add_parser("verify-log").set_defaults(fn=cmd_verify_log)
    return p


def main(argv=None):
    # Punto de entrada: ejecuta el comando elegido y devuelve el código de salida
    args = build_parser().parse_args(argv)
    try:
        return args.fn(Buzon(args.data), args) or 0
    except BuzonError as exc:
        # Error de uso o de lógica (salida 1)
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except CryptoError as exc:
        # Datos manipulados o clave incorrecta (salida 2)
        print(f"VERIFICACIÓN FALLIDA, datos rechazados: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"Error: no se pudo leer el fichero o su formato es inválido ({exc})", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        # 130 = salida estándar al cancelar con Ctrl-C
        print("\nCancelado.", file=sys.stderr)
        return 130