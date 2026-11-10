# se abre con python -m buzon
import sys

from .logica import Buzon
from .menu import Menu


def main():
    # inicia la interfaz y gestiona cancelaciones 
    try:
        return Menu(Buzon("data")).run()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        return 130


sys.exit(main())
