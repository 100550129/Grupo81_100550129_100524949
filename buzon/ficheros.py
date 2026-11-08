"""Persistencia en ficheros JSON con permisos restrictivos (0600/0700) y escritura atómica."""
import json
import os
from pathlib import Path


class Store:
    # Gestiona todas las rutas y la lectura/escritura de ficheros del sistema
    def __init__(self, root):
        # Rutas de todos los ficheros a partir del directorio de datos
        self.root = Path(root)
        self.reports = self.root / "reports"
        self.system_path = self.root / "system.json"
        self.users_path = self.root / "users.json"
        self.logkey_path = self.root / "log.key"
        self.log_path = self.root / "audit.log"

    def init_dirs(self):
        # Crea los directorios; 0o700 = solo accesible por el propietario
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reports.mkdir(mode=0o700, exist_ok=True)

    def read_json(self, path, default=None):
        # Lee un JSON; si el fichero no existe devuelve default
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default

    def write_json(self, path, obj):
        """Reemplazo atómico: nunca queda un fichero a medio escribir."""
        # Se escribe en un .tmp y luego se renombra al nombre final
        tmp = Path(str(path) + ".tmp")
        # 0o600 = lectura y escritura solo para el propietario
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1)
            fh.flush()
            # fsync fuerza que los datos lleguen al disco antes de renombrar
            os.fsync(fh.fileno())
        # replace es atómico: o queda el antiguo o el nuevo completo
        os.replace(tmp, path)

    def create_json(self, path, obj):
        """Creación exclusiva: falla si ya existe (evita sobrescribir/repetir IDs)."""
        # O_EXCL lanza error si el fichero ya existe
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1)

    def read_bytes(self, path):
        # Lee un fichero binario completo
        with open(path, "rb") as fh:
            return fh.read()

    def create_bytes(self, path, data: bytes):
        # Crea un fichero binario nuevo; falla si ya existe (O_EXCL)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)