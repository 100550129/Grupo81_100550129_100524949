# Gestor de lectura y escritura del sistema de archivos, rutas, json y permisos
# los ficheros se crean con 0600 y las carpetas con 0700

import json
import os
from pathlib import Path


class Store:

    def __init__(self, root):
        # todas las rutas se construyen aqui
        self.root = Path(root)
        self.reports = self.root / "reports"
        self.system_path = self.root / "system.json"
        self.users_path = self.root / "users.json"
        self.logkey_path = self.root / "log.key"
        self.log_path = self.root / "audit.log"

    def init_dirs(self):
        # 0700 porque dentro estan las claves y las denuncias
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reports.mkdir(mode=0o700, exist_ok=True)

    def read_json(self, path, default=None):
        # lee un archivo JSON y devuelve un valor por defecto si no existe
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default

    def write_json(self, path, obj):
       # guarda un objeto en JSON usando un archivo temporal para evitar que se corrompa si falla 
        tmp = Path(str(path) + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def create_json(self, path, obj):
        # escritura exclusiva para denuncias, evita sobrescribir denuncias existentes si el ID ya existe
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1)

    def read_bytes(self, path):
        # Lee y devuelve el contenido completo de un archivo 
        with open(path, "rb") as fh:
            return fh.read()

    def create_bytes(self, path, data: bytes):
        # creacion binaria exclusiva utilizada para guardar la clave simétrica del log
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
