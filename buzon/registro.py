# Enlaza cada entrada con la anterior para detectar si alguien borra o altera el historial

import json
import time
import os

from . import cifrado as cc

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, store):
        # gestiona el historial de eventos del sistema asegurando que nadie pueda modificarlo sin ser detectado
        self.store = store

    def _key(self) -> bytes:
        # lee y devuelve la clave secreta que se usa para firmar las líneas del registro
        return self.store.read_bytes(self.store.logkey_path)

    def _lines(self):
        # lee el archivo de registro y devuelve todas sus líneas no vacías en una lista
        try:
            with open(self.store.log_path, "r", encoding="utf-8") as fh:
                return [ln for ln in fh.read().splitlines() if ln.strip()]
        except FileNotFoundError:
            return []

    def append(self, event: str, detail: dict = None):
        # añade un nuevo evento al final del registro enlazándolo con el código de seguridad de la línea anterior
        lines = self._lines()
        prev = json.loads(lines[-1])["mac"] if lines else GENESIS
        entry = {"ts": int(time.time()), "event": event, "detail": detail or {}, "prev": prev}
        entry["mac"] = cc.hmac_tag(self._key(), cc.canon(entry))
        fd = os.open(self.store.log_path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def verify(self):
        # recorre todo el registro comprobando cada firma y enlace
        key, prev = self._key(), GENESIS
        for i, line in enumerate(self._lines(), 1):
            try:
                entry = json.loads(line)
                mac = entry.pop("mac")
            except (ValueError, KeyError):
                return False, i
            if entry.get("prev") != prev or not cc.hmac_ok(key, cc.canon(entry), mac):
                return False, i
            prev = mac
        return True, len(self._lines())
