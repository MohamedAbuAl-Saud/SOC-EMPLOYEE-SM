# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading

from .proxy import UpstreamFailure


class Housekeeper:
    def __init__(self, context, interval_seconds=21600):
        self.context = context
        self.interval_seconds = interval_seconds
        self._thread = None
        self._stop = threading.Event()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="pruner", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            self.context.store.auto_close(self.context.settings.auto_close_minutes)
            self.context.store.prune_retention(self.context.settings.log_retention_days)
            self.context.store.expire_blocks()
            self.context.guard.prune()
            self._stop.wait(self.interval_seconds)


def start_background(app):
    context = app.extensions["soc_employee_sm"]
    context.notifier.start()
    context.health.start()
    context.resolver.start()
    context.analysts.start()
    context.logwatch.start()
    context.packets.start()
    context.digest.start()
    pruner = Housekeeper(context)
    pruner.start()
    app.extensions["soc_employee_sm_pruner"] = pruner
    return pruner


def stop_background(app):
    context = app.extensions["soc_employee_sm"]
    context.notifier.stop()
    context.health.stop()
    context.resolver.stop()
    context.analysts.stop()
    context.logwatch.stop()
    context.packets.stop()
    context.digest.stop()
    pruner = app.extensions.get("soc_employee_sm_pruner")
    if pruner:
        pruner.stop()
    context.proxy.close()
