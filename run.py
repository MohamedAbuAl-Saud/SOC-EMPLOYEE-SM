# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import os
import sys

from soc_employee_sm import setup
from soc_employee_sm.app import create_app
from soc_employee_sm.config import load_settings
from soc_employee_sm.runtime import start_background, stop_background


def main():
    env_path = os.environ.get("SOC_EMPLOYEE_SM_ENV_FILE", ".env")
    if setup.needs_setup(env_path):
        if not sys.stdin.isatty():
            print("No configuration at %s yet." % env_path)
            print("Run soc-employee-sm setup, or python3 run.py in a terminal, to answer the setup questions.")
            return 1
        setup.run_wizard(env_path)
    setup.ensure_secrets(env_path)
    settings = load_settings(env_path)
    setup.apply_timezone(settings.timezone)
    app = create_app(settings, env_path=env_path)
    start_background(app)
    banner = [
        "soc-employee-sm",
        "  mode      : %s" % settings.mode,
        "  upstream  : %s" % settings.upstream_url,
        "  dashboard : http://%s:%d%s" % (settings.host, settings.port, settings.dashboard_path),
        "  alerts    : %s" % ("telegram" if settings.telegram_enabled else "off"),
        "  admin     : %s" % ("password set in .env" if settings.admin_password else "no ADMIN_PASSWORD yet"),
        "  settings  : %s" % env_path,
    ]
    print("\n".join(banner))
    try:
        app.run(host=settings.host, port=settings.port, threaded=True, debug=False, use_reloader=False)
    finally:
        stop_background(app)


if __name__ == "__main__":
    sys.exit(main() or 0)
