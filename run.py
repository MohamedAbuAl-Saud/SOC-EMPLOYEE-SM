# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from soc_employee_sm.app import create_app
from soc_employee_sm.config import load_settings
from soc_employee_sm.runtime import start_background, stop_background


def main():
    settings = load_settings()
    app = create_app(settings)
    start_background(app)
    banner = [
        "soc-employee-sm",
        "  mode      : %s" % settings.mode,
        "  upstream  : %s" % settings.upstream_url,
        "  dashboard : http://%s:%d%s" % (settings.host, settings.port, settings.dashboard_path),
        "  alerts    : %s" % ("telegram" if settings.telegram_enabled else "off"),
    ]
    print("\n".join(banner))
    try:
        app.run(host=settings.host, port=settings.port, threaded=True, debug=False, use_reloader=False)
    finally:
        stop_background(app)


if __name__ == "__main__":
    main()
