# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import os

from .app import create_app
from .runtime import start_background
from .setup import apply_timezone, ensure_secrets

ENV_FILE = os.environ.get("SOC_EMPLOYEE_SM_ENV_FILE", ".env")

ensure_secrets(ENV_FILE)
app = create_app(env_path=ENV_FILE)
apply_timezone(app.extensions["soc_employee_sm"].settings.timezone)
start_background(app)
