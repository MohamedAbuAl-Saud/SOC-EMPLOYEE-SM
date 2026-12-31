# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from .app import create_app
from .runtime import start_background

app = create_app()
start_background(app)
