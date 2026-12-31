# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY soc_employee_sm ./soc_employee_sm
COPY rules ./rules
COPY run.py ./

RUN useradd --create-home --shell /usr/sbin/nologin monitor \
    && mkdir -p /data \
    && chown -R monitor:monitor /app /data

USER monitor

ENV DATABASE_PATH=/data/events.db \
    RULES_DIR=/app/rules \
    LISTEN_HOST=0.0.0.0 \
    LISTEN_PORT=8080

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s%s/health' % (os.environ.get('LISTEN_PORT','8080'), os.environ.get('DASHBOARD_PATH','/_monitor')), timeout=4)"

CMD ["gunicorn", "--workers", "1", "--threads", "8", "--timeout", "60", "--graceful-timeout", "20", "--bind", "0.0.0.0:8080", "--access-logfile", "-", "soc_employee_sm.wsgi:app"]
