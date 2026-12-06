
#!/bin/bash
set -e

cd "${APP_PATH:-/home/site/wwwroot}"

echo "Starting IDENTITY User Account Manager..."
exec python -m uvicorn main:app --host 0.0.0.0 --port 8000
