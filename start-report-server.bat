@echo off
echo Starting Report Server on port 8080...
echo Reports will be available at: http://localhost:8080/
echo.
cd /d "%~dp0uploads"
python -m http.server 8080
