@echo off
setlocal
cd /d "%~dp0"
set "POLICYLENS_DATA=%LOCALAPPDATA%\PolicyLens"
set "HOST_IP=127.0.0.1"
set "PORT=8834"
set "TLS_CERT="
set "TLS_KEY="
node -e "process.exit(Number(process.versions.node.split('.')[0])>=24?0:1)"
if errorlevel 1 (
 echo Please install Node.js 24 or later.
 pause
 exit /b 1
)
if not exist "%POLICYLENS_DATA%\portal.sqlite" (
 node server.cjs add-user admin
 if errorlevel 1 goto failed
 echo Save these credentials in a password manager. They are displayed once.
 pause
 cls
)
echo Open http://127.0.0.1:8834 in a browser. Keep this window open.
node server.cjs
:failed
pause
