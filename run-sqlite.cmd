@echo off
rem ZERQON local launcher: SQLite database, no Docker required.
rem
rem Double-click this file (dist\zerqon.exe must exist) or run it from a
rem terminal. The console URL + per-launch token are printed in the window.
rem Stop with Ctrl+C or by closing the window. Data lives in
rem %AppData%\zerqon\zerqon.db - the same file every sqlite session shares.
setlocal
set "ZERQON_DB=sqlite"
if not exist "%~dp0dist\zerqon.exe" (
  echo dist\zerqon.exe not found. Build it first:
  echo   go build -o dist\zerqon.exe .\cmd\zerqon
  pause
  exit /b 1
)
"%~dp0dist\zerqon.exe" web %*
