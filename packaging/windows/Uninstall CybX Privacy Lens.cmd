@echo off
rem Double-click uninstaller for CybX Privacy Lens (the same thing as
rem Settings > Apps > Installed apps > CybX Privacy Lens > Uninstall).
setlocal
title CybX Privacy Lens Uninstall
set "INSTALLED=%ProgramFiles%\PrivacyLens\privacylens.exe"
if exist "%INSTALLED%" (
  "%INSTALLED%" uninstall -pause
) else if exist "%~dp0privacylens.exe" (
  "%~dp0privacylens.exe" uninstall -pause
) else (
  echo.
  echo   CybX Privacy Lens does not appear to be installed on this computer.
  echo.
  pause
)
