@echo off
rem Launch the local reviewer from this folder, even if its path contains spaces.
rem No Python bytecode or automatic incident logs are written by this launcher.
where py >nul 2>&1
if errorlevel 1 (
  python -B "%~dp0review_app.py" %*
) else (
  py -3 -B "%~dp0review_app.py" %*
)
if errorlevel 1 pause
