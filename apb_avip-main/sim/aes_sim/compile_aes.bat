@echo off
setlocal
cd /d "%~dp0"

if not exist work (
  vlib work
  if errorlevel 1 exit /b 1
)

vlog -sv -f aes_compile.f
exit /b %errorlevel%
