@echo off
setlocal
cd /d "%~dp0"

call compile_aes.bat
if errorlevel 1 exit /b 1

vsim -c work.aes_hdl_top work.aes_hvl_top +UVM_TESTNAME=aes_nist_ctr_test +UVM_VERBOSITY=UVM_MEDIUM -do "log -r /*; run -all; quit -f"
exit /b %errorlevel%
