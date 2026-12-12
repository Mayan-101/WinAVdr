@echo off
setlocal
REM ===========================================================================
REM Build all Part 2 / Part 3 workshop loaders.
REM REQUIRES: "x64 Native Tools Command Prompt for VS 2022" (cl.exe + ml64.exe)
REM x86 prompts are rejected on purpose (see the #error guard in common\common.h
REM and dumpbin machine check below).
REM ===========================================================================

where cl >nul 2>nul
if errorlevel 1 (
    echo [-] cl.exe not on PATH. Open the X64 Native Tools Command Prompt for VS 2022 and re-run.
    exit /b 1
)
where ml64 >nul 2>nul
if errorlevel 1 (
    echo [-] ml64.exe not on PATH. Open the X64 Native Tools Command Prompt for VS 2022 and re-run.
    exit /b 1
)

echo [i] Assembling asm\spoof.asm ...
ml64 /c /nologo asm\spoof.asm
if errorlevel 1 (
    echo [-] ml64 failed on asm\spoof.asm
    exit /b 1
)

set CFLAGS=/EHsc /W4 /utf-8 /nologo

echo [+] Building 2_1_module_stomping.exe
cl %CFLAGS% 2_1_module_stomping.cpp /Fe:2_1_module_stomping.exe
if errorlevel 1 exit /b 1

echo [+] Building 2_2_stomping_section_mapping.exe
cl %CFLAGS% 2_2_stomping_section_mapping.cpp /Fe:2_2_stomping_section_mapping.exe
if errorlevel 1 exit /b 1

echo [+] Building 2B_1_stomping_thread_hijack.exe
cl %CFLAGS% 2B_1_stomping_thread_hijack.cpp /Fe:2B_1_stomping_thread_hijack.exe
if errorlevel 1 exit /b 1

echo [+] Building 2B_2_stomping_fiber.exe
cl %CFLAGS% 2B_2_stomping_fiber.cpp /Fe:2B_2_stomping_fiber.exe
if errorlevel 1 exit /b 1

echo [+] Building 3_1_stack_spoofing.exe
cl %CFLAGS% 3_1_stack_spoofing.cpp spoof.obj /Fe:3_1_stack_spoofing.exe
if errorlevel 1 exit /b 1

echo [+] Building 3_2_stackspoof_indirect_syscalls.exe
cl %CFLAGS% 3_2_stackspoof_indirect_syscalls.cpp spoof.obj /Fe:3_2_stackspoof_indirect_syscalls.exe
if errorlevel 1 exit /b 1

echo [+] Building 3_3_stackspoof_syscall_stomping.exe
cl %CFLAGS% 3_3_stackspoof_syscall_stomping.cpp spoof.obj /Fe:3_3_stackspoof_syscall_stomping.exe
if errorlevel 1 exit /b 1

echo.
echo [+] All loaders built.
echo [i] Architecture sanity check ^(must print x64^):
echo     dumpbin /headers 3_3_stackspoof_syscall_stomping.exe ^| findstr machine
echo [i] Payloads (from the workshop PDF, Part 0):
echo     msfvenom -p windows/x64/exec CMD=calc.exe -f raw -o calc.bin
echo     msfvenom -p windows/x64/messagebox TEXT="Workshop Test" TITLE="Success" -f raw -o message.bin
echo     cp calc.bin calcdebug.bin ^&^& printf '\xcc' ^| dd of=calcdebug.bin bs=1 count=1 conv=notrunc
endlocal
