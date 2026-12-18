@echo off
rem Windows build (MSVC): engine, test_astra. The server parts are Linux only.
setlocal
cd /d "%~dp0"
call "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
if not exist build mkdir build
set FLAGS=/nologo /std:c++17 /EHsc /O2 /W4 /permissive- /utf-8 /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX /Iinclude /Isrc
set SRC=src\api.cpp src\db.cpp src\node.cpp src\file.cpp src\crypto.cpp src\readers.cpp
cl %FLAGS% /Fobuild\ /Febuild\test_astra.exe tests\test_astra.cpp %SRC% bcrypt.lib || exit /b 1
