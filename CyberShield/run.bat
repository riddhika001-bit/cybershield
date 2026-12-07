@echo off
REM Compile and run CyberShield (Windows). Needs JDK 17+ (JDK 21 recommended).
setlocal EnableDelayedExpansion
cd /d "%~dp0"
for /f "delims=" %%I in ('where javac 2^>nul') do if not defined JAVAC_EXE set "JAVAC_EXE=%%I"
if not defined JAVAC_EXE (
  echo JDK compiler not found. Install JDK 17 or newer and add its bin folder to PATH.
  exit /b 1
)
for %%I in ("%JAVAC_EXE%") do set "JAVA_EXE=%%~dpIjava.exe"
if not exist "%JAVA_EXE%" set "JAVA_EXE=java"
if not exist bin mkdir bin
(
  for /r src %%f in (*.java) do (
    set "source=%%f"
    echo "!source:\=/!"
  )
) > sources.txt
"%JAVAC_EXE%" -d bin @sources.txt
if errorlevel 1 exit /b 1
if "%1"=="test" (
  "%JAVA_EXE%" -cp bin SelfTest
) else if "%1"=="web" (
  "%JAVA_EXE%" -cp bin web.WebMain %2 %3
) else (
  "%JAVA_EXE%" -cp bin Main
)
