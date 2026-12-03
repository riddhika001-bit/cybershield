@echo off
REM Compile and run CyberShield (Windows). Needs JDK 17+ (JDK 21 recommended).
cd /d "%~dp0"
if not exist bin mkdir bin
dir /s /b src\*.java > sources.txt
javac -d bin @sources.txt
if errorlevel 1 exit /b 1
if "%1"=="test" (
  java -cp bin SelfTest
) else if "%1"=="web" (
  java -cp bin web.WebMain %2 %3
) else (
  java -cp bin Main
)
