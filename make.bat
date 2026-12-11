@echo off
rem SPDX-License-Identifier: GPL-2.0-only
rem Copyright (C) 2026 sematicon AG
rem
rem make.bat - Windows entry point for the project's build tasks.
rem
rem   make help    list all tasks
rem   make test    format check, go vet, all tests, 100%% coverage gate
rem   make prod    test, then build release binaries for Windows, Linux, macOS
rem
rem Only the Go toolchain is required (https://go.dev/dl/) - no MinGW,
rem no GNU make. All logic lives in tools\make so Windows, Linux and macOS
rem behave identically. Works from cmd.exe and PowerShell (.\make test).
setlocal
cd /d "%~dp0"
where go >nul 2>nul
if errorlevel 1 (
  echo Go is not installed or not on PATH. Install it from https://go.dev/dl/ 1>&2
  exit /b 2
)
go run ./tools/make %*
exit /b %ERRORLEVEL%
