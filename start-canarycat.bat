@echo off
title CanaryCat v5.1 - AI Agent Crash-Test Lab
echo Starting CanaryCat v5.1 on http://127.0.0.1:4891 ...
start "" "http://127.0.0.1:4891"
node "%~dp0src\cli\index.mjs" start --port 4891
pause
