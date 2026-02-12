@echo off
setlocal enabledelayedexpansion

REM Set the Gemini API Key
set GOOGLE_API_KEY=AIzaSyBHMq0jBV77nDsTz25svSvNFJCnWHCe8YU

REM Run the official ADK Web Server on port 8000
REM This will provide the built-in chat interface with agent selector
cd /d C:\dev\src\googlehk\agents

echo.
echo ========================================
echo Starting Google ADK Web Server on port 8000
echo ========================================
echo.
echo Open your browser to: http://localhost:8000
echo.

mvn compile exec:java -Dexec.mainClass="com.google.adk.web.AdkWebServer" -Dexec.args="--adk.agents.source-dir=target --server.port=8000"

pause
