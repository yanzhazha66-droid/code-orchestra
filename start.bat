@echo off
cd /d "%~dp0"
echo ============================================
echo  CodeOrchestra — Multi-Agent Code Analysis
echo ============================================
echo.
echo  Installing dependencies...
pip install -r requirements.txt -q
echo.
echo  Starting server at http://localhost:8000
echo.
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
pause
