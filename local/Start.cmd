@echo off
cd /d "%~dp0"
start "" /min node --disable-warning=ExperimentalWarning server.cjs
powershell.exe -NoProfile -Command "for ($i=0; $i -lt 20; $i++) { try { $item = Invoke-RestMethod 'http://127.0.0.1:43127/api/tasks' -TimeoutSec 1; if ($null -ne $item.revision) { Start-Process 'http://127.0.0.1:43127/'; exit 0 } } catch {} Start-Sleep -Milliseconds 250 }; exit 1"
if errorlevel 1 (
  echo Could not start planner. Check Node.js and port 43127.
  pause
)
