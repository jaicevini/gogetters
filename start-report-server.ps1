# Start Report Server on port 8080
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  ShiftLeft Security Guardian - Report Server" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Starting HTTP server for reports on port 8080..." -ForegroundColor Yellow
Write-Host "Reports available at: http://localhost:8080/" -ForegroundColor Green
Write-Host ""
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Gray
Write-Host ""

Set-Location "$PSScriptRoot\uploads"
python -m http.server 8080
