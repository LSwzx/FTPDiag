<#
构建 64 位 Windows 可执行文件。

用法（普通 PowerShell）：
  .\build.ps1
  .\build.ps1 -SkipTests
  .\build.ps1 -OneDir

也可指定 Python：
  $env:FTPDIAG_PYTHON = "C:\...\python.exe"; .\build.ps1

要求：64 位 Python 3.11，已安装 requirements-build.txt 中的 PyInstaller。
#>
param(
    [switch]$SkipTests,
    [switch]$OneDir,
    [switch]$NoReleaseZip
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Resolve-Python {
    if ($env:FTPDIAG_PYTHON -and (Test-Path $env:FTPDIAG_PYTHON)) {
        return $env:FTPDIAG_PYTHON
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\python.exe"),
        "C:\Python311\python.exe"
    )
    foreach ($p in $candidates) {
        if (Test-Path $p) { return $p }
    }
    $cmd = Get-Command py -ErrorAction SilentlyContinue
    if ($cmd) {
        $p = & py -3.11 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $p -and (Test-Path $p.Trim())) { return $p.Trim() }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "没有找到 Python。请安装 64 位 Python 3.11。"
}

$Python = Resolve-Python
Write-Host "使用 Python: $Python"
$arch = & $Python -c "import platform; print(platform.architecture()[0])"
if ($arch -ne "64bit") {
    throw "当前 Python 是 $arch，必须使用 64 位 Python 才能构建 64 位 exe。"
}
& $Python -c "import PyInstaller; print('PyInstaller', PyInstaller.__version__)"
if ($LASTEXITCODE -ne 0) {
    throw "缺少 PyInstaller。请先运行: `"$Python`" -m pip install -r requirements-build.txt"
}

if (-not $SkipTests) {
    Write-Host "运行离线测试..."
    & $Python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "测试失败，停止构建。" }
}

Write-Host "构建单文件控制台版 FTPDiag.exe..."
& $Python -m PyInstaller --noconfirm --clean FTPDiag.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 构建失败。" }

if ($OneDir) {
    Write-Host "构建 onedir 防杀软误报备用版..."
    & $Python -m PyInstaller --noconfirm --clean --onedir --console --noupx `
        --hidden-import tkinter --hidden-import tkinter.messagebox `
        --name FTPDiag_onedir --icon "assets\ftpdiag.ico" `
        --version-file "version_info.txt" FTPDiag.py
    if ($LASTEXITCODE -ne 0) { throw "onedir 构建失败。" }
    Copy-Item "使用说明.md" "dist\FTPDiag_onedir\使用说明.md" -Force
    Copy-Item "README.md" "dist\FTPDiag_onedir\README.md" -Force
}

Copy-Item "使用说明.md" "dist\使用说明.md" -Force
Copy-Item "README.md" "dist\README.md" -Force
if (Test-Path "assets\ftpdiag.png") {
    Copy-Item "assets\ftpdiag.png" "dist\FTPDiag_图标.png" -Force
}

$hash = (Get-FileHash "dist\FTPDiag.exe" -Algorithm SHA256).Hash.ToLower()
$shaLines = @("$hash  FTPDiag.exe")
if ($OneDir -and (Test-Path "dist\FTPDiag_onedir\FTPDiag_onedir.exe")) {
    # 兼容命名：确保目录内可执行文件名为 FTPDiag.exe
    Move-Item "dist\FTPDiag_onedir\FTPDiag_onedir.exe" "dist\FTPDiag_onedir\FTPDiag.exe" -Force
}
if ($OneDir -and (Test-Path "dist\FTPDiag_onedir\FTPDiag.exe")) {
    $onedirHash = (Get-FileHash "dist\FTPDiag_onedir\FTPDiag.exe" -Algorithm SHA256).Hash.ToLower()
    $shaLines += "$onedirHash  FTPDiag_onedir/FTPDiag.exe"
}
$shaLines | Set-Content "dist\SHA256SUMS.txt" -Encoding ASCII

if (-not $NoReleaseZip) {
    $zip = "dist\FTPDiag_1.0.0_win64.zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    $items = @("dist\FTPDiag.exe", "dist\使用说明.md", "dist\README.md",
               "dist\SHA256SUMS.txt", "dist\FTPDiag_图标.png")
    Compress-Archive -Path $items -DestinationPath $zip -CompressionLevel Optimal
    Write-Host "发布压缩包（单文件版）: $zip"

    if ($OneDir -and (Test-Path "dist\FTPDiag_onedir")) {
        $onedirZip = "dist\FTPDiag_1.0.0_win64_onedir.zip"
        if (Test-Path $onedirZip) { Remove-Item $onedirZip -Force }
        Compress-Archive -Path "dist\FTPDiag_onedir" -DestinationPath $onedirZip -CompressionLevel Optimal
        Write-Host "发布压缩包（防杀软误报目录版）: $onedirZip"
    }
}

Write-Host ""
Write-Host "完成: $Root\dist\FTPDiag.exe"
Write-Host "SHA256: $hash"
Write-Host "提示: 单文件版首次启动会解压到 %TEMP%；若被杀软拦截，改用 dist\FTPDiag_onedir\FTPDiag.exe。"
