<#
构建 64 位 Windows 可执行文件。

用法（普通 PowerShell）：
  .\build.ps1
  .\build.ps1 -SkipTests
  .\build.ps1 -OneDir
  .\build.ps1 -Portable
  .\build.ps1 -PortableOnly

也可指定 Python：
  $env:FTPDIAG_PYTHON = "C:\...\python.exe"; .\build.ps1

要求：64 位 Python 3.11，已安装 requirements-build.txt 中的 PyInstaller。
#>
param(
    [switch]$SkipTests,
    [switch]$OneDir,
    [switch]$Portable,
    [switch]$PortableOnly,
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
if (-not $PortableOnly) {
    & $Python -c "import PyInstaller; print('PyInstaller', PyInstaller.__version__)"
    if ($LASTEXITCODE -ne 0) {
        throw "缺少 PyInstaller。请先运行: `"$Python`" -m pip install -r requirements-build.txt"
    }
}

if (-not $SkipTests) {
    Write-Host "运行离线测试..."
    & $Python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "测试失败，停止构建。" }
}

if (-not (Test-Path "dist")) {
    New-Item -ItemType Directory -Path "dist" -Force | Out-Null
}

if (-not $PortableOnly) {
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
}

if ($Portable -or $PortableOnly) {
    Write-Host "构建官方签名免报毒便携版（Python 3.11.4 Embeddable，PSF 数字签名）..."
    $cacheDir = Join-Path $Root "build\cache"
    New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
    $embedZip = Join-Path $cacheDir "python-3.11.4-embed-amd64.zip"
    $embedUrl = "https://www.python.org/ftp/python/3.11.4/python-3.11.4-embed-amd64.zip"
    if (-not (Test-Path $embedZip)) {
        Write-Host "下载官方 Python Embeddable 包: $embedUrl"
        Invoke-WebRequest -Uri $embedUrl -OutFile $embedZip -UseBasicParsing
    }

    $portDir = Join-Path $Root "dist\FTPDiag_portable"
    if (Test-Path $portDir) { Remove-Item $portDir -Recurse -Force }
    $appDir = Join-Path $portDir "app"
    $rtDir = Join-Path $appDir "runtime"
    New-Item -ItemType Directory -Path $rtDir -Force | Out-Null

    Expand-Archive -Path $embedZip -DestinationPath $rtDir -Force
    $sig = Get-AuthenticodeSignature (Join-Path $rtDir "python.exe")
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Python Software Foundation") {
        throw "Python Embeddable 数字签名校验失败：$($sig.Status)"
    }
    Write-Host "已验证 runtime\python.exe 官方签名: $($sig.SignerCertificate.Subject)"

    # 配置 python311._pth 以加载上一级 app\ftpdiag 模块
    $pthFile = Join-Path $rtDir "python311._pth"
    $pthContent = "python311.zip`r`n.`r`n..`r`n"
    [System.IO.File]::WriteAllText($pthFile, $pthContent, (New-Object System.Text.UTF8Encoding($false)))

    Copy-Item "FTPDiag.py" (Join-Path $appDir "FTPDiag.py") -Force
    $dstPkg = Join-Path $appDir "ftpdiag"
    New-Item -ItemType Directory -Path $dstPkg -Force | Out-Null
    Get-ChildItem "ftpdiag" -Filter "*.py" | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $dstPkg $_.Name) -Force
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $runBat = @(
        "@echo off",
        "chcp 65001 >nul",
        "setlocal",
        "set `"APP_DIR=%~dp0app`"",
        "`"%APP_DIR%\runtime\python.exe`" `"%APP_DIR%\FTPDiag.py`" %*",
        "set `"RC=%ERRORLEVEL%`"",
        "if `"%~1`"==`"`" (",
        "    echo.",
        "    pause",
        ")",
        "exit /b %RC%"
    ) -join "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $portDir "运行FTPDiag.bat"), $runBat + "`r`n", $utf8NoBom)

    $adminBat = @(
        "@echo off",
        "chcp 65001 >nul",
        "setlocal",
        "set `"SCRIPT_DIR=%~dp0`"",
        "powershell -NoProfile -ExecutionPolicy Bypass -Command `"Start-Process -FilePath 'cmd.exe' -ArgumentList '/k', ('\""' + (Join-Path `$env:SCRIPT_DIR '运行FTPDiag.bat') + '\""') -Verb RunAs`"",
        "endlocal"
    ) -join "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $portDir "以管理员身份运行FTPDiag.bat"), $adminBat + "`r`n", $utf8NoBom)

    Copy-Item "使用说明.md" (Join-Path $portDir "使用说明.md") -Force
    Copy-Item "README.md" (Join-Path $portDir "README.md") -Force
    if (Test-Path "LICENSE") {
        Copy-Item "LICENSE" (Join-Path $portDir "LICENSE") -Force
    }
}

Copy-Item "使用说明.md" "dist\使用说明.md" -Force
Copy-Item "README.md" "dist\README.md" -Force
if (Test-Path "assets\ftpdiag.png") {
    Copy-Item "assets\ftpdiag.png" "dist\FTPDiag_图标.png" -Force
}

$shaLines = @()
if (Test-Path "dist\FTPDiag.exe") {
    $hash = (Get-FileHash "dist\FTPDiag.exe" -Algorithm SHA256).Hash.ToLower()
    $shaLines += "$hash  FTPDiag.exe"
}
if (Test-Path "dist\FTPDiag_onedir\FTPDiag_onedir.exe") {
    Move-Item "dist\FTPDiag_onedir\FTPDiag_onedir.exe" "dist\FTPDiag_onedir\FTPDiag.exe" -Force
}
if (Test-Path "dist\FTPDiag_onedir\FTPDiag.exe") {
    $onedirHash = (Get-FileHash "dist\FTPDiag_onedir\FTPDiag.exe" -Algorithm SHA256).Hash.ToLower()
    $shaLines += "$onedirHash  FTPDiag_onedir/FTPDiag.exe"
}

if (-not $NoReleaseZip) {
    if (-not $PortableOnly -and (Test-Path "dist\FTPDiag.exe")) {
        $zip = "dist\FTPDiag_1.0.0_win64.zip"
        if (Test-Path $zip) { Remove-Item $zip -Force }
        $items = @("dist\FTPDiag.exe", "dist\使用说明.md", "dist\README.md",
                   "dist\SHA256SUMS.txt", "dist\FTPDiag_图标.png")
        $shaLines | Set-Content "dist\SHA256SUMS.txt" -Encoding ASCII
        Compress-Archive -Path $items -DestinationPath $zip -CompressionLevel Optimal
        Write-Host "发布压缩包（单文件版）: $zip"
    }

    if ($OneDir -and (Test-Path "dist\FTPDiag_onedir")) {
        $onedirZip = "dist\FTPDiag_1.0.0_win64_onedir.zip"
        if (Test-Path $onedirZip) { Remove-Item $onedirZip -Force }
        Compress-Archive -Path "dist\FTPDiag_onedir" -DestinationPath $onedirZip -CompressionLevel Optimal
        Write-Host "发布压缩包（防杀软误报目录版）: $onedirZip"
    }

    if (($Portable -or $PortableOnly) -and (Test-Path "dist\FTPDiag_portable")) {
        $portZip = "dist\FTPDiag_1.0.0_win64_portable.zip"
        if (Test-Path $portZip) { Remove-Item $portZip -Force }
        Compress-Archive -Path "dist\FTPDiag_portable" -DestinationPath $portZip -CompressionLevel Optimal
        $portHash = (Get-FileHash $portZip -Algorithm SHA256).Hash.ToLower()
        $shaLines += "$portHash  FTPDiag_1.0.0_win64_portable.zip"
        Write-Host "发布压缩包（官方签名免报毒便携版）: $portZip"
    }
}

$shaLines | Set-Content "dist\SHA256SUMS.txt" -Encoding ASCII

Write-Host ""
Write-Host "构建完成。SHA256SUMS.txt:"
$shaLines | ForEach-Object { Write-Host "  $_" }
Write-Host "提示: 若 Windows Defender 误报 PyInstaller 打包版，优先使用 dist\FTPDiag_1.0.0_win64_portable.zip（PSF 官方签名运行时，免报毒）。"
