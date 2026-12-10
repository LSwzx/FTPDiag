# FTPDiag

> 作者：**LSwzx**（GitHub: https://github.com/LSwzx）

校园 FTP 连接自检与安全修复工具。面向 **64 位 Windows、无 Python、无管理员权限** 的
同学/老师：拿到一个 exe 即可运行；失败时不是只显示 `TimeoutError`，而是给出根因候选、
证据、置信度、可回滚的修复记录和可带回家分析的脱敏日志 zip。

> 本项目在 `D:\dshprogram\FTPDiag` 下独立开发，不修改学校 FTP 服务端，不上传日志。

## 快速开始

```powershell
# 交互式向导（推荐）
.\dist\FTPDiag.exe

# 直接自检；密码会 getpass 提示，不进入命令行
.\dist\FTPDiag.exe check ftp://1.2.3.4:2121 --user 数学

# 跳过上传 / 主动模式，并直接导出
.\dist\FTPDiag.exe check ftp://1.2.3.4:2121 --user 数学 --no-upload --export

# 故障时存快照；恢复后再存，比较
.\dist\FTPDiag.exe snapshot --label 故障
.\dist\FTPDiag.exe snapshot --label 恢复
.\dist\FTPDiag.exe diff

# 导出最近一次自检（默认桌面，可给 U 盘盘符）
.\dist\FTPDiag.exe export --dest E:\
```

构建产物：`dist\FTPDiag.exe`（64 位单文件控制台程序，约 12 MB），
以及 `dist\FTPDiag_1.0.0_win64.zip`。

## 已实现能力

- **输入**：`ftp://IP:端口`、`主机 端口`；未给端口时按 `21 → 2121 → 2021` 自动探测并记录
  banner。
- **中文账号**：对 `USER` 分别发送 UTF-8/GBK 字节，记录服务器响应，成功后锁定编码并写入报告。
  密码使用 `getpass`，特殊字符原样发送，只提交一次，降低账号锁定风险。
- **分层自检**：本机网络/代理/PAC/WiFi/DNS、系统 vs 公共 DNS、TCP、banner、登录、PWD、
  MLSD/LIST、PASV 服务器返回 IP vs 强制控制对端 IP、EPSV、下载、上传、PORT 探测、TLS 证书。
- **根因诊断**：DNS 分流/缓存、WiFi ACL/路由、代理、端口错误、编码/账号/密码、PASV 返回
  内网 IP、数据端口被拦、TLS 时间/证书、瞬时故障等，均给出证据与置信度。
- **A 级自动修复**：刷新 DNS、重建连接/重试、强制控制对端 IP、EPSV、进程内忽略代理环境变量、
  IPv4/IPv6 解析结果回退；每步复测并记录回滚方式。
- **B 级确认修复**：临时禁用系统代理、重启网卡、DHCP 续租、切换 WiFi；必须管理员并在
  Tk 弹窗中确认；无权限时执行按钮置灰。
- **C 级建议**：防火墙、路由表、禁用 IPv6、服务器 PASV/NAT 配置只给命令，不执行。
- **上传/下载安全**：上传前弹窗确认；只创建 `ftpdiag_test_<时间戳>.tmp`；STOR 前用 SIZE
  防覆盖；成功后立即 DELE；删除失败在报告中标 `【严重】`。
- **日志导出**：zip 含 `report.txt`、`report.json`、`ftp_raw.log`、`env/`、`snapshots/`，
  另有真正的 GBK 副本（`report_GBK.txt` 和 `GBK副本/`）。默认桌面，可选 U 盘，不依赖联网上传。
- **快照**：自动保存检查前/检查后快照并 diff，也支持手动 `snapshot`/`diff`。

## 目录结构

```text
FTPDiag/
├─ FTPDiag.py                # PyInstaller 入口
├─ FTPDiag.spec              # 单文件构建规格（图标 + 版本信息）
├─ build.ps1                 # 构建、测试、发布 zip
├─ version_info.txt
├─ requirements-build.txt
├─ 使用说明.md               # 给最终用户
├─ README.md
├─ ftpdiag/
│  ├─ cli.py                 # 菜单与子命令
│  ├─ diagnostics.py         # 分层自检编排 + A 级修复
│  ├─ diagnose.py            # 根因候选引擎
│  ├─ ftpclient.py           # 原始 FTP 客户端（编码/PASV/上传下载）
│  ├─ dnsprobe.py            # 系统 vs 公共 DNS（UDP 手工报文）
│  ├─ winenv.py              # ipconfig/route/netsh/代理注册表
│  ├─ repairs.py             # B/C 级修复
│  ├─ snapshots.py           # 快照与 diff
│  ├─ reporting.py           # report.txt
│  ├─ exporter.py            # 脱敏 zip + GBK 副本
│  ├─ session.py             # 本地 session 持久化
│  ├─ redact.py              # 密码/用户名/代理凭据脱敏
│  ├─ ui.py                  # 控制台 + Tk 确认弹窗
│  └─ ...
├─ tests/                    # 13+ 离线测试，含模拟 FTP 服务器
├─ tools/make_examples.py    # 重新生成三种示例报告
├─ examples/                 # 正常、PASV 失败、DNS 分流
├─ docs/验收与测试.md
├─ assets/
├─ build/                    # 构建中间文件（可删）
└─ dist/                     # FTPDiag.exe / 发布 zip
```

## 开发与构建

要求：64 位 Python 3.11。

```powershell
python -m pip install -r requirements-build.txt
python -m unittest discover -s tests -v
.\build.ps1
```

- 只构建单文件、跳过测试：`.\build.ps1 -SkipTests`
- 同时构建 `--onedir` 备用版：`.\build.ps1 -OneDir`
- 构建官方签名免报毒便携版（推荐）：`.\build.ps1 -PortableOnly`
- 构建脚本会检查 Python 位数、运行测试、构建、复制说明、生成 SHA256 和发布 zip。

> 如果学校电脑 Windows Defender / 杀软误报 PyInstaller 打包的 exe，**优先使用 `dist\FTPDiag_1.0.0_win64_portable.zip`**（内置 Python Software Foundation 官方数字签名嵌入式运行时，免安装、免报毒，解压后双击 `运行FTPDiag.bat` 即可）。

## 测试与验证

离线测试使用 `tests/mock_ftp.py` 的本地 FTP 服务器，覆盖：

- 中文用户名 UTF-8 / GBK 探测；
- 密码错误与用户名错误的区分；
- 227 返回错误 IP 时强制控制对端 IP 恢复；
- 上传确认、临时文件、立即删除；
- 550 无写权限不算连接故障；
- 快照 diff、报告脱敏、zip 中的 GBK 副本；
- DNS 报文解析。

```powershell
python -m unittest discover -s tests -v
```

真实网络验收步骤见 `docs/验收与测试.md`。示例报告见 `examples/`。

## 隐私与安全边界

- 密码只在进程内存中使用：不进命令行、不写注册表、不进日志/报告。
- 用户名在报告中只保留首字；代理 URL 中的账号密码被抹除。
- 不联网上传日志；zip 本地生成。
- 不修改防火墙、路由表、IPv6，不修改服务器配置。
- B 级操作必须确认；无管理员权限时拒绝执行并提示“右键以管理员身份运行”。
- 上传测试绝不覆盖已有文件；若删除失败会在报告中标红。
- 报告仍包含目标 IP、内网网段、WiFi SSID、服务器 banner 等诊断信息；外发前请确认学校政策。

## 已知边界

- 只支持**明文 FTP 自检**；检测到 AUTH TLS 会标注“可升级 FTPS”，但默认不强制 TLS。
- PORT 主动模式只做一次探测并标注“校园网/NAT 下预期失败”；本工具不会把主连接自动切换成
  PORT（避免在不稳定网络中长时间卡死）。PASV 内部会自动切换“服务器返回 IP / 控制对端 IP /
  EPSV”。
- 文件名列表解析兼容 MLSD 与常见 UNIX/DOS LIST；极少数非标准服务器可能无法识别文件大小，
  此时下载完整性只能记录 SHA-256。
- 521/530 等服务端策略无法仅靠客户端探测完全区分时，报告会明确给出“无法确定”而不是猜测。
- Windows 7 未做专门兼容测试；目标为 Windows 10/11 64 位。

## 交付物

- `dist/FTPDiag_1.0.0_win64_portable.zip`：**首选・官方签名免报毒便携版**（PSF 官方签名 Python 嵌入式运行时 + 双击启动脚本，无需安装 Python，几乎 0 误报）。
- `dist/FTPDiag.exe`：64 位单文件控制台版。
- `dist/FTPDiag_onedir/FTPDiag.exe`：PyInstaller 目录版备用包。
- `dist/FTPDiag_1.0.0_win64.zip`：单文件版 exe + 使用说明 + SHA256。
- `dist/FTPDiag_1.0.0_win64_onedir.zip`：PyInstaller 目录版压缩包。
- `使用说明.md`：运行、B 级改动、导出与排障。
- `examples/`：正常、PASV 失败、DNS 分流三种示例报告。
- `docs/验收与测试.md`：验收项与复现方法。

## 开源协议

本项目采用 [MIT License](LICENSE) 开源，Copyright (c) 2026 LSwzx。
