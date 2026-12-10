# 示例报告

三份报告由 `tools/make_examples.py` 使用本地模拟 FTP 服务器生成，再替换为文档保留地址
`203.0.113.10`（RFC 5737），不代表真实学校环境。

| 目录 | 场景 | 关键看点 |
|---|---|---|
| `01_normal/` | 正常 | 中文用户名以 UTF-8 被接受；列表、下载、上传后删除成功；报告头部/分层结果完整 |
| `02_pasv_failure/` | PASV 返回内网 IP | 227 返回 `10.255.255.1`；使用返回 IP 超时，强制控制对端 IP 后恢复；A 级修复记录 |
| `03_dns_split/` | DNS 分流 | 系统 DNS 203.0.113.10 vs 公共 DNS 198.51.100.20/21；当前连接成功但报告给出中置信度观察项 |

重新生成：

```powershell
python tools/make_examples.py
```

单份报告有 `report.txt`（UTF-8）和 `report.json`。正式导出 zip 时还会包含 `report_GBK.txt`、
`ftp_raw.log`、`env/`、`snapshots/`、`GBK副本/` 和 manifest。

## 阅读顺序

1. 报告顶部“一句话结论”
2. “根因候选”（置信度/证据/建议）
3. “关键状态”
4. “分层自检结果”
5. “PASV 数据连接详情”或“DNS 对比明细”
6. “修复记录”
7. “故障 / 恢复快照对比”
