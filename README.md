# CVE 漏洞研究记录

用于归档原创漏洞研究成果。每个 CVE 独立目录，报告、披露材料、概念验证（PoC）和逆向分析文件分类保存。

## 漏洞索引

| CVE | 厂商 / 产品 | 漏洞类型 | 受影响版本 | 披露日期 | 报告 |
|---|---|---|---|---|---|
| [CVE-2026-133680](https://www.cve.org/CVERecord?id=CVE-2026-133680) | D-Link DCS-935L | OS 命令注入（CWE-78） | 1.10.01 | 2026-11-20 | [中文](CVE-2026-133680/reports/CVE-2026-133680_report.zh-CN.md) / [English](CVE-2026-133680/reports/CVE-2026-133680_report.en.md) |
| [CVE-2026-162177](https://www.cve.org/CVERecord?id=CVE-2026-162177) | Mercury MNVR816 | 栈缓冲区溢出（CWE-121）；同一字段另有命令注入（CWE-78） | 固件 `V3.0_1.0.6_Build_260901_Rel.32537n` | 2026-12-30 | [中文](CVE-2026-162177/reports/CVE-2026-162177_report.zh-CN.md) / [English](CVE-2026-162177/reports/CVE-2026-162177_report.en.md) |

## CVE-2026-133680

D-Link DCS-935L 1.10.01 的 `setconf.cgi` 中，`loginRouter` 未安全处理 POST 参数 `account` / `password`，导致 OS 命令注入。

- **官方记录**：[CVE](https://www.cve.org/CVERecord?id=CVE-2026-133680) · [VulDB VDB-441406](https://vuldb.com/vuln/441406)
- **官方评分**：CVSS 4.0 **9.4 / Critical**；CVSS 3.1 **9.9 / Critical**（由 VulDB CNA 提供）
- **报告**：[中文](CVE-2026-133680/reports/CVE-2026-133680_report.zh-CN.md) · [English](CVE-2026-133680/reports/CVE-2026-133680_report.en.md)
- **披露材料**：[中文](CVE-2026-133680/disclosure/vuldb-submission.zh-CN.md) · [English](CVE-2026-133680/disclosure/vuldb-submission.en.md)
- **PoC**：[exploit_setconf.py](CVE-2026-133680/poc/exploit_setconf.py)
- **逆向分析**：[setconf.cgi](CVE-2026-133680/analysis/setconf.cgi) · [IDA 数据库](CVE-2026-133680/analysis/setconf.cgi.i64)

> 验证基于静态 MIPS 分析和 qemu-user 仿真，未在物理设备上复现；真实设备上前置 `httpd` 的认证可达性仍需补验。VulDB 提交稿中的评分是提交时估算，当前评分以官方 CVE 记录为准。

## CVE-2026-162177（Mercury MNVR816 `dsd` `set_timezone`）

水星网络 MNVR816 网络硬盘录像机的 `usr/bin/dsd` 在 `set_timezone` 动作中用 `sscanf("GMT%c%s:%s")` 解析请求字段 `timezone`，两个 `%s` 均无宽度限制；写入 2 字节栈变量 `v12` 连续向高地址延伸，超过 304 字节即覆盖保存的 LR。持任一已登录账号的 `stok` 即可在设备上以 root 执行任意代码。

- **状态**：已公开（2026-12-30）。
- **官方记录**：[CVE](https://www.cve.org/CVERecord?id=CVE-2026-162177) · [VulDB VDB-467251](https://vuldb.com/vuln/467251)
- **报告**：[中文](CVE-2026-162177/reports/CVE-2026-162177_report.zh-CN.md) · [English](CVE-2026-162177/reports/CVE-2026-162177_report.en.md)
- **官方评分**：CVSS 3.1 **9.9 / Critical**（VulDB CNA）。研究报告中的 8.8 是提交时的估算值，以官方记录为准。
- **PoC 与脚本**：[poc_tz.py](CVE-2026-162177/poc/poc_tz.py)（网络侧 PoC，`--mode cmd|rop|crash`）· [exploit_overflow.py](CVE-2026-162177/poc/exploit_overflow.py)（载荷与 ROP 构造）· [qemu_client_tz.py](CVE-2026-162177/poc/qemu_client_tz.py)（QEMU 内直发请求）· [qemu_launch.sh](CVE-2026-162177/poc/qemu_launch.sh)（本地仿真启动）· [reverify.py](CVE-2026-162177/poc/reverify.py)（三项断言复跑）
- **验证记录**：[reverify_2026-12-06.txt](CVE-2026-162177/analysis/reverify_2026-12-06.txt) · [static_verify_2026-12-06.txt](CVE-2026-162177/analysis/static_verify_2026-12-06.txt)

> 归档说明：仓库内的 `reverify.py` 已收敛为 CVE-2026-162177 自包含版（默认 `cmd / rop / crash` 三项），移除了原会话脚本中对 CVE-B `poc_slp` 的导入，以便在该目录独立运行。全部测试在 QEMU 用户态仿真下完成，使用厂商公开固件与未修改的二进制，未接触真实设备。`qemu_launch.sh` 需要自备解包 rootfs 和 `qemu-arm-static`。

## 目录规范

```text
CVE-<年份>-<编号>/
├── reports/       # 中英文报告和报告截图
│   └── assets/
├── disclosure/    # CVE / VulDB 等披露提交材料
├── poc/           # 概念验证脚本
└── analysis/      # 目标二进制与逆向工程数据库
```

新增条目时按同一结构归档，并更新上方索引。尚待 CNA 分配编号的条目先用内部代号占位（如 `CVE-A/`），分配后更名。仓库不收录完整固件；`analysis/` 中保存的是报告涉及的 CGI 文件及 IDA 数据库，或验证与静态复核日志。

## 使用说明

PoC 仅用于自有设备或明确授权的安全研究。脚本中的 `ROOTFS` 是原作者的 WSL 本地路径，复现前需按实际解包目录修改，并自行准备 pwntools 与 qemu-user 环境。请勿对未授权设备使用。
