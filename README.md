# eSIM SMS Forwarder Board

面向 **ESP32-C3** 与 **ML307 系列 4G 模组** 的短信转发网关固件、Web 管理台与 USB 工具链，在原有短信转发与 eSIM 切卡能力基础上，完整实现了**设备端独立向可写 eUICC 卡下载并写入 eSIM Profile（SGP.22）**的功能。

仓库地址：[https://github.com/ihxw/esim-sms-forwarder-board](https://github.com/ihxw/esim-sms-forwarder-board)

> 本仓库基于 [sukiyra/sms-forwarder-board](https://github.com/sukiyra/sms-forwarder-board)（v1.6.5）扩展开发，保留原有硬件设计、量产工具与开源许可声明，详细来源见 [NOTICE](NOTICE)。

---

## 核心特性

### 1. 设备端 eSIM / eUICC 卡 Profile 写入与管理（SGP.22）
- **无需手机或专用读卡器**：ESP32-C3 通过 Wi-Fi 直连运营商 SM-DP+ 服务器，经板载 ML307 模组将 Profile 直接写入插入卡槽的可写 eUICC 卡，并在安装完成后自动向运营商回传安装回执（Notification）。
- **双格式激活码支持**：
  - 原生 `LPA:1$<SM-DP+ 域名>$<MatchingID>` 字符串；
  - Apple eSIM 通用链接（`https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA:1$...`），自动提取并 URL 解码 `carddata`。
- **完整 GSMA TLS 证书校验**：
  - 内置 ESP-IDF `esp_crt_bundle` 格式的官方 **GSMA RSP2 Root CI1** 根证书，并支持自动回退到标准 WebPKI 根证书包；
  - 通过 `mbedtls_x509_crt_parse_der_with_ext_cb` 兼容 GSMA SGP.22 根证书中标记为 `critical` 的 `Certificate Policies`（OID `2.5.29.32`）扩展，全程不关闭 TLS 校验。
- **低内存流式下载与分块写入**：
  - `getBoundProfilePackage` 阶段边接收 HTTPS 响应边流式解码 Base64 并落盘至 LittleFS（不足时自动溢出到内存尾部缓冲）；
  - 安装阶段按 ASN.1 DER TLV 顺序流式分块发送 APDU 至 eUICC，解决 ESP32-C3 堆内存受限导致的大 Profile OOM 问题。
- **eUICC 通道三级兼容与多 Profile 管理**：
  - 自动在 `AT+CCHO`/`AT+CGLA`、逻辑通道 `AT+CSIM`、基础通道 `AT+CSIM` 之间降级适配，支持最多 32 轮 `0x61` 分段响应读取；
  - 支持读取 EID、列出最多 24 个已安装 Profile、一键切换启用（`ML307Y` 走 `AT+CFUN=1,1` 软重启，其余型号走 EN 硬复位）以及删除已安装的 Profile（含自动先停用再删除当前使用中的 Profile）。
- **Web + USB 双入口**：既可在网页管理台操作，也可通过 `tools/esim_usb.py` 在 USB 串口直接探测 EID、查看 Profile、单条或批量写入。

### 2. 蜂窝模组与短信网关
- **自动识别模组**：支持 `ML307A`、`ML307C`、`ML307R`、`ML307Y`，按模组能力自动选择直推（`+CMT`）或存储（`+CMTI`）上报模式。
  - 国内版 `ML307C` 短信能力仅承诺中国移动和中国联通，电信网络可用于数据注册但界面会明确提示短信不可用。
- **冷启动自动上电拉起**：`modemInit()` 启动时先快速探测 `AT`，若模组未上电（例如带 `MODEM_EN` 下拉电阻的硬件冷启动），自动通过 GPIO5 执行上电复位并重试初始化。
- **完整短信链路**：PDU 编解码、最多 10 段长短信自动拼合、LittleFS 固定 50 条循环收件箱、网页主动发短信、黑名单过滤、定时任务与管理员短信指令。
- **多通道推送**：支持企业微信、飞书、钉钉、Bark、Telegram、Gotify、PushPlus、Server 酱、SMTP 邮件、通用 POST JSON / GET 及自定义模板（最多 5 个通道 + 邮件）。
- **运营商选网与安全数据联网检测**：支持异步扫描附近网络、严格手动选网与恢复自动选网；诊断中心内置**一键数据联网检测**（`POST /api/data-check`），自动检测 `CEREG` 注册、`CGATT` 附着、`CGDCONT` APN/PDP、`CGPADDR` 蜂窝 IP、`AT+MDNSGIP` DNS 解析与 `AT+MPING` 连通性，全程**不操作 `CGACT` 开关**，在 `ML307Y` 与 `ML307A/C/R` 上均可安全使用。

### 3. Wi-Fi 连接、运维与量产
- **稳定配网与保活**：支持最多 5 组主备 Wi-Fi 自动切换、持续断线自动恢复 `sms-forwarder` 配网热点，并提供 USB 串口配网脚本 `tools/wifi_usb.py`。
- **ESP32-C3 射频兼容优化**：在连接阶段设置 `WIFI_POWER_8_5dBm`，避免 ESP32-C3 SuperMini 在近距离或模组同时工作时出现认证超时（原因码 2）。
- **管理台与运维工具**：响应式 Web 管理台（支持手机/桌面/超宽屏）、实时健康监控（堆内存、最低余量、碎片率、LittleFS、复位原因）、双分区安全 OTA（HTTPS + SHA-256 + 失败自动回滚）、局域网发现工具及 Windows 批量量产工具。

---

## 支持的硬件

| 部件 | 要求 |
| --- | --- |
| 主控 | ESP32-C3，4 MB Flash |
| 开发板配置 | MakerGO ESP32 C3 SuperMini (`esp32:esp32:makergo_c3_supermini`) |
| 蜂窝模组 | ML307A / ML307C / ML307R / ML307Y AT 固件 |
| 串口映射 | ESP32 GPIO3 → ML307 RX；GPIO4 ← ML307 TX（115200 8N1） |
| 模组使能 | ESP32 GPIO5 → ML307 EN（高电平使能） |
| 状态指示灯 | ESP32 GPIO8 |
| 供电 | 推荐 5 V / 2 A，主控与模组共地 |

开源 PCB 原理图、BOM 与装配验证说明见 [hardware/README.md](hardware/README.md)。

---

## 快速上手

### 1. 首次配网

**方式 A：热点配网**
1. 设备无可用 Wi-Fi 时会自动开启 `sms-forwarder` 热点。
2. 连接热点后浏览器访问 `http://192.168.4.1`，扫描并测试连接 2.4 GHz Wi-Fi 后保存。
3. 默认管理员账号 `admin`，初始密码 `admin123`（首次登录后请立即在“系统设置”修改）。

**方式 B：Linux USB 串口配网**
将 ESP32 通过 USB 连接到 Linux 主机（默认 `/dev/ttyACM0`，可用 `--port` 指定）：

```bash
# 查看当前 Wi-Fi 连接与管理地址
python3 tools/wifi_usb.py status

# 扫描设备周围 2.4 GHz Wi-Fi
python3 tools/wifi_usb.py scan

# 交互式配置并测试 Wi-Fi（连接成功后保存）
python3 tools/wifi_usb.py connect
```

> 若提示串口无权限，请将用户加入 `dialout` 组或使用 `sg dialout -c 'python3 tools/wifi_usb.py status'`。

---

### 2. 写入与管理 eSIM Profile（eUICC 卡）

前置条件：设备已连上可访问公网的 Wi-Fi、已完成 NTP 时间同步，且卡槽已插入支持 SGP.22 的可写 eUICC 卡。

#### 方式 A：Web 管理台写入
1. 打开设备管理地址（如 `http://192.168.1.105`），进入 **SIM 管理 → 安装 eSIM Profile**。
2. 粘贴 `LPA:1$...` 激活码或 `https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA:1$...` 链接；如运营商要求确认码，一并填写。
3. 点击 **下载并安装**，等待进度完成。
4. 安装完成后在 **Profile 列表** 中选择对应 Profile 点击切换启用。

#### 方式 B：USB 串口命令行工具（`tools/esim_usb.py`）

```bash
# 1. 探测模组状态、Wi-Fi、时钟与 eUICC 卡 EID
python3 tools/esim_usb.py probe

# 2. 读取 eUICC 卡中已安装的 Profile 列表
python3 tools/esim_usb.py profiles

# 3. 写入单个 eSIM（支持 Apple 链接或 LPA:1$ 字符串，-v 显示设备实时阶段日志）
python3 tools/esim_usb.py -v download "https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA:1$smdp.example.com$MATCHING-ID"

# 如需确认码：
python3 tools/esim_usb.py -v download "LPA:1$smdp.example.com$MATCHING-ID" --confirm 123456

# 4. 批量写入（支持传入多个链接或 @links.txt；--stop-on-success 表示成功写入一条后停止）
python3 tools/esim_usb.py -v batch --stop-on-success @links.txt

# 5. 删除指定 eSIM Profile（支持 32 位 AID 或 ICCID；当前启用中的 Profile 会自动先停用再删除）
python3 tools/esim_usb.py delete <AID_OR_ICCID> --yes

# 6. 执行安全模式蜂窝数据联网检测（CGATT / APN / 蜂窝 IP / DNS / Ping，不操作 CGACT）
python3 tools/esim_usb.py data-check

# 7. 如需手动硬重启蜂窝模组
python3 tools/esim_usb.py modem-reset
```

#### USB 串口控制协议（115200 8N1）

设备 USB 串口除保留原生 AT 透传外，提供以下结构化指令：

| 指令 | 响应前缀 | 说明 |
| --- | --- | --- |
| `FACTORY STATUS` | `@@FACTORY:` | 查询芯片、OTA 分区、模组型号、SIM 与网络状态 |
| `FACTORY WIFI STATUS` / `SCAN` / `SCAN STATUS` | `@@WIFI:` | 查询 Wi-Fi 状态与扫描周边网络 |
| `FACTORY WIFI CONNECT <ssid_hex> <pass_hex\|->` | `@@WIFI:` | 测试并保存 Wi-Fi 配置 |
| `FACTORY ESIM` | `@@ESIM_PROBE:` | 探测 eUICC EID、Profile 可读性、Wi-Fi 与时钟状态 |
| `FACTORY ESIM PROFILES` | `@@ESIM_PROFILES:` | 刷新并返回 eUICC 内全部 Profile JSON |
| `FACTORY ESIM DOWNLOAD <lpa_or_url> [confirm]` | `@@ESIM_DL:` | 启动异步 eSIM 下载与写入任务 |
| `FACTORY ESIM STATUS` | `@@ESIM_DL:` | 查询当前写入阶段、已下载字节数与结果 |
| `FACTORY ESIM DELETE <aid_or_iccid>` | `@@ESIM_DELETE:` | 删除指定 eSIM Profile（当前启用中的 Profile 自动先停用再删除） |
| `FACTORY MODEM RESET` | `@@MODEM_RESET:` | 通过 `MODEM_EN_PIN` 硬重启蜂窝模组 |
| `FACTORY DATA CHECK` | `@@DATA_CHECK:` | 安全模式蜂窝数据联网检测（不操作 CGACT，返回 CGATT/APN/IP/DNS/Ping JSON） |

---

## 手动编译与烧录

### 环境依赖
- [Arduino CLI](https://arduino.github.io/arduino-cli/)
- `esp32:esp32@3.3.11`（安装地址：`https://espressif.github.io/arduino-esp32/package_esp32_index.json`）
- Arduino 第三方库：
  - `pdulib@0.5.11`
  - `ReadyMail@0.4.2`
  - `ArduinoJson@7.4.2`

### 安装依赖（Linux / macOS）

```bash
arduino-cli config init
arduino-cli config add board_manager.additional_urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
arduino-cli core update-index
arduino-cli core install esp32:esp32@3.3.11
arduino-cli lib install "pdulib@0.5.11" "ReadyMail@0.4.2" "ArduinoJson@7.4.2"
```

### 编译固件

> **重要**：编译时必须传入 `compiler.c.elf.extra_flags=-Wl,--wrap=mbedtls_x509_crt_parse_der`，以启用 GSMA SGP.22 证书 `2.5.29.32` critical 扩展兼容封装；同时保留 `upload.maximum_size=1966080` 以匹配双 OTA 分区。

**Linux / macOS（Bash）：**

```bash
arduino-cli compile \
  --fqbn esp32:esp32:makergo_c3_supermini \
  --build-property upload.maximum_size=1966080 \
  --build-property "compiler.c.elf.extra_flags=-Wl,--wrap=mbedtls_x509_crt_parse_der" \
  --output-dir ./build/esim-profile-import \
  ./code
```

**Windows（PowerShell）：**

```powershell
arduino-cli compile `
  --fqbn esp32:esp32:makergo_c3_supermini `
  --build-property upload.maximum_size=1966080 `
  --build-property "compiler.c.elf.extra_flags=-Wl,--wrap=mbedtls_x509_crt_parse_der" `
  --output-dir .\build `
  .\code
```

### 烧录到 ESP32-C3

- **首次完整烧录**（写入引导程序、分区表与固件）：

```bash
esptool --chip esp32c3 --port /dev/ttyACM0 --baud 460800 \
  write-flash -z --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x0 ./build/esim-profile-import/code.ino.merged.bin
```

- **仅更新应用分区（保留 NVS Wi-Fi / 密码 / LittleFS 数据）**：
  先通过 `FACTORY STATUS` 确认当前运行槽位（`app0` 为 `0x10000`，`app1` 为 `0x1F0000`），写入对应偏移即可，例如更新 `app1`：

```bash
esptool --chip esp32c3 --port /dev/ttyACM0 --baud 460800 \
  --before default-reset --after hard-reset \
  write-flash -z --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x1F0000 ./build/esim-profile-import/code.ino.bin
```

### Flash 分区布局（[code/partitions.csv](code/partitions.csv)）

| 分区 | 偏移 | 大小 | 用途 |
| --- | --- | --- | --- |
| `nvs` | `0x9000` | 20 KB | Wi-Fi、账号与推送配置 |
| `otadata` | `0xE000` | 8 KB | OTA 启动槽选择与回滚状态 |
| `app0` | `0x10000` | 1,920 KB | 应用槽 0 |
| `app1` | `0x1F0000` | 1,920 KB | 应用槽 1 |
| `spiffs` | `0x3D0000` | 128 KB | LittleFS（50 条短信存储 + eSIM BPP 流式暂存） |
| `coredump` | `0x3F0000` | 64 KB | 崩溃转储 |

---

## 目录结构

```text
├── code/                      # ESP32-C3 固件源码
│   ├── code.ino               # 主入口与任务调度
│   ├── esim_download.*        # SGP.22 eSIM 下载、GSMA TLS 与流式安装状态机
│   ├── esim_manager.*         # eUICC 通道管理、EID/Profile 列表、切卡与删卡
│   ├── src/sgp22/             # 精简适配版 libeuicc（ES9+ / ES10b / DER 流式解析）
│   ├── modem.* / modem_profile.* # ML307 系列识别、供电复位与 AT 通信
│   ├── factory_serial.*       # USB 串口控制协议（配网、eSIM、自检、AT 透传）
│   ├── api_handlers.* / web_handlers.* / web_html.* # Web 管理台与 REST API
│   ├── sms_process.* / sms_store.* / push.* # 短信收发、持久化与多通道推送
│   └── partitions.csv         # 4 MB 双 OTA + LittleFS 分区表
├── tools/
│   ├── esim_usb.py            # Linux USB 串口 eSIM 探测与写入工具
│   └── wifi_usb.py            # Linux USB 串口 Wi-Fi 配网工具
├── factory/                   # Windows 批量量产工具、局域网扫描器与打包脚本
├── hardware/                  # KiCad 10 硬件工程、BOM、Gerber 与装配指南
├── tests/                     # C++ 策略单元测试
└── dev_doc/                   # 架构说明、接口文档与排障记录
```

---

## 测试与 CI

运行 Python 单元测试：

```bash
python3 -m unittest discover -s factory/tests -v
```

GitHub Actions 工作流（[.github/workflows/build.yml](.github/workflows/build.yml) 与 [.github/workflows/release.yml](.github/workflows/release.yml)）会自动执行 Python/C++ 单元测试、嵌入式前端 JS 语法检查、ESP32-C3 固件编译以及量产包构建。

---

## 许可证与版权说明

- 主仓库固件、Web 管理台与工具脚本采用 **MIT License**（见 [LICENSE](LICENSE)）。
- `code/src/sgp22/` 目录下的 `libeuicc` 源码来自 [lpac v2.3.0](https://github.com/estkme-group/lpac/tree/v2.3.0/euicc)，单独采用 **LGPL-2.1-only** 许可（完整协议见 [code/src/sgp22/LICENSE](code/src/sgp22/LICENSE)）。
- `hardware/` 下的硬件源文件与制造资料采用 **CERN-OHL-P-2.0**（见 [hardware/LICENSE-CERN-OHL-P-2.0.txt](hardware/LICENSE-CERN-OHL-P-2.0.txt)）。
- 早期上游来源与版权声明完整保留在 [NOTICE](NOTICE) 中。提交代码前请勿包含真实 SIM ICCID、EID、激活码、手机号、Wi-Fi 密码或推送密钥。
